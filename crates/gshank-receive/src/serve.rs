//! The receiver's commands. The build host's locked-down ssh key may run `deploy`, `lock`, `unlock`,
//! `add-key`, `root-step` and `status`; `metrics` (from a local timer) and `repair` are for this machine only.
//! Input arrives on stdin; one JSON line of result goes to stdout.
//!
//! Wire format: one JSON header line (at most 64 KB), then, for `deploy` and `root-step` only, exactly
//! `artifact_bytes` bytes of artifact:
//! `{"statement": "<text>", "approval": {..} | null, "artifact_bytes": N}`
//!
//! Paths come from `Paths`, fixed in the binary and pointed at temp folders in tests.
//! Root-only work (switching `current`, installing, restarting, the health check) goes
//! through the root helper, which reads `envs.toml` itself.

use std::io::{BufRead, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};

use crate::buildinfo::{COMMIT, RELEASE, VERSION};
use crate::checks::{Target, accept_deploy, accept_lock, accept_unlock, frozen};
use crate::passkey::Assertion;
use crate::settings::{EnvSettings, Settings};
use crate::state::{EnvState, Phase};
use crate::unpack::{Limits, open_artifact, unpack};
use crate::{Refused, refuse};

const MAX_HEADER: u64 = 64 * 1024;
const MAX_ARTIFACT: u64 = 1 << 30;
/// Output kept from the root helper and the scripts it runs.
const MAX_HELPER_OUTPUT: u64 = 64 * 1024;
/// Release folders kept besides the live one and the one before it.
const KEEP_OTHER_RELEASES: usize = 3;
/// Leftover incoming artifacts older than this are from a receiver that died.
const STALE_INCOMING: Duration = Duration::from_secs(6 * 3600);

pub struct Paths {
    /// Where a root change waits for `gshank-apply-root`: `<waiting>/<env>/` holds the
    /// artifact, the statement and the approval (docs/apply-root.md §4).
    pub waiting: PathBuf,
    /// Prefixed to a root file's path to read the live file: empty on a machine; a test
    /// folder in tests.
    pub live_root: String,
    pub settings: PathBuf,
    pub state: PathBuf,
    pub freeze: PathBuf,
    /// Where incoming artifacts are written (the receiver's own, mode 0700).
    pub incoming: PathBuf,
    /// The node-exporter textfile the receiver writes its metrics to.
    pub metrics: PathBuf,
    /// How to run the root helper, e.g. `["sudo", "-n", "/services/greenshank-receive/bin/gshank-recv-helper"]`.
    pub helper: Vec<String>,
    /// Where the helper's `apply` verb writes its request files (`/run/gshank-apply`).
    pub run_dir: PathBuf,
    /// Refuse a request file not owned by root (always, except in tests).
    pub root_requests: bool,
    /// Where the receiver leaves a deploy for root's `seal`: `<sealing>/<env>/` holds the
    /// artifact, the statement and the approval (docs/sealed-releases.md).
    pub sealing: PathBuf,
    /// Root's record of how the last root steps ended (`gshank-apply-root` writes it),
    /// reported by `status`.
    pub root_steps_done: PathBuf,
    /// Tests only: seal in this process instead of through the helper.
    pub seal_here: Option<SealHere>,
}

#[derive(Clone)]
/// Tests only: what the helper's `seal`, `unseal` and `prune` use as root, for a test user.
pub struct SealHere {
    pub owner: crate::seal::Owner,
    pub sealed: PathBuf,
    pub previous: PathBuf,
    pub apply_root_record: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    statement: String,
    #[serde(default)]
    approval: Option<Assertion>,
    #[serde(default)]
    artifact_bytes: u64,
}

/// What happened, as reported back to the build host (and shown in the UI).
#[derive(Debug, Serialize, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Refused before anything changed.
    Refused,
    Deployed,
    /// Unhealthy; the previous release is back and the env is locked.
    RolledBack,
    /// Handed to the machine's own apply unit: the outcome comes later, in `status`.
    Accepted,
    /// Unhealthy with schema changes (or a first deploy): left in place and locked.
    LockedInPlace,
    /// Unhealthy, and the rollback failed too: locked, needs the operator now.
    RollbackFailed,
    /// Something changed, but the receiver could not record it all (a full disk, say).
    /// No deploy runs until the operator has looked; the message says what is live.
    Stuck,
    Locked,
    Unlocked,
    Status,
    Repaired,
    Metrics,
    /// A root change that was waiting for the operator was cancelled: nothing was installed.
    Dropped,
    /// A passkey added from the phone was written (or was already there).
    KeyAdded,
    /// A root step the approver approved is waiting on this machine for `gshank-apply-root run <n>`.
    RootStepWaiting,
}

impl Outcome {
    fn as_str(self) -> &'static str {
        match self {
            Outcome::Refused => "refused",
            Outcome::Accepted => "accepted",
            Outcome::Deployed => "deployed",
            Outcome::RolledBack => "rolled_back",
            Outcome::LockedInPlace => "locked_in_place",
            Outcome::RollbackFailed => "rollback_failed",
            Outcome::Stuck => "stuck",
            Outcome::Locked => "locked",
            Outcome::Unlocked => "unlocked",
            Outcome::Status => "status",
            Outcome::Repaired => "repaired",
            Outcome::Metrics => "metrics",
            Outcome::Dropped => "dropped",
            Outcome::KeyAdded => "key_added",
            Outcome::RootStepWaiting => "root_step_waiting",
        }
    }
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub outcome: Outcome,
    pub message: String,
    /// Machine-readable detail: for `status`, what the server needs to build the next
    /// statement (each env's installed fingerprint, and the machine's last sequence number).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<serde_json::Value>,
}

fn report(outcome: Outcome, message: impl Into<String>) -> Report {
    Report { outcome, message: message.into(), detail: None }
}

/// Run one command. `remote` is true when it came over ssh: local-only commands are then
/// refused. Never panics on bad input; every refusal is a `Refused` report. The metrics
/// are rewritten after every command, refusals included.
pub fn serve(p: &Paths, command: &str, input: &mut impl BufRead, now: u64, remote: bool) -> Report {
    let r = match command {
        "deploy" => deploy(p, input, now),
        "lock" | "unlock" => lock_or_unlock(p, command, input, now),
        "add-key" => add_key(p, input, now),
        "root-step" => root_step(p, input, now),
        "status" => status(p, now),
        "metrics" => Ok(report(Outcome::Metrics, "metrics written")),
        c if c.starts_with("apply-run ") && remote => refuse("apply-run is for the machine's own apply unit, not ssh"),
        c if c.starts_with("apply-run ") => apply_run(p, c.trim_start_matches("apply-run ").trim(), now),
        "repair" if remote => refuse("repair can only be run on this machine, not over ssh"),
        c if c.starts_with("repair ") && remote => refuse("repair can only be run on this machine, not over ssh"),
        c if c.starts_with("repair ") => repair(p, c.trim_start_matches("repair ").trim()),
        // Over ssh too, with no passkey: cancelling can only refuse, never install.
        c if c.starts_with("cancel ") => cancel(p, c.trim_start_matches("cancel ").trim(), now),
        other => refuse(format!("unknown command {other:?}")),
    };
    if let Ok(settings) = Settings::load(&p.settings) {
        write_metrics(p, &settings, now);
    }
    r.unwrap_or_else(|e| report(Outcome::Refused, e.0))
}

fn read_header(input: &mut impl BufRead) -> Result<Header, Refused> {
    let mut line = Vec::new();
    input.take(MAX_HEADER + 1).read_until(b'\n', &mut line).map_err(|e| Refused(format!("cannot read input: {e}")))?;
    if line.len() as u64 > MAX_HEADER || line.last() != Some(&b'\n') {
        return refuse("the request header is missing, unfinished or too long");
    }
    serde_json::from_slice(&line).map_err(|e| Refused(format!("bad request header: {e}")))
}

fn target<'a>(p: &'a Paths, settings: &'a Settings) -> Target<'a> {
    Target { settings, state_root: &p.state, freeze_root: &p.freeze }
}

fn lock_or_unlock(p: &Paths, command: &str, input: &mut impl BufRead, now: u64) -> Result<Report, Refused> {
    let h = read_header(input)?;
    let settings = Settings::load(&p.settings)?;
    let t = target(p, &settings);
    if command == "lock" {
        let (l, kept) = accept_lock(&t, &h.statement, h.approval.as_ref(), now)?;
        let until = kept.map(|u| format!("until {}", gshank_statement::format_time(u))).unwrap_or_else(|| "until it is unlocked".into());
        let longer = if kept != Some(l.until) { " (a stronger lock was already in place, so its end is kept)" } else { "" };
        Ok(report(Outcome::Locked, format!("{} is locked {until}{longer}.", l.env)))
    } else {
        let u = accept_unlock(&t, &h.statement, h.approval.as_ref(), now)?;
        Ok(report(Outcome::Unlocked, format!("{} unlocked (lock {} cleared)", u.env, u.lock_seq)))
    }
}

fn deploy(p: &Paths, input: &mut impl BufRead, now: u64) -> Result<Report, Refused> {
    let h = read_header(input)?;
    if h.artifact_bytes == 0 || h.artifact_bytes > MAX_ARTIFACT {
        return refuse(format!("artifact size must be 1 to {MAX_ARTIFACT} bytes"));
    }
    let settings = Settings::load(&p.settings)?;
    sweep_incoming(&p.incoming);

    // Our own private copy of the artifact, so nobody can change it after it is hashed.
    let path = p.incoming.join(format!("artifact-{}.tar.zst", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let received = receive(input, &path, h.artifact_bytes);
    let result = received.and_then(|()| install(p, &settings, &h, &path, now));
    let _ = std::fs::remove_file(&path);
    result
}

/// Remove artifacts left by receivers that died (killed, out of memory, power cut).
fn sweep_incoming(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for e in entries.flatten() {
        let old = e.metadata().ok().and_then(|m| m.modified().ok()).and_then(|t| SystemTime::now().duration_since(t).ok());
        if e.file_name().to_string_lossy().starts_with("artifact-") && old.is_some_and(|age| age > STALE_INCOMING) {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

fn receive(input: &mut impl Read, path: &Path, n: u64) -> Result<(), Refused> {
    let io = |e: std::io::Error| Refused(format!("cannot receive the artifact: {e}"));
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).map_err(io)?;
    let got = std::io::copy(&mut input.take(n), &mut f).map_err(io)?;
    if got != n {
        return refuse(format!("artifact ended after {got} of {n} bytes"));
    }
    f.sync_all().map_err(io)
}

/// State writes after the switch: a failure is noted, never a reason to stop, because
/// stopping would skip the rollback and misreport what is live.
struct Notes(Vec<String>);

impl Notes {
    fn note(&mut self, r: Result<(), Refused>) {
        if let Err(e) = r {
            self.0.push(e.0);
        }
    }
}

fn live_folder(app_dir: &Path) -> Option<String> {
    std::fs::read_link(app_dir.join("current")).ok().and_then(|l| l.file_name().map(|n| n.to_string_lossy().into_owned()))
}

fn install(p: &Paths, settings: &Settings, h: &Header, path: &Path, now: u64) -> Result<Report, Refused> {
    hand_over(p, settings, h, path, now)
}

/// Accept, unpack, and hand the deploy to the machine's own apply unit, all under the
/// machine-wide lock; reply `accepted` with what the build host needs to watch for the outcome.
fn hand_over(p: &Paths, settings: &Settings, h: &Header, path: &Path, now: u64) -> Result<Report, Refused> {
    let (file, hash) = open_artifact(path)?;
    stuck_check(p, settings)?;
    let (d, state) = accept_deploy(&target(p, settings), &h.statement, h.approval.as_ref(), &hash, now)?;
    let env = settings.env(&d.env)?;
    let name = format!("{}-{}", d.release, d.target_seq);
    let attempt = |outcome: &str| format!("{} {} {outcome}", d.release, d.target_seq);
    let dest = env.app_dir.join("releases").join(&name);
    // A module env's release is the receiver's, and its install copies it for root
    // (docs/module-envs.md). Every other env's is sealed by root (docs/sealed-releases.md),
    // which checks the approval again itself and is the only one that can remove it.
    let sealed = env.module.is_none();
    // Only a release this attempt sealed is unsealed on a refusal: a seal that failed (the
    // seq or folder already there) leaves what is there alone.
    let made = std::cell::Cell::new(false);
    let discard = || {
        if sealed {
            if !made.get() {
                return;
            }
            let _ = unseal(p, settings, &d.env, &name);
        } else {
            let _ = std::fs::remove_dir_all(&dest);
        }
    };
    let unpacked = if sealed {
        drop(file);
        seal(p, settings, &d.env, h, path, now).and_then(|got| {
            made.set(got == name);
            if got != name {
                let _ = unseal(p, settings, &d.env, &got);
                return Err(Refused(format!("root sealed {got}, not {name}")));
            }
            state.set_release_hash(&name, &d.artifact)
        })
    } else {
        unpack(file, &dest, Limits::default()).and_then(|()| state.set_release_hash(&name, &d.artifact)).and_then(|()| {
            // What the release is, for the helper to read (it never takes it from arguments).
            // Whether it migrates comes from the declarations shipped inside the approved artifact.
            let m = serde_json::json!({ "release": d.release, "commit": d.commit, "migrates": declared_migrates(&dest)?, "hotfix": d.hotfix });
            std::fs::write(dest.join(crate::helper::MANIFEST), m.to_string()).map_err(|e| Refused(format!("cannot write the release manifest: {e}")))
        })
    };
    if let Err(e) = unpacked {
        // Sealed by root, if it got that far (unseal of a folder that isn't there is a no-op).
        discard();
        let _ = state.set_last_attempt(&attempt("refused"));
        return Ok(report(Outcome::Refused, format!("nothing changed: {}", e.0)));
    }
    // The root-only checks (accounts, units), and the state's size, which only root can see.
    let checked = helper(p, &["check", &d.env, &name]);
    let state_bytes = match &checked {
        Ok(out) => out.split_whitespace().find_map(|w| w.strip_prefix("state_bytes=")).and_then(|n| n.parse::<u64>().ok()).unwrap_or(0),
        Err(_) => 0,
    };
    if let Err(e) = checked {
        discard();
        let _ = state.set_last_attempt(&attempt("refused"));
        return Ok(report(Outcome::Refused, format!("nothing changed: {}", e.0)));
    }
    let secs = max_apply_secs(env, state_bytes);
    if let Some(start) = crate::quiet::next_quiet_start(&env.quiet, now as i64)
        && start < now as i64 + secs as i64
    {
        discard();
        let _ = state.set_last_attempt(&attempt("refused"));
        return Ok(report(
            Outcome::Refused,
            format!("nothing changed: quiet hours start at {}, before this deploy could finish (up to {} minutes)", gshank_statement::format_time(start as u64), secs.div_ceil(60)),
        ));
    }
    // A root file that differs from what's installed waits for the operator on the machine.
    let changed = match root_changes(env, &dest, &p.live_root) {
        Ok(c) => c,
        Err(e) => {
            discard();
            let _ = state.set_last_attempt(&attempt("refused"));
            return Ok(report(Outcome::Refused, format!("nothing changed: {}", e.0)));
        }
    };
    // This deploy replaces a root change that was waiting, or one whose
    // time is up.
    retire_waiting(p, &state, &d.env, now, d.target_seq)?;
    if !changed.is_empty() {
        let until = d.not_before + WAIT_ROOT_SECS;
        if let Err(e) = keep_waiting(p, &d.env, path, h) {
            discard();
            let _ = state.set_last_attempt(&attempt("refused"));
            return Ok(report(Outcome::Refused, format!("nothing changed: {}", e.0)));
        }
        state.set_waiting(d.target_seq, until)?;
        let _ = state.set_last_attempt(&attempt("waiting"));
        return Ok(Report {
            outcome: Outcome::Accepted,
            message: format!(
                "{}: {} changes {} root file{}; waiting for you on {} (seq {}): run sudo /services/greenshank-receive/bin/gshank-apply-root {}",
                d.env,
                d.release,
                changed.len(),
                if changed.len() == 1 { "" } else { "s" },
                settings.host,
                d.target_seq,
                d.env
            ),
            detail: Some(serde_json::json!({ "seq": d.target_seq, "max_apply_secs": secs, "waiting_root": true, "wait_until": until, "changed": changed })),
        });
    }
    state.set_applying(d.target_seq, "handed-over")?;
    if let Err(e) = helper(p, &["apply", &d.env, &name, &d.target_seq.to_string()]) {
        discard();
        state.set_phase(Phase::Idle)?;
        let _ = state.set_last_attempt(&attempt("refused"));
        return Ok(report(Outcome::Refused, format!("nothing changed: {}", e.0)));
    }
    let _ = state.set_last_attempt(&attempt("accepted"));
    Ok(Report {
        outcome: Outcome::Accepted,
        message: format!("{}: {} accepted; the machine is applying it (up to {} minutes)", d.env, d.release, secs.div_ceil(60)),
        detail: Some(serde_json::json!({ "seq": d.target_seq, "max_apply_secs": secs })),
    })
}

/// Leave the deploy for root in `<sealing>/<env>/` and have it sealed; returns the folder's name.
fn seal(p: &Paths, settings: &Settings, env: &str, h: &Header, artifact: &Path, now: u64) -> Result<String, Refused> {
    use std::os::unix::fs::DirBuilderExt;
    let io = |e: std::io::Error| Refused(format!("cannot leave the release for sealing: {e}"));
    let dir = p.sealing.join(env);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&dir).map_err(io)?;
    let r = (|| {
        if std::fs::hard_link(artifact, dir.join("artifact")).is_err() {
            std::fs::copy(artifact, dir.join("artifact")).map_err(io)?;
        }
        std::fs::write(dir.join("statement"), &h.statement).map_err(io)?;
        std::fs::write(dir.join("approval.json"), serde_json::to_string(&h.approval).map_err(|e| Refused(format!("cannot keep the approval: {e}")))?).map_err(io)?;
        match &p.seal_here {
            Some(t) => {
                let record = t.sealed.join(format!("{env}.json"));
                let at = crate::seal::Places { inputs: &dir, record: &record, apply_root_record: &t.apply_root_record, freeze_root: &p.freeze };
                crate::seal::seal_release(settings, env, &at, t.owner, now)
            }
            None => {
                let out = helper(p, &["seal", env])?;
                out.trim().strip_prefix("sealed ").map(str::to_string).ok_or_else(|| Refused(format!("seal said {:?}", clean(&out))))
            }
        }
    })();
    let _ = std::fs::remove_dir_all(&dir);
    r
}

/// Root deletes a sealed release this deploy made, after a refusal.
fn unseal(p: &Paths, settings: &Settings, env: &str, name: &str) -> Result<(), Refused> {
    match &p.seal_here {
        Some(t) => crate::seal::unseal(settings, env, name, &crate::seal::Previous { dir: &t.previous }, &p.run_dir, t.owner),
        None => helper(p, &["unseal", env, name]).map(|_| ()),
    }
}

/// Root deletes old sealed releases; returns the names deleted.
fn prune_sealed(p: &Paths, settings: &Settings, env: &str) -> Result<Vec<String>, Refused> {
    match &p.seal_here {
        Some(t) => crate::seal::prune(settings, env, &crate::seal::Previous { dir: &t.previous }, &p.run_dir, t.owner),
        None => Ok(helper(p, &["prune", env])?.lines().filter_map(|l| l.strip_prefix("pruned ").map(str::to_string)).collect()),
    }
}

/// How long a root change waits for the operator, from the approval's signed `not_before`.
pub const WAIT_ROOT_SECS: u64 = 24 * 3600;

/// One root file a release ships, as its `.gshank/release.json` lists it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootFile {
    pub dest: String,
    pub sha256: String,
}

/// The root files the release in `dir` ships, read strictly from its `.gshank/release.json`
/// (written by the build host inside the approved artifact): no unknown fields, no `dest` twice. The
/// n-th file's bytes are `.gshank/root/<n>`.
pub fn declared_root(dir: &Path) -> Result<Vec<RootFile>, Refused> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let p = dir.join(".gshank/release.json");
    let f = match std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(&p) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
        Err(e) => return Err(Refused(format!("{}: {e}", p.display()))),
    };
    let mut text = String::new();
    f.take(1 << 20).read_to_string(&mut text).map_err(|e| Refused(format!("{}: {e}", p.display())))?;
    let v: serde_json::Value = serde_json::from_str(&text).map_err(|e| Refused(format!("{}: {e}", p.display())))?;
    let Some(list) = v.get("root") else { return Ok(vec![]) };
    let files: Vec<RootFile> = serde_json::from_value(list.clone()).map_err(|e| Refused(format!("{}: root: {e}", p.display())))?;
    for (i, f) in files.iter().enumerate() {
        if files[..i].iter().any(|g| g.dest == f.dest) {
            return Err(Refused(format!("the release lists the root file {} twice", f.dest)));
        }
        if gshank_core::rootfile::short_code(&f.sha256).is_none() {
            return Err(Refused(format!("the release's root file {} has no proper sha256", f.dest)));
        }
    }
    Ok(files)
}

/// The sha256 of a file's bytes, as lowercase hex.
fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// The root files of the release unpacked in `dir` that differ from what is installed, in
/// the release's order. Each must be allowed by the env's `root_paths`, be reviewable text,
/// and match its sha256 in the manifest; anything else refuses the deploy. A live file that
/// can't be read as a plain file counts as changed (`gshank-apply-root` looks closer, as
/// root).
pub fn root_changes(env: &EnvSettings, dir: &Path, live_root: &str) -> Result<Vec<String>, Refused> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let read = |p: &Path| -> std::io::Result<Vec<u8>> {
        let f = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(p)?;
        if !f.metadata()?.is_file() {
            return Err(std::io::Error::other("not a plain file"));
        }
        let mut b = vec![];
        f.take(gshank_core::rootfile::MAX_ROOT_FILE as u64 + 1).read_to_end(&mut b)?;
        Ok(b)
    };
    let mut changed = vec![];
    for (n, f) in declared_root(dir)?.iter().enumerate() {
        if !env.root_paths.iter().any(|rp| rp.path == f.dest) {
            return Err(Refused(format!(
                "the release asks to write {}, and this env has no root_paths entry for it. To allow it, add to envs.toml: [[env.<env>.root_paths]] path = \"{}\" kind = \"unit or file\" owner = \"root\" group = \"root\" mode = \"0644\"",
                f.dest, f.dest
            )));
        }
        let bytes = read(&dir.join(".gshank/root").join(n.to_string())).map_err(|e| Refused(format!("root file {} is missing from the release: {e}", f.dest)))?;
        gshank_core::rootfile::check_text(&bytes).map_err(|e| Refused(format!("root file {}: {e}", f.dest)))?;
        if sha256_hex(&bytes) != f.sha256 {
            return Err(Refused(format!("root file {} doesn't match its sha256 in the release", f.dest)));
        }
        if read(Path::new(&format!("{live_root}{}", f.dest))).map(|live| sha256_hex(&live)).ok().as_deref() != Some(f.sha256.as_str()) {
            changed.push(f.dest.clone());
        }
    }
    Ok(changed)
}

/// Keep what `gshank-apply-root` needs, in `<waiting>/<env>/` (gshank-recv's, 0700): the
/// artifact (a hard link to the received file where possible), the statement and the
/// approval. Anything there before is replaced.
fn keep_waiting(p: &Paths, env: &str, artifact: &Path, h: &Header) -> Result<(), Refused> {
    use std::os::unix::fs::DirBuilderExt;
    let io = |e: std::io::Error| Refused(format!("cannot keep the waiting root change: {e}"));
    let dir = p.waiting.join(env);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&dir).map_err(io)?;
    if std::fs::hard_link(artifact, dir.join("artifact")).is_err() {
        std::fs::copy(artifact, dir.join("artifact")).map_err(io)?;
    }
    std::fs::write(dir.join("statement"), &h.statement).map_err(io)?;
    let approval = serde_json::to_string(&h.approval).map_err(|e| Refused(format!("cannot keep the approval: {e}")))?;
    std::fs::write(dir.join("approval.json"), approval).map_err(io)?;
    Ok(())
}

/// If env `name` has a root change waiting, end it: `superseded` by deploy `by`, or
/// `expired` once its time is up (whichever applies), and clear what was kept for it.
fn retire_waiting(p: &Paths, state: &EnvState, name: &str, now: u64, by: u64) -> Result<(), Refused> {
    let Some((seq, until)) = state.waiting()? else { return Ok(()) };
    let (outcome, message) = if now >= until {
        ("expired", format!("the root change (seq {seq}) waited 24 hours and was never applied"))
    } else {
        ("superseded", format!("replaced by a newer approved deploy (seq {by}) before it was applied"))
    };
    state.set_finished(seq, outcome, &message)?;
    let _ = std::fs::remove_dir_all(p.waiting.join(name));
    state.set_phase(Phase::Idle)
}

/// Whether the release in `dir` declares migrations: its `.gshank/release.json`, written by
/// the build host inside the approved artifact. No file (an older release) means no migrations.
pub(crate) fn declared_migrates(dir: &Path) -> Result<bool, Refused> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let p = dir.join(".gshank/release.json");
    let f = match std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(&p) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(Refused(format!("{}: {e}", p.display()))),
    };
    let mut text = String::new();
    f.take(1 << 20).read_to_string(&mut text).map_err(|e| Refused(format!("{}: {e}", p.display())))?;
    let v: serde_json::Value = serde_json::from_str(&text).map_err(|e| Refused(format!("{}: {e}", p.display())))?;
    Ok(v.get("migrations").is_some_and(|m| m.is_string()))
}

/// The longest a deploy of `e` may take, all steps and a rollback included
/// (docs/receiver-wiring.md): the build host's deadline and the apply unit's limit come from it.
///
/// Stop counts every unit it stops: each service, and each timer with its service. A stop
/// is budgeted at 120 s (systemd's own stop timeout is 90 s by default).
pub fn max_apply_secs(e: &crate::settings::EnvSettings, state_bytes: u64) -> u64 {
    let stops = e.units.iter().map(|u| if u.name.ends_with(".timer") { 2 } else { 1 }).sum::<u64>();
    let hook = |h: crate::hookcmd::HookName| h.settings(e).map_or(300, |x| x.timeout_secs());
    use crate::hookcmd::HookName::*;
    stops * 120 * 2 + 90 * 2 + state_bytes / (50 << 20) + hook(Preflight) + hook(Install) + 2 * hook(Health) + 2 * e.settle_secs() + 120
}

/// A deploy that stopped part way, with nothing still applying it, is recorded as stuck: no
/// deploy runs until the operator has looked (`repair`).
fn stuck_check(p: &Paths, settings: &Settings) -> Result<(), Refused> {
    for name in settings.env.keys() {
        let st = EnvState::peek(&p.state, name);
        if st.phase()? != Phase::Applying {
            continue;
        }
        let (seq, step) = st.applying()?.unwrap_or((0, "unknown".into()));
        let running = ["gshank-apply@", "gshank-hook-"].iter().any(|prefix| {
            Command::new("/usr/bin/systemctl")
                .args(["list-units", "--plain", "--no-legend", "--state=activating,active,deactivating", "--", &format!("{prefix}{name}*")])
                .output()
                .map(|o| !String::from_utf8_lossy(&o.stdout).trim().is_empty())
                .unwrap_or(true)
        });
        if running {
            return refuse(format!("{name} is applying seq {seq} ({step}); one deploy runs per machine"));
        }
        if st.finished()?.is_none_or(|f| f.seq != seq) {
            // Recording it needs the env's own lock: this runs under the machine-wide one.
            let w = EnvState::open(&p.state, name)?;
            w.set_finished(seq, "stuck", &format!("the deploy stopped at {step} with nothing applying it; look at the machine, then repair {name}"))?;
            // Keep the attempt's own shape (`<release> <seq> <outcome>`): the release comes
            // from the record written at Accept, when it is this seq's.
            let release = w.last_attempt().ok().flatten().and_then(|a| {
                let mut f = a.split(' ');
                let (rel, s) = (f.next()?.to_string(), f.next()?);
                (s == seq.to_string()).then_some(rel)
            });
            let _ = w.set_last_attempt(&format!("{} {seq} stuck", release.as_deref().unwrap_or("unknown")));
        }
        return refuse(format!("{name}'s deploy (seq {seq}) stopped at {step}; look at it, then run repair"));
    }
    Ok(())
}

/// What the apply unit was asked to do: `/run/gshank-apply/<env>.json`, written by the
/// root helper.
#[derive(Deserialize)]
struct ApplyRequest {
    env: String,
    folder: String,
    seq: u64,
    release: String,
    #[allow(dead_code)]
    commit: String,
    migrates: bool,
    #[serde(default)]
    hotfix: bool,
    /// Written only by `gshank-apply-root` (as root), once the approver confirmed this seq's root
    /// files at the terminal; the helper's own `apply` never writes it.
    #[serde(default)]
    root_seq: Option<u64>,
}

/// `apply-run <env>`, run by `gshank-apply@<env>`: steps 3–9, then the outcome. Holds the
/// machine-wide lock throughout, so nothing else can change state while it runs.
fn apply_run(p: &Paths, env_name: &str, now: u64) -> Result<Report, Refused> {
    use std::os::unix::fs::MetadataExt;
    let settings = Settings::load(&p.settings)?;
    let e = settings.env(env_name)?;
    let req_path = p.run_dir.join(format!("{env_name}.json"));
    let meta = std::fs::symlink_metadata(&req_path).map_err(|err| Refused(format!("{}: {err}", req_path.display())))?;
    if !meta.is_file() || (p.root_requests && meta.uid() != 0) {
        return refuse(format!("{} is not a plain file written by root", req_path.display()));
    }
    let req: ApplyRequest = serde_json::from_slice(&std::fs::read(&req_path).map_err(|err| Refused(format!("{}: {err}", req_path.display())))?)
        .map_err(|err| Refused(format!("{}: {err}", req_path.display())))?;
    let state = EnvState::open_wait(&p.state, env_name, std::time::Duration::from_secs(30))?;
    let root = req.root_seq == Some(req.seq);
    let ours = match state.phase()? {
        Phase::Applying => state.applying()?.map(|a| a.0) == Some(req.seq),
        // A root change the approver confirmed: the request (root's) names it, and it is the one
        // waiting. It starts applying now.
        Phase::WaitingRoot => root && state.waiting()?.map(|w| w.0) == Some(req.seq),
        _ => false,
    };
    if req.env != env_name || !ours {
        return refuse(format!("the request for {env_name} (seq {}) is not the deploy this env is applying", req.seq));
    }
    if state.phase()? == Phase::WaitingRoot {
        state.set_applying(req.seq, "handed-over")?;
        let _ = std::fs::remove_dir_all(p.waiting.join(env_name));
    }
    let previous = live_folder(&e.app_dir).filter(|f| *f != req.folder);
    let previous_release = previous.as_ref().map(|f| match crate::helper::read_manifest(&e.app_dir.join("releases").join(f)) {
        Ok(m) => m.release,
        // Releases unpacked before manifests existed: "<release>-<seq>".
        Err(_) => f.rsplit_once('-').map_or(f.clone(), |(r, _)| r.to_string()),
    });
    let plan = crate::apply::Plan {
        folder: req.folder.clone(),
        release: req.release.clone(),
        previous,
        previous_release,
        has_state: !e.state.is_empty(),
        migrates: req.migrates,
        lock_on_failed_migration: e.locks_on_failed_migration(),
        root,
        module: e.module.is_some(),
    };
    let mut steps = RealSteps { p, env: env_name, state: &state, seq: req.seq, taken: now as i64 };
    let ended = crate::apply::run(&plan, &mut steps);

    let mut notes = Notes(vec![]);
    let deployed_here =
        matches!(ended.outcome, crate::apply::Outcome::Deployed | crate::apply::Outcome::LockedInPlace) && live_folder(&e.app_dir).as_deref() == Some(req.folder.as_str());
    if deployed_here && let Ok(Some(h)) = state.release_hash(&req.folder) {
        notes.note(state.set_current_hash(&h));
    }
    if ended.outcome == crate::apply::Outcome::Deployed {
        notes.note(state.set_last_deploy(&format!("{} {} {}", req.release, req.folder, req.seq)));
        // A healthy hotfix clears the machine's own lock (one with no end), bringing back any
        // lock of the operator's it had been set over.
        if req.hotfix && state.locked().ok().flatten().is_some_and(|l| l.until.is_none()) {
            notes.note(state.clear_own_lock(now));
        }
        if e.module.is_some() {
            prune_releases(&state, &e.app_dir.join("releases"), &req.folder, plan.previous.as_deref());
        } else {
            // Root deletes; the receiver forgets the hashes of what went. A refusal is noted,
            // so releases don't pile up unseen.
            match prune_sealed(p, &settings, env_name) {
                Ok(gone) => gone.iter().for_each(|name| state.forget_release(name)),
                Err(e) => notes.note(Err(Refused(format!("pruning old releases: {}", e.0)))),
            }
        }
    }
    if let Some(reason) = &ended.lock {
        stash_holding(&state, now, &mut notes);
        notes.note(state.lock(req.seq, None, reason));
    }
    notes.note(state.set_finished(req.seq, ended.outcome.as_str(), &ended.message));
    notes.note(state.set_last_attempt(&format!("{} {} {}", req.release, req.seq, ended.outcome.as_str())));
    if ended.idle && notes.0.is_empty() {
        notes.note(state.set_phase(Phase::Idle));
    }
    let _ = std::fs::remove_file(&req_path);
    let outcome = match ended.outcome {
        crate::apply::Outcome::Deployed => Outcome::Deployed,
        crate::apply::Outcome::Refused => Outcome::Refused,
        crate::apply::Outcome::RolledBack => Outcome::RolledBack,
        crate::apply::Outcome::LockedInPlace => Outcome::LockedInPlace,
        crate::apply::Outcome::RollbackFailed => Outcome::RollbackFailed,
    };
    if notes.0.is_empty() {
        return Ok(report(outcome, ended.message));
    }
    Ok(report(Outcome::Stuck, format!("{} (would have been {}); could not record: {}", ended.message, outcome.as_str(), notes.0.join("; "))))
}

/// The helper's verbs, for `apply::run`.
struct RealSteps<'a> {
    p: &'a Paths,
    env: &'a str,
    state: &'a EnvState,
    seq: u64,
    taken: i64,
}

impl crate::apply::Steps for RealSteps<'_> {
    fn root_install(&mut self) -> Result<(), Refused> {
        helper(self.p, &["root-install", self.env, &self.seq.to_string()]).map(|_| ())
    }
    fn root_restore(&mut self) -> Result<(), Refused> {
        helper(self.p, &["root-restore", self.env, &self.seq.to_string()]).map(|_| ())
    }
    fn module_restore(&mut self) -> Result<(), Refused> {
        helper(self.p, &["module-restore", self.env, &self.seq.to_string()]).map(|_| ())
    }
    fn preflight(&mut self, f: &str) -> Result<String, Refused> {
        helper(self.p, &["preflight", self.env, f])
    }
    fn may_stop(&mut self) -> Result<(), Refused> {
        let settings = Settings::load(&self.p.settings)?;
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
        match crate::quiet::quiet_until(&settings.env(self.env)?.quiet, now)? {
            Some(until) => refuse(format!("quiet hours began before it could stop (until {})", gshank_statement::format_time(until as u64))),
            None => Ok(()),
        }
    }
    fn stop(&mut self) -> Result<(), Refused> {
        helper(self.p, &["stop", self.env]).map(|_| ())
    }
    fn snapshot(&mut self) -> Result<i64, Refused> {
        helper(self.p, &["snapshot", self.env, &self.taken.to_string()]).map(|_| self.taken)
    }
    fn switch(&mut self, f: &str) -> Result<(), Refused> {
        helper(self.p, &["switch", self.env, f]).map(|_| ())
    }
    fn install(&mut self, f: &str) -> Result<String, Refused> {
        helper(self.p, &["install", self.env, f])
    }
    fn start(&mut self) -> Result<(), Refused> {
        helper(self.p, &["start", self.env]).map(|_| ())
    }
    fn health(&mut self, f: &str) -> Result<String, Refused> {
        helper(self.p, &["health", self.env, f])
    }
    fn restore(&mut self, t: i64) -> Result<(), Refused> {
        helper(self.p, &["restore", self.env, &t.to_string()]).map(|_| ())
    }
    fn timers(&mut self) -> Result<(), Refused> {
        helper(self.p, &["timers", self.env]).map(|_| ())
    }
    fn at(&mut self, step: &str) {
        let _ = self.state.set_applying(self.seq, step);
    }
    fn live(&mut self) -> Option<String> {
        Settings::load(&self.p.settings).ok().and_then(|s| s.env(self.env).ok().and_then(|e| live_folder(&e.app_dir)))
    }
}

/// Before the machine locks itself, set aside a timed lock of the operator's that still holds.
fn stash_holding(state: &EnvState, now: u64, notes: &mut Notes) {
    if let Ok(Some(l)) = state.locked()
        && l.holds(now)
        && l.until.is_some()
    {
        notes.note(state.stash_lock(&l));
    }
}

/// Keep the live release, the one before it, and the newest few others; delete the rest.
fn prune_releases(state: &EnvState, releases: &Path, live: &str, previous: Option<&str>) {
    let Ok(entries) = std::fs::read_dir(releases) else { return };
    let mut others: Vec<(SystemTime, String)> = entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            let m = e.metadata().ok()?;
            (m.is_dir() && name != live && Some(name.as_str()) != previous).then(|| (m.modified().unwrap_or(SystemTime::UNIX_EPOCH), name))
        })
        .collect();
    others.sort();
    others.reverse();
    for (_, name) in others.into_iter().skip(KEEP_OTHER_RELEASES) {
        if std::fs::remove_dir_all(releases.join(&name)).is_ok() {
            state.forget_release(&name);
        }
    }
}

/// `add-key` (docs/passkey-add.md): a passkey the approver approved from the phone. The form and
/// window are checked here so a stale one fails early; the root helper checks everything
/// again, the touch included, and is the only one that writes the key.
fn add_key(p: &Paths, input: &mut impl BufRead, now: u64) -> Result<Report, Refused> {
    let h = read_header(input)?;
    let a = gshank_statement::AddKey::parse(&h.statement).map_err(|e| Refused(format!("add-key: {e}")))?;
    a.check_fresh(now).map_err(|e| Refused(format!("add-key: {e}")))?;
    let approval = h.approval.ok_or_else(|| Refused("add-key needs the approver's passkey approval".into()))?;
    let body = serde_json::to_vec(&serde_json::json!({ "statement": h.statement, "approval": approval })).map_err(|e| Refused(e.to_string()))?;
    let out = helper_with(p, &["add-key"], Some(&body))?;
    Ok(report(Outcome::KeyAdded, clean(out.trim())))
}

/// `root-step` (docs/root-step.md): a root step the approver approved, with a `git bundle` of its
/// commit as the body (`artifact_bytes` long). Checked here so a wrong or stale one fails at
/// once, then kept in `<waiting>/.root-step/` for `gshank-apply-root run <n>`, which checks
/// it all again as root. One waits per machine: a newer one replaces it.
fn root_step(p: &Paths, input: &mut impl BufRead, now: u64) -> Result<Report, Refused> {
    use crate::rootstep::{MAX_BUNDLE, WAITING_DIR};
    use std::os::unix::fs::DirBuilderExt;
    let h = read_header(input)?;
    if h.artifact_bytes == 0 || h.artifact_bytes > MAX_BUNDLE {
        return refuse(format!("the bundle must be 1 to {MAX_BUNDLE} bytes"));
    }
    let settings = Settings::load(&p.settings)?;
    let s = gshank_statement::RootStep::parse(&h.statement).map_err(|e| Refused(format!("root-step: {e}")))?;
    if s.host != settings.host {
        return refuse(format!("root-step: the step is for {}, not {}", s.host, settings.host));
    }
    let root = settings.root.as_ref().ok_or_else(|| Refused("root-step: this machine takes no root steps (envs.toml has no [root])".into()))?;
    // root's own list, checked before the bundle is taken; the checker checks it again.
    if let Some(why) = root.project_refusal(&s.project) {
        return refuse(format!("root-step: {why}"));
    }
    let approval = h.approval.as_ref().ok_or_else(|| Refused("root-step needs the approver's passkey approval".into()))?;
    let keys: Vec<String> = settings.root_approvers(now).into_iter().map(|k| k.key).collect();
    crate::passkey::verify(&h.statement, approval, &root.origin, &keys).map_err(|e| Refused(format!("root-step: {}", e.0)))?;
    s.check_fresh(now).map_err(|e| Refused(format!("root-step: {e}")))?;

    let io = |e: std::io::Error| Refused(format!("cannot keep the root step: {e}"));
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&p.waiting).map_err(io)?;
    let tmp = p.waiting.join(format!("{WAITING_DIR}.new-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::DirBuilder::new().mode(0o700).create(&tmp).map_err(io)?;
    let kept = receive(input, &tmp.join("bundle"), h.artifact_bytes).and_then(|()| {
        std::fs::write(tmp.join("statement"), &h.statement).map_err(io)?;
        let a = serde_json::to_string(approval).map_err(|e| Refused(format!("cannot keep the approval: {e}")))?;
        std::fs::write(tmp.join("approval.json"), a).map_err(io)?;
        let dir = p.waiting.join(WAITING_DIR);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::rename(&tmp, &dir).map_err(io)
    });
    if let Err(e) = kept {
        let _ = std::fs::remove_dir_all(&tmp);
        return Err(e);
    }
    Ok(Report {
        outcome: Outcome::RootStepWaiting,
        // No code here: this message reaches the asking agent, and the code is for the operator to
        // carry from their phone's page.
        message: format!(
            "root step {} ({} {}) is waiting for you on {}: run sudo gshank-apply-root run and type the short code from the step's page",
            s.step, s.project, s.script, settings.host,
        ),
        detail: Some(serde_json::json!({ "step": s.step, "until": s.not_after })),
    })
}

/// Run the root helper and return its output; the last line of its stderr explains a failure.
fn helper(p: &Paths, args: &[&str]) -> Result<String, Refused> {
    helper_with(p, args, None)
}

fn helper_with(p: &Paths, args: &[&str], input: Option<&[u8]>) -> Result<String, Refused> {
    let (prog, pre) = p.helper.split_first().ok_or_else(|| Refused("no root helper configured".into()))?;
    let (status, out, err) =
        crate::run_capped_with(Command::new(prog).args(pre).args(args), MAX_HELPER_OUTPUT, input).map_err(|e| Refused(format!("cannot run the root helper: {e}")))?;
    if status.success() {
        return Ok(out);
    }
    let last = err.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("no message");
    refuse(format!("helper {} failed: {}", args[0], clean(last)))
}

fn clean(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(300).collect()
}

/// Lock-free, so it answers during a deploy.
fn status(p: &Paths, now: u64) -> Result<Report, Refused> {
    let settings = Settings::load(&p.settings)?;
    let mut lines = vec![];
    let mut envs = serde_json::Map::new();
    for (name, env) in &settings.env {
        let st = EnvState::peek(&p.state, name);
        let lock = st.locked()?.filter(|l| l.holds(now));
        envs.insert(
            name.clone(),
            serde_json::json!({
                "app": env.app,
                "gated": env.gated,
                "current_hash": st.current_hash()?,
                "live": live_folder(&env.app_dir),
                "locked": lock.as_ref().map(|l| serde_json::json!({"seq": l.seq, "until": l.until, "reason": l.reason})),
                "frozen": frozen(&p.freeze, name),
                "idle": st.phase()? == Phase::Idle,
                "last_attempt": st.last_attempt()?,
                // A deploy the machine is applying on its own, and the last one it finished
                // (docs/receiver-wiring.md, "State and reporting").
                "applying": st.applying()?.filter(|_| st.phase().ok() == Some(Phase::Applying)).map(|(seq, step)| serde_json::json!({"seq": seq, "step": step})),
                "outcome": st.finished()?,
                // A root change waiting for the operator on this machine (docs/apply-root.md);
                // `expired` once its 24 hours are up (the next deploy or cancel records it).
                "waiting_root": st.waiting()?.map(|(seq, until)| serde_json::json!({"seq": seq, "wait_until": until, "expired": now >= until})),
                // The env's quiet hours, by the machine's own clock: quiet until when, if now,
                // and when the next window starts (for the approval page's summary line).
                "quiet": serde_json::json!({
                    "until": crate::quiet::quiet_until(&env.quiet, now as i64).ok().flatten(),
                    "next_start": crate::quiet::next_quiet_start(&env.quiet, now as i64),
                }),
                // The longest a deploy may take, without the state copy (the root helper
                // measures that): the server holds a deploy that would run into quiet hours.
                "max_apply_secs": max_apply_secs(env, 0),
            }),
        );
        let locked = match st.locked()? {
            Some(l) if l.holds(now) => format!("locked by {} ({})", l.seq, l.reason),
            _ => "unlocked".into(),
        };
        let frozen = if frozen(&p.freeze, name) { ", FROZEN" } else { "" };
        let keys = if env.gated { format!("; passkeys {}", env.passkeys.iter().map(|k| crate::passkey::fingerprint(k)).collect::<Vec<_>>().join(", ")) } else { String::new() };
        lines.push(format!(
            "{name}: live {}, recorded {}; {locked}{frozen}; phase {:?}; last attempt: {}{keys}",
            live_folder(&env.app_dir).unwrap_or_else(|| "nothing".into()),
            st.current_hash()?.unwrap_or_else(|| "nothing".into()),
            st.phase()?,
            st.last_attempt()?.unwrap_or_else(|| "none".into())
        ));
    }
    // Passkeys added from the phone (docs/passkey-add.md), apart from those pinned by hand.
    let added: Vec<serde_json::Value> = settings
        .added
        .keys
        .iter()
        .map(|k| serde_json::json!({ "fingerprint": crate::passkey::fingerprint(&k.key), "name": k.name, "added_at": k.added_at, "active_from": k.active_from, "active": now >= k.active_from }))
        .collect();
    for k in &settings.added.keys {
        let when = if now >= k.active_from { "active".to_string() } else { format!("waiting until {}", gshank_statement::format_time(k.active_from)) };
        lines.push(format!("added passkey {} ({}): {when}", crate::passkey::fingerprint(&k.key), clean(&k.name)));
    }
    if let Some(e) = &settings.added_error {
        lines.push(format!("added passkeys can't be read, so none count: {}", clean(e)));
    }
    let last_seq = EnvState::peek(&p.state, "").last_seq()?;
    // The root step waiting here for `gshank-apply-root run`, if any: the server asks before it
    // takes a new request for this host (docs/root-step-hosts.md §3). The checker removes it
    // once shown.
    let root_step = crate::rootstep::waiting_statement(&p.waiting)
        .and_then(|t| gshank_statement::RootStep::parse(&t).ok())
        .map(|s| serde_json::json!({ "step": s.step, "project": s.project, "script": s.script, "until": s.not_after, "expired": now >= s.not_after }));
    if let Some(r) = &root_step {
        lines.push(format!(
            "root step {} ({}'s {}) waits for gshank-apply-root run",
            r["step"],
            clean(r["project"].as_str().unwrap_or("")),
            clean(r["script"].as_str().unwrap_or(""))
        ));
    }
    // How the last root steps ended here, from root's own record: the server closes them.
    let done = crate::rootstep::read_endings(&p.root_steps_done, p.root_requests.then_some(0));
    // The projects whose root steps this host takes, so the server refuses another's when it is
    // asked for, not here after it is approved. Null: no list (any project, or no [root]).
    let root_projects = settings.root.as_ref().and_then(|r| r.projects.clone());
    Ok(Report {
        outcome: Outcome::Status,
        message: lines.join("\n"),
        detail: Some(
            serde_json::json!({ "host": settings.host, "last_seq": last_seq, "envs": envs, "added_keys": added, "added_error": settings.added_error, "root_step": root_step, "root_steps_done": done, "root_projects": root_projects, "takes_root": settings.root.is_some() }),
        ),
    })
}

/// `cancel <env> <seq>`: drop the root change waiting for the operator on env `<env>`, if `<seq>`
/// is the one waiting (the web page's Cancel button, docs/apply-root.md). Nothing was
/// installed, so the env just goes back to idle.
fn cancel(p: &Paths, args: &str, now: u64) -> Result<Report, Refused> {
    let (env_name, seq) = args.split_once(' ').ok_or_else(|| Refused("usage: cancel <env> <seq>".into()))?;
    let seq: u64 = seq.trim().parse().map_err(|_| Refused("usage: cancel <env> <seq>".into()))?;
    let settings = Settings::load(&p.settings)?;
    settings.env(env_name)?;
    let state = EnvState::open(&p.state, env_name)?;
    match state.waiting()? {
        Some((s, _)) if s == seq => {}
        Some((s, _)) => return refuse(format!("{env_name} is waiting on seq {s}, not {seq}")),
        None => return refuse(format!("{env_name} has no root change waiting")),
    }
    let _ = now;
    state.set_finished(seq, "dropped", "cancelled before it was applied; nothing was installed")?;
    let _ = std::fs::remove_dir_all(p.waiting.join(env_name));
    state.set_phase(Phase::Idle)?;
    if let Some(a) = state.last_attempt()?
        && let Some((rel, rest)) = a.split_once(' ')
        && rest.starts_with(&format!("{seq} "))
    {
        let _ = state.set_last_attempt(&format!("{rel} {seq} dropped"));
    }
    Ok(report(Outcome::Dropped, format!("{env_name}: the waiting root change (seq {seq}) was cancelled; nothing was installed")))
}

/// After the operator has made an env healthy by hand (runbook: "A deploy stopped halfway"),
/// record what the `current` link now names and mark the env idle. The env stays locked:
/// unlocking is the operator's sign-off, with their passkey. Only on this machine, never over ssh.
fn repair(p: &Paths, env_name: &str) -> Result<Report, Refused> {
    let settings = Settings::load(&p.settings)?;
    let env = settings.env(env_name)?;
    let state = EnvState::open(&p.state, env_name)?;
    // A root change still waiting is dropped: repair means "what's live now is the truth".
    if let Some((seq, _)) = state.waiting()? {
        state.set_finished(seq, "dropped", "dropped by repair before it was applied; nothing was installed")?;
        let _ = std::fs::remove_dir_all(p.waiting.join(env_name));
    }
    let folder = live_folder(&env.app_dir).ok_or_else(|| Refused(format!("{} has no current release", env.app_dir.display())))?;
    // A Greenshank release has the fingerprint recorded when it was unpacked. A release
    // placed by hand (its manifest says so) has none: what's installed is then "nothing",
    // as before the first Greenshank deploy, which is what the build host's next statement replaces.
    // A module env's release is live only if its module file is: a deploy cut off between
    // the switch and the install, or a failed first deploy, leaves `current` naming a module
    // that isn't there. Recording nothing makes the build host's next statement send it again.
    let module_live = env.module.as_ref().is_none_or(|m| {
        let want = std::fs::read(env.app_dir.join("releases").join(&folder).join(m.from()));
        let have = std::fs::read(m.path());
        matches!((want, have), (Ok(w), Ok(h)) if w == h)
    });
    let hash = match state.release_hash(&folder)? {
        Some(_) if !module_live => {
            state.clear_current_hash()?;
            "its module isn't the live one, so no fingerprint".to_string()
        }
        Some(h) => {
            state.set_current_hash(&h)?;
            h
        }
        None => match crate::helper::read_manifest(&env.app_dir.join("releases").join(&folder)) {
            Ok(m) if m.hand_placed => {
                state.clear_current_hash()?;
                "placed by hand, so no fingerprint".to_string()
            }
            Ok(_) => return refuse(format!("no recorded fingerprint for {folder}, and its manifest doesn't say it was placed by hand; set current_hash by hand (runbook)")),
            Err(e) => return refuse(format!("no recorded fingerprint for {folder}, and its manifest can't be read ({}); set current_hash by hand (runbook)", e.0)),
        },
    };
    state.set_phase(Phase::Idle)?;
    // The failed attempt is dealt with: say so, so its alert resolves.
    if let Some(a) = state.last_attempt()? {
        let mut f = a.split(' ');
        if let (Some(rel), Some(seq)) = (f.next(), f.next()) {
            state.set_last_attempt(&format!("{rel} {seq} repaired"))?;
        }
    }
    let lock = if state.locked()?.is_some() { "; still locked until you unlock it" } else { "" };
    Ok(report(Outcome::Repaired, format!("{env_name}: recorded {folder} ({hash}) as live and idle{lock}")))
}

/// A label value for the Prometheus text format: `\`, `"` and newline get a backslash in
/// front, as the format requires; any other control byte (NUL, tabs, DEL) is replaced by
/// U+FFFD, because the format defines no escape for them and a replacement shows in the monitoring
/// that something was dropped, where a drop would hide it. Nothing else changes.
fn label(v: &str) -> String {
    let mut o = String::with_capacity(v.len());
    for c in v.chars() {
        match c {
            '\\' => o.push_str("\\\\"),
            '"' => o.push_str("\\\""),
            '\n' => o.push_str("\\n"),
            c if c.is_control() => o.push('\u{fffd}'),
            c => o.push(c),
        }
    }
    o
}

/// Metrics for the monitoring host's Prometheus to read straight from this machine (design §4.5). Written
/// after every command and by a local timer; lock-free; best effort.
fn write_metrics(p: &Paths, settings: &Settings, now: u64) {
    let mut deploy = String::from("# HELP greenshank_receiver_last_deploy_info The last healthy deploy.\n# TYPE greenshank_receiver_last_deploy_info gauge\n");
    let mut attempt = String::from("# HELP greenshank_receiver_last_attempt_info The last deploy attempt and its outcome.\n# TYPE greenshank_receiver_last_attempt_info gauge\n");
    let mut live = String::from("# HELP greenshank_receiver_live_info The release folder `current` points at now.\n# TYPE greenshank_receiver_live_info gauge\n");
    let mut applying = String::from(
        "# HELP greenshank_receiver_applying 1 while a deploy to the env is being applied (units may be stopped: silence their staleness alerts).\n# TYPE greenshank_receiver_applying gauge\n",
    );
    let mut waiting = String::from(
        "# HELP greenshank_receiver_waiting_root 1 while a root change waits for the operator to run gshank-apply-root (not an alert by itself).\n# TYPE greenshank_receiver_waiting_root gauge\n",
    );
    let mut locked =
        String::from("# HELP greenshank_receiver_locked 1 while deploys to the env are refused (locked, frozen or stopped halfway).\n# TYPE greenshank_receiver_locked gauge\n");
    let build = format!(
        "# HELP greenshank_receiver_build_info The receiver's version, release and commit.\n# TYPE greenshank_receiver_build_info gauge\ngreenshank_receiver_build_info{{version=\"{}\",release=\"{}\",commit=\"{}\"}} 1\n",
        label(VERSION),
        label(RELEASE),
        label(COMMIT)
    );
    for (name, env) in &settings.env {
        let st = EnvState::peek(&p.state, name);
        let env_label = label(name);
        if let Ok(Some(last)) = st.last_deploy()
            && let [rel, commit, art, seq] = last.split(' ').collect::<Vec<_>>()[..]
        {
            deploy.push_str(&format!(
                "greenshank_receiver_last_deploy_info{{env=\"{env_label}\",release=\"{}\",commit=\"{}\",artifact=\"{}\",seq=\"{}\"}} 1\n",
                label(rel),
                label(commit),
                label(art),
                label(seq)
            ));
        }
        if let Ok(Some(a)) = st.last_attempt()
            && let [rel, seq, outcome] = a.split(' ').collect::<Vec<_>>()[..]
        {
            attempt.push_str(&format!(
                "greenshank_receiver_last_attempt_info{{env=\"{env_label}\",release=\"{}\",seq=\"{}\",outcome=\"{}\"}} 1\n",
                label(rel),
                label(seq),
                label(outcome)
            ));
        }
        let folder: String = live_folder(&env.app_dir).unwrap_or_else(|| "none".into()).chars().filter(|c| c.is_ascii_alphanumeric() || "._+-".contains(*c)).collect();
        live.push_str(&format!("greenshank_receiver_live_info{{env=\"{env_label}\",folder=\"{}\"}} 1\n", label(&folder)));
        let is_locked = frozen(&p.freeze, name) || st.locked().ok().flatten().is_some_and(|l| l.holds(now)) || st.phase().map(|ph| ph.blocks_machine()).unwrap_or(true);
        locked.push_str(&format!("greenshank_receiver_locked{{env=\"{env_label}\"}} {}\n", u8::from(is_locked)));
        applying.push_str(&format!("greenshank_receiver_applying{{env=\"{env_label}\"}} {}\n", u8::from(st.phase().ok() == Some(Phase::Applying))));
        waiting.push_str(&format!("greenshank_receiver_waiting_root{{env=\"{env_label}\"}} {}\n", u8::from(st.phase().ok() == Some(Phase::WaitingRoot))));
    }
    let machine = EnvState::peek(&p.state, "");
    let last_seq = machine.last_seq().unwrap_or(0);
    let attempts = machine.deploy_attempts().unwrap_or(0);
    let o = format!(
        "{deploy}{attempt}{live}{locked}{applying}{waiting}{build}# HELP greenshank_receiver_deploy_attempts Deploy statements this machine has accepted, ever (never goes down).\n# TYPE greenshank_receiver_deploy_attempts counter\ngreenshank_receiver_deploy_attempts {attempts}\n# HELP greenshank_receiver_last_seq The highest sequence number used on this machine.\n# TYPE greenshank_receiver_last_seq gauge\ngreenshank_receiver_last_seq {last_seq}\n# HELP greenshank_receiver_metrics_written_timestamp_seconds When this file was written; alert if it goes stale.\n# TYPE greenshank_receiver_metrics_written_timestamp_seconds gauge\ngreenshank_receiver_metrics_written_timestamp_seconds {now}\n"
    );
    // Remove any stale temp file first (never follows a link), then create it new and
    // never through a link, so a planted symlink is replaced by the rename, not written
    // through. Readable by node_exporter whatever our umask.
    let tmp = p.metrics.with_extension("prom.tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut f = match std::fs::OpenOptions::new().create_new(true).write(true).mode(0o644).custom_flags(libc::O_NOFOLLOW).open(&tmp) {
        Ok(f) => f,
        Err(_) => return,
    };
    if f.write_all(o.as_bytes()).is_ok() && f.sync_all().is_ok() {
        let _ = std::fs::rename(&tmp, &p.metrics);
    }
}

pub fn write_report(out: &mut impl Write, r: &Report) {
    let _ = writeln!(out, "{}", serde_json::to_string(r).unwrap_or_default());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths_in(dir: &Path) -> Paths {
        Paths {
            waiting: dir.join("waiting"),
            live_root: format!("{}/live/", dir.display()),
            settings: dir.join("envs.toml"),
            state: dir.join("state"),
            freeze: dir.join("freeze"),
            incoming: dir.join("incoming"),
            metrics: dir.join("metrics.prom"),
            helper: vec![],
            run_dir: dir.join("run"),
            root_requests: true,
            sealing: dir.join("sealing"),
            root_steps_done: dir.join("root-steps/done.json"),
            seal_here: None,
        }
    }

    fn no_input() -> std::io::Cursor<Vec<u8>> {
        std::io::Cursor::new(Vec::new())
    }

    #[test]
    fn an_unknown_command_is_refused_naming_it() {
        let tmp = tempfile::tempdir().unwrap();
        let r = serve(&paths_in(tmp.path()), "wipe", &mut no_input(), 0, true);
        assert_eq!(r.outcome, Outcome::Refused);
        assert_eq!(r.message, "unknown command \"wipe\"");
    }

    #[test]
    fn a_repair_request_over_ssh_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        for command in ["repair web", "repair"] {
            let r = serve(&paths_in(tmp.path()), command, &mut no_input(), 0, true);
            assert_eq!(r.outcome, Outcome::Refused);
            assert_eq!(r.message, "repair can only be run on this machine, not over ssh");
        }
    }

    #[test]
    fn a_cancel_missing_its_sequence_is_refused_with_usage() {
        let tmp = tempfile::tempdir().unwrap();
        for command in ["cancel web", "cancel web notanumber"] {
            let r = serve(&paths_in(tmp.path()), command, &mut no_input(), 0, true);
            assert_eq!(r.outcome, Outcome::Refused);
            assert_eq!(r.message, "usage: cancel <env> <seq>");
        }
    }

    #[test]
    fn a_lock_with_no_header_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let r = serve(&paths_in(tmp.path()), "lock", &mut no_input(), 0, true);
        assert_eq!(r.outcome, Outcome::Refused);
        assert_eq!(r.message, "the request header is missing, unfinished or too long");
    }

    #[test]
    fn the_outcomes_are_snake_case_json_and_detail_is_omitted_when_absent() {
        let cases = [
            (Outcome::Refused, "refused"),
            (Outcome::Accepted, "accepted"),
            (Outcome::Deployed, "deployed"),
            (Outcome::RolledBack, "rolled_back"),
            (Outcome::LockedInPlace, "locked_in_place"),
            (Outcome::RollbackFailed, "rollback_failed"),
            (Outcome::Stuck, "stuck"),
            (Outcome::Locked, "locked"),
            (Outcome::Unlocked, "unlocked"),
            (Outcome::Status, "status"),
            (Outcome::Repaired, "repaired"),
            (Outcome::Metrics, "metrics"),
            (Outcome::Dropped, "dropped"),
        ];
        for (outcome, name) in cases {
            assert_eq!(serde_json::to_value(report(outcome, "x")).unwrap()["outcome"], name);
        }
        let plain = serde_json::to_string(&report(Outcome::Refused, "no")).unwrap();
        assert!(!plain.contains("detail"), "{plain}");
        let with = Report { outcome: Outcome::Status, message: "s".into(), detail: Some(serde_json::json!({"a": 1})) };
        assert!(serde_json::to_string(&with).unwrap().contains("\"detail\""));
    }

    #[test]
    fn an_artifact_that_ends_early_is_refused_saying_how_far_it_got() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("artifact-1.tar.zst");
        let r = receive(&mut std::io::Cursor::new(vec![1, 2, 3]), &path, 10);
        assert!(matches!(&r, Err(Refused(m)) if m == "artifact ended after 3 of 10 bytes"), "{r:?}");
    }

    #[test]
    fn a_full_artifact_is_written_to_a_private_file() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("artifact-1.tar.zst");
        receive(&mut std::io::Cursor::new(vec![1u8, 2, 3]), &path, 3).unwrap();
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::symlink_metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    }

    fn write_release_manifest(dir: &Path, json: &str) {
        std::fs::create_dir_all(dir.join(".gshank")).unwrap();
        std::fs::write(dir.join(".gshank/release.json"), json).unwrap();
    }

    fn root_release(dir: &Path, dest: &str, bytes: &[u8], sha: &str) {
        std::fs::create_dir_all(dir.join(".gshank/root")).unwrap();
        std::fs::write(dir.join(".gshank/root/0"), bytes).unwrap();
        write_release_manifest(dir, &format!(r#"{{"root":[{{"dest":"{dest}","sha256":"{sha}"}}]}}"#));
    }

    #[test]
    fn a_release_without_release_json_ships_no_root_files() {
        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(declared_root(tmp.path()).unwrap(), Vec::<RootFile>::new());
        write_release_manifest(tmp.path(), "{}");
        assert_eq!(declared_root(tmp.path()).unwrap(), Vec::<RootFile>::new());
    }

    #[test]
    fn a_valid_root_list_is_read_back() {
        let tmp = tempfile::tempdir().unwrap();
        root_release(tmp.path(), "/etc/x.conf", b"hello", sha256_hex(b"hello").as_str());
        let files = declared_root(tmp.path()).unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].dest, "/etc/x.conf");
    }

    #[test]
    fn a_root_file_listed_twice_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        write_release_manifest(
            tmp.path(),
            r#"{"root":[{"dest":"/etc/x.conf","sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"},{"dest":"/etc/x.conf","sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}]}"#,
        );
        let e = declared_root(tmp.path()).unwrap_err();
        assert_eq!(e.0, "the release lists the root file /etc/x.conf twice");
    }

    #[test]
    fn a_root_file_without_a_proper_sha256_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        write_release_manifest(tmp.path(), r#"{"root":[{"dest":"/etc/x.conf","sha256":"nothex"}]}"#);
        let e = declared_root(tmp.path()).unwrap_err();
        assert_eq!(e.0, "the release's root file /etc/x.conf has no proper sha256");
    }

    #[test]
    fn a_release_json_that_is_a_link_is_refused_not_followed() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join(".gshank")).unwrap();
        std::fs::write(tmp.path().join("outside.json"), "{}").unwrap();
        std::os::unix::fs::symlink(tmp.path().join("outside.json"), tmp.path().join(".gshank/release.json")).unwrap();
        let e = declared_root(tmp.path()).unwrap_err();
        assert!(e.0.contains("release.json"), "{}", e.0);
    }

    #[test]
    fn declared_migrations_mean_the_migrations_key_is_a_string() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(!declared_migrates(tmp.path()).unwrap());
        write_release_manifest(tmp.path(), r#"{"migrations": 3}"#);
        assert!(!declared_migrates(tmp.path()).unwrap());
        write_release_manifest(tmp.path(), r#"{"migrations": "2025-10-21"}"#);
        assert!(declared_migrates(tmp.path()).unwrap());
    }

    fn env_settings(root_paths_toml: &str) -> EnvSettings {
        toml::from_str(&format!("app = \"demo\"\napp_dir = \"/x/app\"\ngated = false\n{root_paths_toml}")).unwrap()
    }

    const ALLOW_X: &str = "[[root_paths]]\npath = \"/etc/x.conf\"\nkind = \"unit\"\nowner = \"root\"\ngroup = \"root\"\nmode = \"0644\"\n";

    fn root_changes_in(tmp: &tempfile::TempDir, env: &EnvSettings) -> Result<Vec<String>, Refused> {
        root_release(tmp.path(), "/etc/x.conf", b"new content", sha256_hex(b"new content").as_str());
        root_changes(env, tmp.path(), &format!("{}/live/", tmp.path().display()))
    }

    #[test]
    fn a_root_file_the_env_has_not_allowed_is_refused_with_the_fix() {
        let tmp = tempfile::tempdir().unwrap();
        let e = root_changes_in(&tmp, &env_settings("")).unwrap_err();
        assert!(e.0.starts_with("the release asks to write /etc/x.conf, and this env has no root_paths entry for it."), "{}", e.0);
        assert!(e.0.contains("root_paths"), "{}", e.0);
    }

    #[test]
    fn a_root_file_missing_from_the_release_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join(".gshank")).unwrap();
        write_release_manifest(tmp.path(), &format!(r#"{{"root":[{{"dest":"/etc/x.conf","sha256":"{}"}}]}}"#, sha256_hex(b"new content")));
        let e = root_changes(&env_settings(ALLOW_X), tmp.path(), &format!("{}/live/", tmp.path().display())).unwrap_err();
        assert!(e.0.starts_with("root file /etc/x.conf is missing from the release"), "{}", e.0);
    }

    #[test]
    fn a_root_file_whose_bytes_miss_their_sha_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        root_release(tmp.path(), "/etc/x.conf", b"new content", sha256_hex(b"other").as_str());
        let e = root_changes(&env_settings(ALLOW_X), tmp.path(), &format!("{}/live/", tmp.path().display())).unwrap_err();
        assert_eq!(e.0, "root file /etc/x.conf doesn't match its sha256 in the release");
    }

    #[test]
    fn a_root_file_that_is_not_text_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        root_release(tmp.path(), "/etc/x.conf", b"\0bin", sha256_hex(b"\0bin").as_str());
        let e = root_changes(&env_settings(ALLOW_X), tmp.path(), &format!("{}/live/", tmp.path().display())).unwrap_err();
        assert!(e.0.starts_with("root file /etc/x.conf:"), "{}", e.0);
        assert!(e.0.contains("not printable ASCII"), "{}", e.0);
    }

    #[test]
    fn an_unchanged_live_file_is_not_a_change_but_a_missing_or_differing_one_is() {
        let tmp = tempfile::tempdir().unwrap();
        let env = env_settings(ALLOW_X);
        std::fs::create_dir_all(tmp.path().join("live/etc")).unwrap();
        std::fs::write(tmp.path().join("live/etc/x.conf"), b"new content").unwrap();
        assert!(root_changes_in(&tmp, &env).unwrap().is_empty());
        std::fs::remove_file(tmp.path().join("live/etc/x.conf")).unwrap();
        assert_eq!(root_changes_in(&tmp, &env).unwrap(), vec!["/etc/x.conf"]);
        std::fs::write(tmp.path().join("live/etc/x.conf"), b"old content").unwrap();
        assert_eq!(root_changes_in(&tmp, &env).unwrap(), vec!["/etc/x.conf"]);
    }

    #[test]
    fn a_timer_counts_as_two_stops_and_state_grows_the_budget() {
        let none = env_settings("");
        let service = env_settings("[[units]]\nname = \"web.service\"\n");
        let timer = env_settings("[[units]]\nname = \"web.timer\"\n");
        assert_eq!(max_apply_secs(&service, 0) - max_apply_secs(&none, 0), 240);
        assert_eq!(max_apply_secs(&timer, 0) - max_apply_secs(&service, 0), 240);
        assert_eq!(max_apply_secs(&none, 50 << 20), max_apply_secs(&none, 0) + 1);
    }

    #[test]
    fn a_tab_or_del_in_a_metric_label_becomes_the_replacement_char() {
        assert_eq!(label("a\tb\u{7f}c"), "a\u{fffd}b\u{fffd}c");
    }

    #[test]
    fn a_helper_failure_line_is_cleaned_of_control_bytes_and_capped() {
        assert_eq!(clean("a\u{1b}b\nc"), "abc");
        assert_eq!(clean(&"x".repeat(350)).len(), 300);
    }
}
