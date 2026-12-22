//! `gshank-apply-root`'s logic (docs/apply-root.md §6): copy what the receiver kept for a
//! waiting root change into root's own folder, check the operator's approval itself, and work out
//! the screen he confirms on. The program (bin/gshank-apply-root.rs) does the terminal and
//! starts the deploy.
//!
//! It trusts `envs.toml`, its own copies and record, and the passkey signature. Everything
//! in the receiver's `waiting/` folder is gshank-recv's and is read only to be copied.

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};

use gshank_statement::{Deploy, Statement};
use serde::{Deserialize, Serialize};

use crate::Refused;
use crate::passkey::Assertion;
use crate::settings::{EnvSettings, Settings};

/// How long an approval stays good for a root change, from its signed `not_before`.
pub const APPROVAL_SECS: u64 = crate::serve::WAIT_ROOT_SECS;

/// The largest artifact copied (as the receiver's own limit).
const MAX_ARTIFACT: u64 = 1 << 30;

fn io(what: &str, e: std::io::Error) -> Refused {
    Refused(format!("{what}: {e}"))
}

pub(crate) fn open_at(dir: Option<&OwnedFd>, path: &str, flags: libc::c_int) -> Result<OwnedFd, Refused> {
    let c = std::ffi::CString::new(path).map_err(|_| Refused(format!("{path}: bad name")))?;
    // SAFETY: a valid C string and dirfd (or AT_FDCWD); the result is checked.
    let r = unsafe { libc::openat(dir.map_or(libc::AT_FDCWD, |d| d.as_raw_fd()), c.as_ptr(), flags | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
    if r < 0 {
        return Err(io(path, std::io::Error::last_os_error()));
    }
    // SAFETY: a fresh fd we own.
    Ok(unsafe { OwnedFd::from_raw_fd(r) })
}

/// Open one of gshank-recv's kept files for reading: a regular file, reached without links,
/// that can't block.
pub(crate) fn open_kept(dir: &OwnedFd, name: &str) -> Result<File, Refused> {
    let f = File::from(open_at(Some(dir), name, libc::O_RDONLY | libc::O_NONBLOCK)?);
    if !f.metadata().map_err(|e| io(name, e))?.is_file() {
        return Err(Refused(format!("{name} isn't a plain file")));
    }
    Ok(f)
}

/// What was copied: the statement and approval (small, in memory) and the artifact's hash.
pub struct Copied {
    pub statement: String,
    pub approval: Assertion,
    /// `blake3:<hex>` of the copied artifact.
    pub artifact_hash: String,
}

/// Copy `<waiting>/<env>/{artifact,statement,approval.json}` into `to` (a fresh folder of
/// root's), never through a link, capped, hashing the artifact as it goes. Everything after
/// this reads only the copies.
pub fn copy_waiting(waiting: &Path, env: &str, to: &Path) -> Result<Copied, Refused> {
    let w = open_at(None, &waiting.display().to_string(), libc::O_RDONLY | libc::O_DIRECTORY)?;
    let d = open_at(Some(&w), env, libc::O_RDONLY | libc::O_DIRECTORY).map_err(|_| Refused(format!("{env} has no root change waiting")))?;
    let (statement, approval, artifact_hash) = copy_inputs(&d, to)?;
    let approval = approval.ok_or_else(|| Refused("no passkey approval was kept".into()))?;
    Ok(Copied { statement, approval, artifact_hash })
}

/// Copy the open folder `d`'s `statement`, `approval.json` (its JSON may be `null`) and
/// `artifact` into `to`, as [`copy_waiting`] describes: the statement, the approval if any, and
/// the copied artifact's `blake3:<hex>`. Shared with sealing (docs/sealed-releases.md).
pub(crate) fn copy_inputs(d: &OwnedFd, to: &Path) -> Result<(String, Option<Assertion>, String), Refused> {
    let read_small = |name: &str, cap: u64| -> Result<Vec<u8>, Refused> {
        let mut b = vec![];
        open_kept(d, name)?.take(cap + 1).read_to_end(&mut b).map_err(|e| io(name, e))?;
        if b.len() as u64 > cap {
            return Err(Refused(format!("{name} is too big")));
        }
        std::fs::write(to.join(name), &b).map_err(|e| io(name, e))?;
        Ok(b)
    };
    let statement = String::from_utf8(read_small("statement", 64 * 1024)?).map_err(|_| Refused("the statement isn't text".into()))?;
    let approval: Option<Assertion> = serde_json::from_slice(&read_small("approval.json", 64 * 1024)?).map_err(|e| Refused(format!("approval.json: {e}")))?;
    let mut src = open_kept(d, "artifact")?.take(MAX_ARTIFACT + 1);
    let mut out = std::fs::OpenOptions::new().write(true).create_new(true).open(to.join("artifact")).map_err(|e| io("artifact copy", e))?;
    let mut h = blake3::Hasher::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut total = 0u64;
    loop {
        let n = src.read(&mut buf).map_err(|e| io("artifact", e))?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > MAX_ARTIFACT {
            return Err(Refused("the artifact is too big".into()));
        }
        h.update(&buf[..n]);
        out.write_all(&buf[..n]).map_err(|e| io("artifact copy", e))?;
    }
    out.sync_all().map_err(|e| io("artifact copy", e))?;
    Ok((statement, approval, format!("blake3:{}", h.finalize().to_hex())))
}

/// apply-root's own record (root's): every seq it has used up on this machine (applied or
/// dropped), with when, kept 25 hours; the highest seq it applied per env; and the
/// sha256 it last wrote to each root path.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    #[serde(default)]
    pub used: Vec<(u64, u64)>,
    #[serde(default)]
    pub floor: std::collections::BTreeMap<String, u64>,
    #[serde(default)]
    pub wrote: std::collections::BTreeMap<String, String>,
    /// Which env each root file of the newer kinds belongs to (docs/root-kinds.md): written
    /// by that env's confirmed deploy, or taken on with `--adopt`. Never pruned.
    #[serde(default)]
    pub owner: std::collections::BTreeMap<String, String>,
    /// For those files: the live sha256 the operator was shown at the env's last confirm, so a
    /// failed install that put the old bytes back doesn't count as a change by someone else.
    #[serde(default)]
    pub shown: std::collections::BTreeMap<String, String>,
    /// The accounts each env's installs made, by name, with the id they got. Never pruned.
    #[serde(default)]
    pub accounts: std::collections::BTreeMap<String, RecordedAccount>,
    /// Root steps' nonces used up here (docs/root-step.md), each with the time it may be
    /// forgotten: its step's `not_after` and an hour. Run or failed, a nonce is never taken twice.
    /// Left out when empty, as is `step_commits`: an older apply-root (deny_unknown_fields)
    /// still reads a record that has never had a root step.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub step_nonces: Vec<(String, u64)>,
    /// The commit of the last step the approver confirmed here, per `<project>/<script>`: the
    /// next step's diff starts from it. Never pruned.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub step_commits: std::collections::BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedAccount {
    pub env: String,
    pub id: u32,
    pub group_only: bool,
}

impl Record {
    /// Take in the accounts the helper's installs listed in `<base>/<env>/<seq>/accounts-made.json`,
    /// oldest seq first, so a later install's id wins. Root's folders only.
    pub fn fold_accounts(&mut self, base: &Path) -> Result<(), Refused> {
        let Ok(envs) = std::fs::read_dir(base) else { return Ok(()) };
        for env in envs.flatten() {
            if !env.file_type().is_ok_and(|t| t.is_dir()) {
                continue;
            }
            let name = env.file_name().to_string_lossy().to_string();
            let mut seqs: Vec<(u64, PathBuf)> =
                std::fs::read_dir(env.path()).map(|r| r.flatten().filter_map(|d| Some((d.file_name().to_str()?.parse().ok()?, d.path()))).collect()).unwrap_or_default();
            seqs.sort();
            for (_, dir) in seqs {
                let p = dir.join(crate::rootinstall::ACCOUNTS_MADE);
                let b = match std::fs::read(&p) {
                    Ok(b) => b,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(e) => return Err(io(&p.display().to_string(), e)),
                };
                let made: Vec<crate::rootinstall::MadeAccount> = serde_json::from_slice(&b).map_err(|e| Refused(format!("{}: {e}", p.display())))?;
                for a in made {
                    self.accounts.insert(a.name, RecordedAccount { env: name.clone(), id: a.id, group_only: a.group_only });
                }
            }
        }
        Ok(())
    }
}

/// A name's (uid, gid) on the machine.
pub type IdsOf<'a> = dyn Fn(&str) -> Result<(Option<u32>, Option<u32>), Refused> + 'a;

/// For an `accounts` file about to be confirmed: the lines that make accounts, and the
/// existing accounts root's record says this env made (passed to the helper as
/// `accounts_ok`). Refused if a name is another env's in the record, or exists and isn't
/// this env's. `ids(name)` is the machine's (uid, gid) for the name.
pub fn account_preview(
    e: &crate::settings::EnvSettings,
    env: &str,
    record: &Record,
    dest: &str,
    bytes: &[u8],
    ids: &IdsOf<'_>,
) -> Result<(Vec<String>, Vec<crate::rootinstall::MadeAccount>), Refused> {
    use crate::rootkinds::AccountLine;
    let text = std::str::from_utf8(bytes).map_err(|_| Refused(format!("{dest}: not UTF-8")))?;
    let lines = crate::rootkinds::check_accounts(text, crate::rootkinds::AccountRules { accounts: &e.accounts, homes: &e.tmpfiles_dirs })
        .map_err(|r| Refused(format!("{dest}: {}", r.0)))?;
    let (mut new, mut ok) = (vec![], vec![]);
    for l in &lines {
        let (name, group_only) = match l {
            AccountLine::User { name, .. } => (name.as_str(), false),
            AccountLine::Group { name } => (name.as_str(), true),
        };
        let rec = record.accounts.get(name);
        if let Some(r) = rec.filter(|r| r.env != env) {
            return Err(Refused(format!("{dest}: account {name} belongs to env {} in root's record", r.env)));
        }
        match ids(name)? {
            (None, None) => new.push(name.to_string()),
            (u, g) => {
                let id = if group_only { g } else { u };
                let shape = if group_only { u.is_none() && g.is_some() } else { u.is_some() && g.is_some() };
                match rec {
                    Some(r) if shape && r.group_only == group_only && Some(r.id) == id => ok.push(crate::rootinstall::MadeAccount { name: name.to_string(), id: r.id, group_only }),
                    _ => return Err(Refused(format!("{dest}: {name} already exists as a user or group this env didn't make"))),
                }
            }
        }
    }
    Ok((new, ok))
}

/// A live file as `--adopt` sees it, read without following a link.
pub struct LiveFile {
    pub bytes: Vec<u8>,
    pub uid: u32,
    pub mode: u32,
}

/// A file `--adopt` would record as the env's.
#[derive(Debug, PartialEq, Eq)]
pub struct Adoptable {
    pub dest: String,
    pub sha256: String,
    pub bytes: Vec<u8>,
}

/// What `gshank-apply-root <env> --adopt` would take on: each of the env's newer-kind root
/// paths that is there and in no env's record. One is refused, and nothing is taken, if it
/// is another env's, isn't root's alone (owner root, no group or other write, no special
/// bits), or a package owns it (docs/root-kinds.md, "Adopting what's there").
pub fn adoptable(
    e: &crate::settings::EnvSettings,
    env: &str,
    record: &Record,
    live: &dyn Fn(&str) -> Result<Option<LiveFile>, Refused>,
    packaged: &dyn Fn(&str) -> Result<bool, Refused>,
) -> Result<Vec<Adoptable>, Refused> {
    let mut out = vec![];
    for rp in e.root_paths.iter().filter(|rp| rp.kind.is_newer()) {
        let Some(f) = live(&rp.path)? else { continue };
        match record.owner.get(&rp.path) {
            // Ours with the bytes the record saw: nothing to take on. Ours but changed since:
            // taken on again, with the same checks.
            Some(o) if o == env && [&record.wrote, &record.shown].iter().any(|m| m.get(&rp.path) == Some(&sha256_hex(&f.bytes))) => continue,
            Some(o) if o == env => {}
            Some(o) => return Err(Refused(format!("{} belongs to env {o} in root's record", rp.path))),
            None => {}
        }
        if f.bytes.len() > gshank_core::rootfile::MAX_ROOT_FILE {
            return Err(Refused(format!("{} is bigger than a root file may be", rp.path)));
        }
        if f.uid != 0 || f.mode & 0o7022 != 0 {
            return Err(Refused(format!("{} isn't root's alone (owner {}, mode {:04o}); fix it by hand first", rp.path, f.uid, f.mode & 0o7777)));
        }
        if packaged(&rp.path)? {
            return Err(Refused(format!("{} belongs to a package, so it can't be an env's", rp.path)));
        }
        out.push(Adoptable { dest: rp.path.clone(), sha256: sha256_hex(&f.bytes), bytes: f.bytes });
    }
    Ok(out)
}

/// The env's `accounts` that exist on the machine and that no env has in root's record,
/// for `--adopt` to take on (an account made by hand before the env, such as a sign-in
/// proxy's). A user must have its own group of the same name; a user without one is
/// refused, and so is a name another env has in the record. The account checks run in
/// the caller.
pub fn adoptable_accounts(e: &crate::settings::EnvSettings, env: &str, record: &Record, ids: &IdsOf<'_>) -> Result<Vec<(String, RecordedAccount)>, Refused> {
    let mut out = vec![];
    for name in &e.accounts {
        match record.accounts.get(name) {
            Some(r) if r.env == env => continue,
            Some(r) => return Err(Refused(format!("account {name} belongs to env {} in root's record", r.env))),
            None => {}
        }
        let rec = match ids(name)? {
            (None, None) => continue,
            (Some(u), Some(_)) => RecordedAccount { env: env.to_string(), id: u, group_only: false },
            (None, Some(g)) => RecordedAccount { env: env.to_string(), id: g, group_only: true },
            (Some(_), None) => return Err(Refused(format!("user {name} has no group of its own name, so it isn't an account this kind could have made"))),
        };
        out.push((name.clone(), rec));
    }
    Ok(out)
}

/// A user's (uid, primary gid) by name.
pub type UserOf<'a> = dyn Fn(&str) -> Result<Option<(u32, u32)>, Refused> + 'a;

/// What `--adopt` needs to know about a hand-made account, from the machine.
pub struct AccountFacts<'a> {
    /// A user's (uid, primary gid).
    pub user: &'a UserOf<'a>,
    /// The name a uid resolves to.
    pub uid_name: &'a dyn Fn(u32) -> Result<Option<String>, Refused>,
    /// The name a gid resolves to.
    pub gid_name: &'a dyn Fn(u32) -> Result<Option<String>, Refused>,
}

/// Whether a hand-made account is exactly what the accounts kind would have made, before
/// `--adopt` takes it on (review of the adopt change, 17 Oct): no id below 100; a user whose
/// uid resolves back to its name and whose primary group is its own-named group; a group
/// whose gid resolves back to its name; no id another env's recorded account has.
pub fn adopt_identity(name: &str, a: &RecordedAccount, f: &AccountFacts<'_>, record: &Record) -> Result<(), Refused> {
    let bad = |why: String| Err(Refused(format!("account {name}: {why}")));
    if a.id < 100 {
        return bad(format!("id {} is a system one", a.id));
    }
    if record.accounts.iter().any(|(n, r)| n != name && r.env != a.env && r.id == a.id && r.group_only == a.group_only) {
        return bad(format!("id {} is another env's account's", a.id));
    }
    if a.group_only {
        if (f.gid_name)(a.id)?.as_deref() != Some(name) {
            return bad(format!("gid {} resolves to another name", a.id));
        }
        return Ok(());
    }
    let Some((uid, gid)) = (f.user)(name)? else { return bad("isn't there".into()) };
    if uid != a.id || (f.uid_name)(uid)?.as_deref() != Some(name) {
        return bad(format!("uid {uid} resolves to another name"));
    }
    if (f.gid_name)(gid)?.as_deref() != Some(name) {
        return bad("its primary group isn't its own".into());
    }
    Ok(())
}

/// Why a root file of a newer kind can't be written for `env` now, if it can't: one that is
/// already there (`live` is its sha256) must be this env's in root's record, with the bytes
/// the record last saw written or adopted. That keeps packages' files (Debian's
/// `snakeoil.conf`) and files made by hand out of a deploy until the operator adopts them, even at
/// a path this env once had (review round 1).
pub fn newer_kind_refusal(kind: crate::settings::RootKind, dest: &str, live: Option<&str>, record: &Record, env: &str) -> Option<String> {
    let sha = live.filter(|_| kind.is_newer())?;
    let known = |m: &std::collections::BTreeMap<String, String>| m.get(dest).is_some_and(|w| w == sha);
    match record.owner.get(dest) {
        Some(o) if o == env && (known(&record.wrote) || known(&record.shown)) => None,
        Some(o) if o == env => Some(format!("{dest} changed since this env last wrote it; if the new bytes should be its, run gshank-apply-root {env} --adopt first")),
        Some(o) => Some(format!("{dest} belongs to env {o} in root's record")),
        None => Some(format!("{dest} is already there and isn't this env's; if it should be, run gshank-apply-root {env} --adopt first")),
    }
}

impl Record {
    pub fn load(p: &Path) -> Result<Record, Refused> {
        match std::fs::read(p) {
            Ok(b) => serde_json::from_slice(&b).map_err(|e| Refused(format!("{}: {e}", p.display()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Record::default()),
            Err(e) => Err(io(&p.display().to_string(), e)),
        }
    }

    /// Write durably: a temp file, fsync, rename, fsync the folder (a burned nonce must
    /// survive a power cut).
    pub fn save(&self, p: &Path) -> Result<(), Refused> {
        let tmp = p.with_extension("tmp");
        let mut f = std::fs::File::create(&tmp).map_err(|e| io("record", e))?;
        f.write_all(serde_json::to_string(self).expect("plain").as_bytes()).and_then(|()| f.sync_all()).map_err(|e| io("record", e))?;
        std::fs::rename(&tmp, p).map_err(|e| io("record", e))?;
        let dir = p.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
        std::fs::File::open(dir).and_then(|d| d.sync_all()).map_err(|e| io("record", e))
    }

    /// Forget used seqs older than 25 hours, and root steps' nonces past their time.
    pub fn prune(&mut self, now: u64) {
        self.used.retain(|(_, at)| now.saturating_sub(*at) < 25 * 3600);
        self.step_nonces.retain(|(_, until)| now < *until);
    }

    pub fn use_up(&mut self, seq: u64, now: u64) {
        self.used.push((seq, now));
    }
}

/// Check the approval itself (docs/apply-root.md §6.2): a deploy statement for this env,
/// host and app; the copied artifact is the one it names; the passkey signed exactly it;
/// within 24 hours of its signed `not_before`; a seq not used up and above the env's floor.
pub fn check_approval(settings: &Settings, env_name: &str, c: &Copied, record: &Record, now: u64) -> Result<Deploy, Refused> {
    let d = deploy_for(settings, env_name, &c.statement, &c.artifact_hash)?;
    let e = settings.env(env_name)?;
    if !e.gated {
        return Err(Refused(format!("{env_name} isn't gated; root changes need the approver's passkey")));
    }
    let origin = e.origin.as_deref().ok_or_else(|| Refused("the env has no origin".into()))?;
    crate::passkey::verify(&c.statement, &c.approval, origin, &settings.approvers(e, now))?;
    if now >= d.not_before + APPROVAL_SECS {
        return Err(Refused("the approval is more than 24 hours old; approve it again on your phone".into()));
    }
    if record.used.iter().any(|(s, _)| *s == d.target_seq) {
        return Err(Refused(format!("seq {} was already applied, dropped or replaced here", d.target_seq)));
    }
    if record.floor.get(env_name).is_some_and(|f| d.target_seq <= *f) {
        return Err(Refused(format!("seq {} is older than one already applied to {env_name}", d.target_seq)));
    }
    Ok(d)
}

/// The kept statement as a deploy for `env_name` on this host and app, naming `artifact_hash`.
/// The part of [`check_approval`] that holds for ungated envs too (sealing).
pub fn deploy_for(settings: &Settings, env_name: &str, statement: &str, artifact_hash: &str) -> Result<Deploy, Refused> {
    let d = match Statement::parse(statement).map_err(|e| Refused(format!("statement: {e}")))? {
        Statement::Deploy(d) => d,
        _ => return Err(Refused("the kept statement isn't a deploy".into())),
    };
    let e = settings.env(env_name)?;
    if d.env != env_name || d.host != settings.host || d.app != e.app {
        return Err(Refused(format!("the approval is for {} on {} ({}), not {env_name} on {} ({})", d.env, d.host, d.app, settings.host, e.app)));
    }
    if d.artifact != artifact_hash {
        return Err(Refused("the kept artifact isn't the one the approver approved".into()));
    }
    Ok(d)
}

/// One root file read from the copied artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootBytes {
    pub dest: String,
    pub sha256: String,
    pub bytes: Vec<u8>,
}

/// The root files and the `migrates` flag, read from the copied artifact itself: its
/// `.gshank/release.json` (strictly: `RootFile`s with no unknown fields, no dest twice) and
/// each `.gshank/root/<n>`, which must be text with the declared sha256.
pub fn read_artifact(artifact: &Path) -> Result<(Vec<RootBytes>, bool), Refused> {
    let f = File::open(artifact).map_err(|e| io("artifact", e))?;
    let dec = zstd::Decoder::new(f).map_err(|e| io("artifact", e))?;
    let mut ar = tar::Archive::new(dec);
    let mut decl: Option<Vec<u8>> = None;
    let mut files: std::collections::BTreeMap<usize, Vec<u8>> = std::collections::BTreeMap::new();
    for entry in ar.entries().map_err(|e| io("artifact", e))? {
        let mut entry = entry.map_err(|e| io("artifact", e))?;
        let path = entry.path().map_err(|e| io("artifact", e))?.display().to_string();
        if path == ".gshank/release.json" {
            let mut b = vec![];
            (&mut entry).take(1 << 20).read_to_end(&mut b).map_err(|e| io("artifact", e))?;
            if decl.replace(b).is_some() {
                return Err(Refused("the artifact holds release.json twice".into()));
            }
        } else if let Some(n) = path.strip_prefix(".gshank/root/") {
            let n: usize = n.parse().map_err(|_| Refused(format!("odd root file name {path}")))?;
            if n.to_string() != path.trim_start_matches(".gshank/root/") {
                return Err(Refused(format!("odd root file name {path}")));
            }
            let mut b = vec![];
            (&mut entry).take(gshank_core::rootfile::MAX_ROOT_FILE as u64 + 1).read_to_end(&mut b).map_err(|e| io("artifact", e))?;
            if files.insert(n, b).is_some() {
                return Err(Refused(format!("the artifact holds {path} twice")));
            }
        }
    }
    let decl = decl.ok_or_else(|| Refused("the artifact has no .gshank/release.json".into()))?;
    let v: serde_json::Value = serde_json::from_slice(&decl).map_err(|e| Refused(format!("release.json: {e}")))?;
    let migrates = v.get("migrations").is_some_and(|m| m.is_string());
    let list: Vec<crate::serve::RootFile> = match v.get("root") {
        Some(l) => serde_json::from_value(l.clone()).map_err(|e| Refused(format!("release.json root: {e}")))?,
        None => vec![],
    };
    if files.len() != list.len() || files.keys().enumerate().any(|(i, k)| i != *k) {
        return Err(Refused("the artifact's root files don't match its list".into()));
    }
    let mut out = vec![];
    for (n, f) in list.into_iter().enumerate() {
        if out.iter().any(|o: &RootBytes| o.dest == f.dest) {
            return Err(Refused(format!("{} is listed twice", f.dest)));
        }
        let bytes = files.remove(&n).expect("checked");
        gshank_core::rootfile::check_text(&bytes).map_err(|why| Refused(format!("{}: {why}", f.dest)))?;
        if sha256_hex(&bytes) != f.sha256 {
            return Err(Refused(format!("{}: its bytes aren't the declared ones", f.dest)));
        }
        out.push(RootBytes { dest: f.dest, sha256: f.sha256, bytes });
    }
    Ok((out, migrates))
}

pub fn sha256_hex(b: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(b).iter().map(|x| format!("{x:02x}")).collect()
}

/// A line diff of `old` against `new`: each line with `' '` (both), `'-'` (old only) or
/// `'+'` (new only). Longest common subsequence; root files are at most 64 KB.
pub fn line_diff<'a>(old: &'a str, new: &'a str) -> Vec<(char, &'a str)> {
    let a: Vec<&str> = old.lines().collect();
    let b: Vec<&str> = new.lines().collect();
    let (n, m) = (a.len(), b.len());
    let mut t = vec![0u32; (n + 1) * (m + 1)];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            t[i * (m + 1) + j] = if a[i] == b[j] { t[(i + 1) * (m + 1) + j + 1] + 1 } else { t[(i + 1) * (m + 1) + j].max(t[i * (m + 1) + j + 1]) };
        }
    }
    let (mut i, mut j, mut out) = (0, 0, vec![]);
    while i < n || j < m {
        if i < n && j < m && a[i] == b[j] {
            out.push((' ', a[i]));
            i += 1;
            j += 1;
        } else if j < m && (i == n || t[i * (m + 1) + j + 1] >= t[(i + 1) * (m + 1) + j]) {
            out.push(('+', b[j]));
            j += 1;
        } else {
            out.push(('-', a[i]));
            i += 1;
        }
    }
    out
}

/// One root file on the screen: what's there now (if anything), and what it will be.
pub struct Shown<'a> {
    pub dest: &'a str,
    pub new: &'a [u8],
    pub sha256: &'a str,
    pub live: Option<Vec<u8>>,
    /// The live file isn't what apply-root last wrote there.
    pub changed_since: bool,
    pub kind: crate::settings::RootKind,
    /// For an nginx file: the lines to mark (proxy_pass, root, alias, auth_request, headers,
    /// include, rewrite, return; `rootkinds::NginxSummary::flagged`), in the new file and in
    /// the live one, so a removed `auth_request` is marked too (nginx review round 1).
    pub flagged: Vec<usize>,
    pub flagged_old: Vec<usize>,
    /// Lines shown under the heading, such as who else includes a snippet.
    pub notes: Vec<String>,
}

/// For a file with flagged lines: how many changed lines are marked, by the diff.
fn marked_changes(s: &Shown, old: &str, new: &str) -> usize {
    let (mut o, mut n, mut count) = (0, 0, 0);
    for (c, _) in line_diff(old, new) {
        match c {
            '-' => {
                o += 1;
                count += usize::from(s.flagged_old.contains(&o));
            }
            '+' => {
                n += 1;
                count += usize::from(s.flagged.contains(&n));
            }
            _ => {
                o += 1;
                n += 1;
            }
        }
    }
    count
}

fn wrap(line: &str, width: usize) -> Vec<String> {
    let chars: Vec<char> = line.chars().collect();
    if chars.is_empty() {
        return vec![String::new()];
    }
    chars.chunks(width).map(|c| c.iter().collect()).collect()
}

/// The one-line summary of a file: path, short code, lines added and removed, settings to
/// look at, and what follows its install.
pub fn summary_line(s: &Shown) -> String {
    let new = String::from_utf8_lossy(s.new);
    let old = s.live.as_ref().map(|b| String::from_utf8_lossy(b).to_string()).unwrap_or_default();
    let d = line_diff(&old, &new);
    let (add, del) = (d.iter().filter(|(c, _)| *c == '+').count(), d.iter().filter(|(c, _)| *c == '-').count());
    let look = if s.kind == crate::settings::RootKind::Unit { gshank_core::rootfile::look_at(&new).len() } else { marked_changes(s, &old, &new) };
    let follow = match s.kind {
        crate::settings::RootKind::Unit => "then systemctl daemon-reload",
        crate::settings::RootKind::File | crate::settings::RootKind::Sbin => "root runs it if anything root runs calls it",
        crate::settings::RootKind::Accounts => "then the helper makes its new accounts",
        crate::settings::RootKind::Tmpfiles => "then systemd-tmpfiles --create runs it",
        crate::settings::RootKind::Nginx => "then nginx -t and a confirmed reload",
    };
    format!(
        "{} [{}] +{add} -{del}{}{}; {follow}",
        gshank_core::rootfile::escape_line(s.dest.as_bytes()),
        gshank_core::rootfile::short_code(s.sha256).unwrap_or("????????"),
        if look > 0 { format!(", {look} setting(s) to look at") } else { String::new() },
        if s.live.is_none() { " (new file)" } else { "" }
    )
}

/// The full screen for one file: its summary, a warning if it changed on this machine since
/// apply-root wrote it, and the diff with 3 lines of context, wrapped at 80 columns, every
/// byte escaped, settings to look at marked `!!`. A new file longer than `long` lines shows
/// only its first `long` (the program asks before showing the rest).
pub fn file_screen(s: &Shown, long: usize) -> String {
    let new = String::from_utf8_lossy(s.new).to_string();
    let old = s.live.as_ref().map(|b| String::from_utf8_lossy(b).to_string()).unwrap_or_default();
    let look: Vec<usize> = if s.kind == crate::settings::RootKind::Unit { gshank_core::rootfile::look_at(&new).iter().map(|l| l.line).collect() } else { s.flagged.clone() };
    let mut out = format!("== {}\n", summary_line(s));
    for n in &s.notes {
        out.push_str(&format!("   NOTE: {}\n", gshank_core::rootfile::escape_line(n.as_bytes())));
    }
    if s.changed_since {
        out.push_str("   NOTE: the live file was changed on this machine since gshank-apply-root last wrote it.\n");
    }
    if matches!(s.kind, crate::settings::RootKind::File | crate::settings::RootKind::Sbin) {
        for word in new.split(|c: char| c.is_whitespace() || c == '"' || c == '\'') {
            if word.starts_with("/services/") {
                out.push_str(&format!("   NOTE: it names {}, which an app can write; root running it would run that.\n", gshank_core::rootfile::escape_line(word.as_bytes())));
                break;
            }
        }
    }
    let diff = line_diff(&old, &new);
    let keep: Vec<bool> = (0..diff.len()).map(|i| diff[i.saturating_sub(3)..(i + 4).min(diff.len())].iter().any(|(c, _)| *c != ' ')).collect();
    let mut new_line = 0;
    let mut old_line = 0;
    let mut shown = 0;
    let mut skipped = false;
    for (i, (c, line)) in diff.iter().enumerate() {
        if *c != '-' {
            new_line += 1;
        }
        if *c != '+' {
            old_line += 1;
        }
        if !keep[i] {
            if !skipped {
                out.push_str("   ...\n");
                skipped = true;
            }
            continue;
        }
        skipped = false;
        if s.live.is_none() && shown >= long {
            out.push_str(&format!("   ... ({} more lines)\n", diff.len() - shown));
            break;
        }
        shown += 1;
        let mark = if (*c == '+' && look.contains(&new_line)) || (*c == '-' && s.flagged_old.contains(&old_line)) { "!!" } else { "  " };
        for (k, part) in wrap(&gshank_core::rootfile::escape_line(line.as_bytes()), 76).into_iter().enumerate() {
            out.push_str(&format!("{mark}{}{part}\n", if k == 0 { *c } else { '>' }));
        }
    }
    out
}

/// The first `User=` in a unit file's text that isn't empty or `app_user`, if any.
pub fn wrong_user(unit_text: &str, app_user: &str) -> Option<String> {
    for l in gshank_core::rootfile::look_at(unit_text) {
        if l.key == "User" {
            let line = unit_text.split(['\n', '\r', '\0']).nth(l.line - 1).unwrap_or("");
            let v = line.split_once('=').map(|(_, v)| v.trim().trim_end_matches('\\').trim()).unwrap_or("");
            if !v.is_empty() && v != app_user {
                return Some(v.to_string());
            }
        }
    }
    None
}

/// Whether `env` (any env, when `None`) has an apply unit running now, by systemd.
pub fn apply_running(env: Option<&str>) -> Result<bool, Refused> {
    let pattern = format!("gshank-apply@{}", env.map_or("*".to_string(), |e| format!("{e}.service")));
    let mut cmd = std::process::Command::new("/usr/bin/systemctl");
    cmd.args(["list-units", "--plain", "--no-legend", "--state=activating,active,deactivating", "--", &pattern]).env_clear().env("LC_ALL", "C");
    let (status, out, _) = crate::run_capped(&mut cmd, 64 * 1024).map_err(|e| Refused(format!("systemctl: {e}")))?;
    if !status.success() {
        return Err(Refused("systemctl couldn't list the apply units".into()));
    }
    Ok(!out.trim().is_empty())
}

/// The request `gshank-apply@<env>` runs, written by root with `root_seq`.
pub fn request(d: &Deploy, migrates: bool) -> serde_json::Value {
    serde_json::json!({
        "env": d.env,
        "folder": format!("{}-{}", d.release, d.target_seq),
        "seq": d.target_seq,
        "release": d.release,
        "commit": d.commit,
        "migrates": migrates,
        "hotfix": d.hotfix,
        "root_seq": d.target_seq,
    })
}

/// Read one of the env's state files (gshank-recv's) without following links: `None` if
/// absent.
pub fn read_state(state_root: &Path, env: &str, name: &str) -> Result<Option<String>, Refused> {
    let root = open_at(None, &state_root.display().to_string(), libc::O_RDONLY | libc::O_DIRECTORY)?;
    let d = match open_at(Some(&root), env, libc::O_RDONLY | libc::O_DIRECTORY) {
        Ok(d) => d,
        Err(_) => return Ok(None),
    };
    let f = match open_kept(&d, name) {
        Ok(f) => f,
        Err(_) => return Ok(None),
    };
    let mut s = String::new();
    f.take(64 * 1024).read_to_string(&mut s).map_err(|e| io(name, e))?;
    Ok(Some(s.trim_end().to_string()))
}

/// Whether the env's lock holds now, read from its state as root reads it (no links): the
/// `locked` file is `<seq> <until or 0> <reason>`. A hotfix gets through only the machine's
/// own lock (one with no end).
pub fn lock_refusal(state_root: &Path, env: &str, now: u64, hotfix: bool) -> Result<Option<String>, Refused> {
    let Some(l) = read_state(state_root, env, "locked")? else { return Ok(None) };
    let mut f = l.splitn(3, ' ');
    let (_seq, until, reason) = (f.next().unwrap_or(""), f.next().unwrap_or("0"), f.next().unwrap_or(""));
    let until: u64 = until.parse().unwrap_or(u64::MAX);
    let holds = until == 0 || now < until;
    if !holds {
        return Ok(None);
    }
    if hotfix && until == 0 {
        return Ok(None);
    }
    Ok(Some(format!("{env} is locked ({}); unlock it on the web page first", gshank_core::rootfile::escape_line(reason.as_bytes()))))
}

/// Everything about one env apply-root needs from settings, checked again.
pub fn env_of<'a>(settings: &'a Settings, env: &str) -> Result<&'a EnvSettings, Refused> {
    settings.env(env)
}

/// Where apply-root keeps its copies and record.
pub fn copy_dir(base: &Path, env: &str, seq: u64) -> PathBuf {
    base.join(env).join(seq.to_string())
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_record_with_no_root_steps_keeps_the_old_shape() {
        let mut r = super::Record::default();
        r.use_up(12, 1000);
        r.floor.insert("auth".into(), 12);
        let v: serde_json::Value = serde_json::to_value(&r).unwrap();
        let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(|k| k.as_str()).collect();
        keys.sort();
        assert_eq!(keys, ["accounts", "floor", "owner", "shown", "used", "wrote"], "an older apply-root reads it");
        assert_eq!(serde_json::from_value::<super::Record>(v).unwrap(), r);
        r.step_nonces.push(("n".into(), 1));
        r.step_commits.insert("auth/scripts/x.sh".into(), "c".into());
        let back: super::Record = serde_json::from_str(&serde_json::to_string(&r).unwrap()).unwrap();
        assert_eq!(back, r);
    }

    use super::*;
    use crate::settings::{RootKind, RootPath};

    fn env_with(paths: &[(&str, RootKind)]) -> crate::settings::EnvSettings {
        let t = format!(
            "host = \"a\"\n[env.auth]\napp = \"signin\"\napp_dir = \"/services/signin\"\napp_user = \"signin\"\ngated = true\npasskeys = [\"{}\"]\norigin = \"https://x\"\n",
            crate::passkey::testkit::pinned(&crate::passkey::testkit::key(7))
        );
        let mut e = crate::settings::Settings::parse(&t).unwrap().env("auth").unwrap().clone();
        for (p, k) in paths {
            e.root_paths.push(RootPath { path: p.to_string(), kind: *k, owner: "root".into(), group: "root".into(), mode: "0644".into() });
        }
        e
    }

    #[test]
    fn made_accounts_are_folded_into_roots_record_latest_first() {
        use crate::rootinstall::{ACCOUNTS_MADE, MadeAccount};
        let base = tempfile::tempdir().unwrap();
        for (seq, id) in [(9u64, 901u32), (10, 905)] {
            let d = copy_dir(base.path(), "auth", seq);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join(ACCOUNTS_MADE), serde_json::to_string(&[MadeAccount { name: "signin".into(), id, group_only: false }]).unwrap()).unwrap();
        }
        std::fs::create_dir_all(copy_dir(base.path(), "auth", 11)).unwrap();
        std::fs::write(base.path().join("record.json"), "{}").unwrap();
        let mut r = Record::default();
        r.fold_accounts(base.path()).unwrap();
        assert_eq!(
            r.accounts.get("signin"),
            Some(&RecordedAccount { env: "auth".into(), id: 905, group_only: false }),
            "seq 10 after seq 9 (not 9 after 10 as text sorts 10 first)"
        );
    }

    #[test]
    fn the_account_preview_names_new_accounts_and_refuses_others() {
        let mut e = env_with(&[]);
        e.accounts = vec!["signin".into(), "signin-db".into()];
        let file = b"u signin - \"Signin\" /nonexistent\ng signin-db -\n";
        let none = |_: &str| Ok((None, None));
        let mut r = Record::default();
        let (new, ok) = account_preview(&e, "auth", &r, "/etc/sysusers.d/signin-account.conf", file, &none).unwrap();
        assert_eq!((new, ok), (vec!["signin".to_string(), "signin-db".to_string()], vec![]));
        // It exists: fine only if root's record says this env made it, with that id.
        let there = |n: &str| Ok(if n == "signin" { (Some(990), Some(990)) } else { (None, None) });
        assert!(account_preview(&e, "auth", &r, "d", file, &there).unwrap_err().0.contains("didn't make"));
        r.accounts.insert("signin".into(), RecordedAccount { env: "auth".into(), id: 990, group_only: false });
        let (new, ok) = account_preview(&e, "auth", &r, "d", file, &there).unwrap();
        assert_eq!((new.len(), ok.len(), ok[0].id), (1, 1, 990));
        r.accounts.insert("signin".into(), RecordedAccount { env: "auth".into(), id: 991, group_only: false });
        assert!(account_preview(&e, "auth", &r, "d", file, &there).is_err(), "another id");
        // Another env's in the record, even if it isn't on the machine.
        r.accounts.insert("signin-db".into(), RecordedAccount { env: "shop".into(), id: 5, group_only: true });
        r.accounts.insert("signin".into(), RecordedAccount { env: "auth".into(), id: 990, group_only: false });
        assert!(account_preview(&e, "auth", &r, "d", file, &there).unwrap_err().0.contains("env shop"));
        // The file itself is checked.
        assert!(account_preview(&e, "auth", &Record::default(), "d", b"u root - \"x\" /nonexistent\n", &none).is_err());
    }

    #[test]
    fn a_newer_kind_file_already_there_must_be_the_envs() {
        let mut r = Record::default();
        let d = "/etc/nginx/conf.d/signin-maps.conf";
        assert_eq!(newer_kind_refusal(RootKind::Nginx, d, None, &r, "auth"), None, "absent");
        assert!(newer_kind_refusal(RootKind::Nginx, d, Some("aa"), &r, "auth").unwrap().contains("--adopt"), "there, unrecorded");
        assert_eq!(newer_kind_refusal(RootKind::Unit, "/etc/systemd/system/x.service", Some("aa"), &r, "auth"), None, "the older kinds as before");
        r.owner.insert(d.into(), "other".into());
        assert!(newer_kind_refusal(RootKind::Nginx, d, Some("aa"), &r, "auth").unwrap().contains("belongs to env other"));
        r.owner.insert(d.into(), "auth".into());
        r.wrote.insert(d.into(), "aa".into());
        assert_eq!(newer_kind_refusal(RootKind::Nginx, d, Some("aa"), &r, "auth"), None, "ours, as written");
        // Claimed at a confirm whose install never wrote it; something else is there now.
        assert!(newer_kind_refusal(RootKind::Nginx, d, Some("bb"), &r, "auth").unwrap().contains("changed since"), "ours by path, not by bytes");
        // A failed install put back the bytes the operator was shown.
        r.shown.insert(d.into(), "bb".into());
        assert_eq!(newer_kind_refusal(RootKind::Nginx, d, Some("bb"), &r, "auth"), None, "put back as shown");
    }

    #[test]
    fn adopt_takes_existing_accounts_once() {
        let mut e = env_with(&[]);
        e.accounts = vec!["signin".into(), "signin-db".into(), "signin-new".into()];
        let ids = |n: &str| {
            Ok(match n {
                "signin" => (Some(990), Some(990)),
                "signin-db" => (None, Some(991)),
                _ => (None, None),
            })
        };
        let mut r = Record::default();
        let got = adoptable_accounts(&e, "auth", &r, &ids).unwrap();
        assert_eq!(
            got,
            vec![
                ("signin".to_string(), RecordedAccount { env: "auth".into(), id: 990, group_only: false }),
                ("signin-db".to_string(), RecordedAccount { env: "auth".into(), id: 991, group_only: true })
            ]
        );
        r.accounts.insert("signin".into(), got[0].1.clone());
        assert_eq!(adoptable_accounts(&e, "auth", &r, &ids).unwrap().len(), 1, "already recorded");
        r.accounts.insert("signin-db".into(), RecordedAccount { env: "shop".into(), id: 991, group_only: true });
        assert!(adoptable_accounts(&e, "auth", &r, &ids).unwrap_err().0.contains("env shop"));
        let lone = |_: &str| Ok((Some(5), None));
        assert!(adoptable_accounts(&e, "auth", &Record::default(), &lone).unwrap_err().0.contains("no group"));
    }

    #[test]
    fn an_adopted_account_must_be_one_the_kind_could_have_made() {
        let users = |n: &str| {
            Ok(match n {
                "signin" => Some((990, 990)),
                "signin-odd" => Some((992, 50)),
                _ => None,
            })
        };
        let uid_name = |u: u32| {
            Ok(match u {
                990 => Some("signin".into()),
                992 => Some("signin-odd".into()),
                _ => Some("someone".into()),
            })
        };
        let gid_name = |g: u32| {
            Ok(match g {
                990 => Some("signin".into()),
                991 => Some("docker".into()),
                50 => Some("staff".into()),
                _ => None,
            })
        };
        let f = AccountFacts { user: &users, uid_name: &uid_name, gid_name: &gid_name };
        let user = |id| RecordedAccount { env: "auth".into(), id, group_only: false };
        let group = |id| RecordedAccount { env: "auth".into(), id, group_only: true };
        let mut r = Record::default();
        adopt_identity("signin", &user(990), &f, &r).unwrap();
        assert!(adopt_identity("signin-db", &group(991), &f, &r).unwrap_err().0.contains("another name"), "a group sharing docker's gid");
        assert!(adopt_identity("signin-odd", &user(992), &f, &r).unwrap_err().0.contains("primary group"));
        assert!(adopt_identity("signin", &user(1), &f, &r).unwrap_err().0.contains("system"));
        r.accounts.insert("shop".into(), RecordedAccount { env: "shop".into(), id: 990, group_only: false });
        assert!(adopt_identity("signin", &user(990), &f, &r).unwrap_err().0.contains("another env"));
    }

    #[test]
    fn adopt_takes_only_root_owned_unpackaged_unrecorded_files() {
        let a = "/etc/sysusers.d/signin-account.conf";
        let b = "/etc/tmpfiles.d/signin-etc.conf";
        let c = "/usr/local/sbin/signin-x";
        let e = env_with(&[(a, RootKind::Accounts), (b, RootKind::Tmpfiles), (c, RootKind::Sbin), ("/usr/local/bin/signin-y", RootKind::File)]);
        let file = |uid: u32, mode: u32| {
            move |p: &str| -> Result<Option<LiveFile>, Refused> { Ok((p != c).then(|| LiveFile { bytes: p.as_bytes().to_vec(), uid, mode: 0o100000 | mode })) }
        };
        let no_pkg = |_: &str| Ok(false);
        let mut r = Record::default();
        let got = adoptable(&e, "auth", &r, &file(0, 0o644), &no_pkg).unwrap();
        assert_eq!(got.iter().map(|x| x.dest.as_str()).collect::<Vec<_>>(), [a, b], "absent and older-kind files are left out");
        assert_eq!(got[0].sha256, sha256_hex(a.as_bytes()));
        for (uid, mode, why) in [(1000, 0o644, "not root's"), (0, 0o664, "group-writable"), (0, 0o646, "other-writable"), (0, 0o4755, "setuid")] {
            assert!(adoptable(&e, "auth", &r, &file(uid, mode), &no_pkg).unwrap_err().0.contains("root's alone"), "{why}");
        }
        assert!(adoptable(&e, "auth", &r, &file(0, 0o644), &|p: &str| Ok(p == b)).unwrap_err().0.contains("package"));
        r.owner.insert(a.into(), "auth".into());
        r.wrote.insert(a.into(), sha256_hex(a.as_bytes()));
        assert_eq!(adoptable(&e, "auth", &r, &file(0, 0o644), &no_pkg).unwrap().len(), 1, "already ours, as written");
        r.wrote.insert(a.into(), "other bytes".into());
        assert_eq!(adoptable(&e, "auth", &r, &file(0, 0o644), &no_pkg).unwrap().len(), 2, "ours but changed: taken on again");
        r.shown.insert(a.into(), sha256_hex(a.as_bytes()));
        assert_eq!(adoptable(&e, "auth", &r, &file(0, 0o644), &no_pkg).unwrap().len(), 1, "put back as the operator was shown: still ours");
        let big = |_: &str| -> Result<Option<LiveFile>, Refused> { Ok(Some(LiveFile { bytes: vec![b'x'; gshank_core::rootfile::MAX_ROOT_FILE + 1], uid: 0, mode: 0o100644 })) };
        assert!(adoptable(&e, "auth", &Record::default(), &big, &no_pkg).unwrap_err().0.contains("bigger"));
        r.owner.insert(b.into(), "shop".into());
        assert!(adoptable(&e, "auth", &r, &file(0, 0o644), &no_pkg).unwrap_err().0.contains("env shop"));
    }

    #[test]
    fn a_unit_must_run_as_the_app() {
        assert_eq!(wrong_user("[Service]\nUser=wiki\n", "wiki"), None);
        assert_eq!(wrong_user("[Service]\nUser=\n", "wiki"), None);
        assert_eq!(wrong_user("[Service]\n  User = root \n", "wiki").as_deref(), Some("root"));
        assert_eq!(wrong_user("[Service]\nUser=postgres\nDynamicUser=yes\n", "wiki").as_deref(), Some("postgres"));
    }

    #[test]
    fn diffs_mark_changes_with_context() {
        let d = line_diff("a\nb\nc\n", "a\nB\nc\nd\n");
        assert_eq!(d, vec![(' ', "a"), ('+', "B"), ('-', "b"), (' ', "c"), ('+', "d")]);
        assert_eq!(line_diff("", "x\n"), vec![('+', "x")]);
        assert_eq!(line_diff("x\n", ""), vec![('-', "x")]);
    }

    #[test]
    fn the_screen_escapes_and_marks() {
        let s = Shown {
            dest: "/etc/systemd/system/wiki.service",
            new: b"[Service]\nUser=root\nExecStart=/x\n",
            sha256: "9f2c41d70b88e81abcf815325242c586636d56a7d60a45e2490f2ce83279a3de",
            live: Some(b"[Service]\nUser=wiki\nExecStart=/x\n".to_vec()),
            changed_since: true,
            kind: crate::settings::RootKind::Unit,
            flagged: vec![],
            flagged_old: vec![],
            notes: vec![],
        };
        let t = file_screen(&s, 60);
        assert!(t.contains("[9f2c41d7] +1 -1"), "{t}");
        assert!(t.contains("!!+User=root"), "{t}");
        assert!(t.contains("changed on this machine"), "{t}");
        let s = Shown { new: b"#!/bin/sh\n/services/notes/current/bin/x\n", live: None, kind: crate::settings::RootKind::File, changed_since: false, ..s };
        let t = file_screen(&s, 60);
        assert!(t.contains("(new file)") && t.contains("an app can write"), "{t}");
        assert!(t.chars().all(|c| c == '\n' || (' '..='~').contains(&c)));
        let s = Shown { new: b"location / {\n    proxy_pass http://127.0.0.1:1;\n}\n", live: None, kind: crate::settings::RootKind::Nginx, flagged: vec![2], ..s };
        let t = file_screen(&s, 60);
        assert!(t.contains("!!+    proxy_pass") && t.contains("1 setting(s) to look at"), "{t}");
        // A removed auth_request is marked; an unchanged flagged line isn't counted.
        let live = b"auth_request /authz;\nproxy_set_header A b;\n".to_vec();
        let s = Shown { new: b"proxy_set_header A b;\n", live: Some(live), flagged: vec![1], flagged_old: vec![1, 2], notes: vec!["included by env shop".into()], ..s };
        let t = file_screen(&s, 60);
        assert!(t.contains("!!-auth_request") && t.contains("1 setting(s) to look at") && t.contains("NOTE: included by env shop"), "{t}");
    }

    type Case = (&'static str, Vec<(&'static str, Vec<u8>)>, &'static str);

    fn refused<T>(r: Result<T, Refused>, what: &str) -> String {
        match r {
            Ok(_) => panic!("{what}: accepted"),
            Err(e) => e.0,
        }
    }

    #[test]
    fn waiting_copies_are_capped_and_hashed() {
        let d = tempfile::tempdir().unwrap();
        let w = d.path().join("waiting");
        let to = d.path().join("to");
        std::fs::create_dir_all(w.join("auth")).unwrap();
        std::fs::create_dir_all(&to).unwrap();
        let k = crate::passkey::testkit::key(7);
        let st = "the statement text\n";
        std::fs::write(w.join("auth").join("statement"), st).unwrap();
        std::fs::write(
            w.join("auth").join("approval.json"),
            serde_json::to_string(&crate::passkey::testkit::assertion(&k, st, crate::passkey::testkit::Knobs::default())).unwrap(),
        )
        .unwrap();
        std::fs::write(w.join("auth").join("artifact"), [1u8, 2, 3]).unwrap();
        let c = copy_waiting(&w, "auth", &to).unwrap();
        assert_eq!(c.statement, st);
        assert_eq!(c.approval.signature, crate::passkey::testkit::assertion(&k, st, crate::passkey::testkit::Knobs::default()).signature);
        assert_eq!(c.artifact_hash, format!("blake3:{}", blake3::hash(&[1u8, 2, 3])));
        assert_eq!(std::fs::read(to.join("artifact")).unwrap(), [1u8, 2, 3], "the copy is byte for byte");
        assert!(std::fs::read(to.join("statement")).is_ok() && std::fs::read(to.join("approval.json")).is_ok());
        // Nothing kept for the env, and a second copy into the same folder is refused (create_new).
        let two = d.path().join("to2");
        std::fs::create_dir_all(&two).unwrap();
        assert_eq!(refused(copy_waiting(&w, "other", &to), "a waiting change for no env"), "other has no root change waiting");
        assert_eq!(refused(copy_waiting(&w, "auth", &to), "a second copy into the same folder"), "artifact copy: File exists (os error 17)");
        // Capped, and links are not read.
        std::fs::write(w.join("auth").join("statement"), vec![b'x'; 64 * 1024 + 1]).unwrap();
        assert_eq!(refused(copy_waiting(&w, "auth", &two), "a big statement"), "statement is too big");
        std::fs::write(w.join("auth").join("statement"), [0xffu8]).unwrap();
        assert_eq!(refused(copy_waiting(&w, "auth", &two), "binary statement"), "the statement isn't text");
        std::fs::write(w.join("auth").join("statement"), st).unwrap();
        std::fs::write(w.join("auth").join("approval.json"), "null").unwrap();
        assert_eq!(refused(copy_waiting(&w, "auth", &two), "a null approval"), "no passkey approval was kept");
        std::fs::write(
            w.join("auth").join("approval.json"),
            serde_json::to_string(&crate::passkey::testkit::assertion(&k, st, crate::passkey::testkit::Knobs::default())).unwrap(),
        )
        .unwrap();
        std::fs::remove_file(w.join("auth").join("artifact")).unwrap();
        std::os::unix::fs::symlink("statement", w.join("auth").join("artifact")).unwrap();
        assert!(refused(copy_waiting(&w, "auth", &two), "a linked artifact").starts_with("artifact"), "a link is refused, never followed");
    }

    #[test]
    fn the_record_round_trips_and_prunes_old_seqs() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("record.json");
        assert_eq!(Record::load(&p).unwrap(), Record::default(), "no file: the empty record");
        std::fs::write(&p, b"not json").unwrap();
        assert!(Record::load(&p).is_err(), "damaged record");
        let mut r = Record::default();
        r.use_up(20, 1000);
        r.floor.insert("auth".into(), 20);
        r.wrote.insert("/etc/x".into(), "aa".into());
        r.owner.insert("/etc/x".into(), "auth".into());
        r.shown.insert("/etc/x".into(), "aa".into());
        r.accounts.insert("signin".into(), RecordedAccount { env: "auth".into(), id: 990, group_only: false });
        r.save(&p).unwrap();
        assert_eq!(Record::load(&p).unwrap(), r, "save then load");
        assert!(!p.with_extension("tmp").exists(), "the temp file is renamed away");
        // 25 hours of used seqs: the old one goes, the recent and the untimestamped stay.
        r.use_up(21, 1000);
        r.use_up(22, 10_000);
        r.prune(1000 + 25 * 3600 + 1);
        assert_eq!(r.used, vec![(22, 10_000)]);
        r.use_up(23, 0);
        r.prune(24 * 3600);
        assert!(r.used.contains(&(23, 0)), "a pre-epoch time can't be 25 hours old");
    }

    #[test]
    fn the_approval_is_checked_against_the_settings_and_the_record() {
        use gshank_statement::{Deploy, Lock, Statement};
        let k = crate::passkey::testkit::key(7);
        let s = crate::settings::Settings::parse(&format!(
            "host = \"web1\"\n[env.web1]\napp = \"shop\"\napp_dir = \"/services/shop\"\napp_user = \"shop\"\ngated = true\npasskeys = [\"{}\"]\norigin = \"{}\"\n",
            crate::passkey::testkit::pinned(&k),
            crate::passkey::testkit::ORIGIN
        ))
        .unwrap();
        let d = Deploy {
            target_seq: 20,
            deployment: 1000,
            project: "shop".into(),
            env: "web1".into(),
            host: "web1".into(),
            app: "shop".into(),
            release: "v39".into(),
            commit: "a91e3c24e3257fb6677e111ac1c179b028581415".into(),
            artifact: format!("blake3:{}", "0".repeat(64)),
            from: None,
            not_before: 1_794_477_720,
            not_after: 1_794_477_720 + 3600,
            hotfix: false,
            nonce: "33e80f836e5904ba28c5676d6f48d894".into(),
        };
        let st = Statement::Deploy(d.clone()).to_text();
        let copied = || Copied {
            statement: st.clone(),
            approval: crate::passkey::testkit::assertion(&k, &st, crate::passkey::testkit::Knobs::default()),
            artifact_hash: d.artifact.clone(),
        };
        let r = Record::default();
        let got = check_approval(&s, "web1", &copied(), &r, 1_794_477_720 + 10).unwrap();
        assert_eq!(got.target_seq, 20);
        assert!(check_approval(&s, "web1", &copied(), &r, 1_794_477_720 + APPROVAL_SECS).unwrap_err().0.contains("24 hours"), "expired exactly at the limit");
        // The artifact must be the one the statement names.
        let mut c = copied();
        c.artifact_hash = format!("blake3:{}", "1".repeat(64));
        assert!(check_approval(&s, "web1", &c, &r, 1_794_477_720 + 10).unwrap_err().0.contains("isn't the one"));
        // Seqs this machine used up, and seqs below the env's floor, are refused.
        let mut r = r.clone();
        r.use_up(20, 0);
        assert!(check_approval(&s, "web1", &copied(), &r, 1_794_477_720 + 10).unwrap_err().0.contains("already applied"));
        r.used.clear();
        r.floor.insert("web1".into(), 20);
        assert!(check_approval(&s, "web1", &copied(), &r, 1_794_477_720 + 10).unwrap_err().0.contains("older than one already applied"));
        // A key that isn't pinned can't approve.
        let mut c = copied();
        c.approval = crate::passkey::testkit::assertion(&crate::passkey::testkit::key(8), &st, crate::passkey::testkit::Knobs::default());
        assert!(check_approval(&s, "web1", &c, &r, 1_794_477_720 + 10).is_err(), "unpinned key");
        // Not a deploy at all.
        let l = Statement::Lock(Lock {
            target_seq: 20,
            env: "web1".into(),
            host: "web1".into(),
            reason: "x".into(),
            until: 1_794_477_720 + 3600,
            not_before: 1_794_477_720,
            not_after: 1_794_477_720 + 3600,
            nonce: "33e80f836e5904ba28c5676d6f48d894".into(),
        })
        .to_text();
        let mut c = copied();
        c.statement = l;
        assert_eq!(check_approval(&s, "web1", &c, &r, 1_794_477_720 + 10).unwrap_err().0, "the kept statement isn't a deploy");
        // Ungated envs take no root changes.
        let u = crate::settings::Settings::parse("host = \"web1\"\n[env.web1]\napp = \"shop\"\napp_dir = \"/services/shop\"\napp_user = \"shop\"\ngated = false\n").unwrap();
        assert!(check_approval(&u, "web1", &copied(), &Record::default(), 1_794_477_720 + 10).unwrap_err().0.contains("isn't gated"));
    }

    fn artifact_into(d: &std::path::Path, name: &str, entries: &[(&str, &[u8])]) -> std::path::PathBuf {
        let p = d.join(name);
        let mut b = Vec::new();
        let mut t = tar::Builder::new(&mut b);
        for (n, data) in entries {
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            t.append_data(&mut h, n, *data).unwrap();
        }
        t.into_inner().unwrap();
        let mut out = std::fs::File::create(&p).unwrap();
        let mut enc = zstd::stream::write::Encoder::new(&mut out, 3).unwrap();
        enc.write_all(&b).unwrap();
        enc.finish().unwrap();
        p
    }

    #[test]
    fn the_artifact_is_read_strictly_against_its_list() {
        let d = tempfile::tempdir().unwrap();
        let a = sha256_hex(b"one\n");
        let b = sha256_hex(b"two\n");
        let list = format!(r#"{{"root": [{{"dest": "/etc/one", "sha256": "{a}"}}, {{"dest": "/etc/two", "sha256": "{b}"}}], "migrations": "a.sql"}}"#);
        let p = artifact_into(d.path(), "ok", &[(".gshank/release.json", list.as_bytes()), (".gshank/root/0", b"one\n"), (".gshank/root/1", b"two\n")]);
        let (files, migrates) = read_artifact(&p).unwrap();
        assert_eq!((files.iter().map(|f| f.dest.as_str()).collect::<Vec<_>>(), migrates), (vec!["/etc/one", "/etc/two"], true), "the list order, and a string migrations flag");
        // The flag is a string, not a list.
        let p = artifact_into(d.path(), "arr", &[(".gshank/release.json", b"{\"root\": [], \"migrations\": [\"a.sql\"]}")]);
        assert!(!read_artifact(&p).unwrap().1);
        let cases: Vec<Case> = vec![
            ("no list", vec![(".gshank/root/0", b"one\n".to_vec())], "no .gshank/release.json"),
            (
                "list twice",
                vec![(".gshank/release.json", b"{}".to_vec()), (".gshank/release.json", b"{}".to_vec()), (".gshank/root/0", b"one\n".to_vec())],
                "holds release.json twice",
            ),
            ("odd name", vec![(".gshank/release.json", b"{\"root\": []}".to_vec()), (".gshank/root/01", b"one\n".to_vec())], "odd root file name"),
            ("file missing", vec![(".gshank/release.json", list.as_bytes().to_vec()), (".gshank/root/0", b"one\n".to_vec())], "don't match its list"),
            ("file extra", vec![(".gshank/release.json", b"{\"root\": []}".to_vec()), (".gshank/root/0", b"one\n".to_vec())], "don't match its list"),
            (
                "hash wrong",
                vec![(".gshank/release.json", format!(r#"{{"root": [{{"dest": "/etc/one", "sha256": "{a}"}}]}}"#).into_bytes()), (".gshank/root/0", b"NOT one\n".to_vec())],
                "bytes aren't the declared ones",
            ),
            (
                "dest twice",
                vec![
                    (".gshank/release.json", format!(r#"{{"root": [{{"dest": "/etc/one", "sha256": "{a}"}}, {{"dest": "/etc/one", "sha256": "{b}"}}]}}"#).into_bytes()),
                    (".gshank/root/0", b"one\n".to_vec()),
                    (".gshank/root/1", b"two\n".to_vec()),
                ],
                "is listed twice",
            ),
            (
                "binary",
                vec![
                    (".gshank/release.json", format!(r#"{{"root": [{{"dest": "/etc/one", "sha256": "{}"}}]}}"#, sha256_hex(b"a\0b")).into_bytes()),
                    (".gshank/root/0", vec![b'a', 0, b'b']),
                ],
                "not printable ASCII",
            ),
        ];
        for (what, entries, why) in &cases {
            let p = artifact_into(d.path(), what, &entries.iter().map(|(n, b)| (*n, b.as_slice())).collect::<Vec<_>>());
            assert!(refused(read_artifact(&p), what).contains(why), "{what}");
        }
    }

    #[test]
    fn the_lock_is_read_from_state_without_links() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        std::fs::create_dir_all(root.join("auth")).unwrap();
        // No lock file: no refusal.
        assert_eq!(lock_refusal(root, "auth", 100, false).unwrap(), None);
        assert_eq!(read_state(root, "auth", "locked").unwrap(), None);
        // A timed lock holds until its time, and says its reason.
        std::fs::write(root.join("auth").join("locked"), "12 200 waiting for root  \n").unwrap();
        assert_eq!(read_state(root, "auth", "locked").unwrap(), Some("12 200 waiting for root".into()), "trimmed");
        assert_eq!(lock_refusal(root, "auth", 199, false).unwrap(), Some("auth is locked (waiting for root); unlock it on the web page first".into()));
        assert_eq!(lock_refusal(root, "auth", 200, false).unwrap(), None, "its time is up");
        // The machine's own lock (no end) holds forever; a hotfix gets through only it.
        std::fs::write(root.join("auth").join("locked"), "12 0 machine").unwrap();
        assert_eq!(lock_refusal(root, "auth", 100, false).unwrap(), Some("auth is locked (machine); unlock it on the web page first".into()));
        assert_eq!(lock_refusal(root, "auth", 100, true).unwrap(), None, "a hotfix passes the machine lock");
        // A broken time counts as holding; a linked file is not read at all.
        std::fs::write(root.join("auth").join("locked"), "12 abc weird").unwrap();
        assert!(lock_refusal(root, "auth", 0, false).unwrap().is_some(), "an unparseable time holds");
        std::fs::remove_file(root.join("auth").join("locked")).unwrap();
        std::fs::write(root.join("elsewhere"), "12 0 x").unwrap();
        std::os::unix::fs::symlink(root.join("elsewhere"), root.join("auth").join("locked")).unwrap();
        assert_eq!(lock_refusal(root, "auth", 0, false).unwrap(), None, "a link is no lock");
        assert_eq!(lock_refusal(root, "none", 0, false).unwrap(), None, "no such env");
    }

    #[test]
    fn the_request_names_the_folder_and_the_seq_twice() {
        use gshank_statement::Deploy;
        let d = Deploy {
            target_seq: 20,
            deployment: 1000,
            project: "shop".into(),
            env: "web1".into(),
            host: "web1".into(),
            app: "shop".into(),
            release: "v39".into(),
            commit: "a91e3c24e3257fb6677e111ac1c179b028581415".into(),
            artifact: format!("blake3:{}", "0".repeat(64)),
            from: None,
            not_before: 0,
            not_after: 1,
            hotfix: true,
            nonce: "33e80f836e5904ba28c5676d6f48d894".into(),
        };
        let v = request(&d, true);
        assert_eq!(
            v,
            serde_json::json!({
                "env": "web1", "folder": "v39-20", "seq": 20, "release": "v39",
                "commit": d.commit, "migrates": true, "hotfix": true, "root_seq": 20
            })
        );
    }

    #[test]
    fn the_summary_line_says_what_follows_each_kind() {
        use crate::settings::RootKind;
        let s = |kind| Shown {
            dest: "/etc/x",
            new: b"a\n",
            sha256: "9f2c41d70b88e81abcf815325242c586636d56a7d60a45e2490f2ce83279a3de",
            live: None,
            changed_since: false,
            kind,
            flagged: vec![],
            flagged_old: vec![],
            notes: vec![],
        };
        let t = |k| summary_line(&s(k));
        assert!(t(RootKind::Unit).contains("then systemctl daemon-reload"));
        assert!(t(RootKind::File).contains("root runs it if anything root runs calls it"));
        assert!(t(RootKind::Sbin).contains("root runs it if anything root runs calls it"));
        assert!(t(RootKind::Accounts).contains("the helper makes its new accounts"));
        assert!(t(RootKind::Tmpfiles).contains("systemd-tmpfiles --create"));
        assert!(t(RootKind::Nginx).contains("nginx -t and a confirmed reload"));
        assert!(t(RootKind::Unit).contains("(new file)"), "nothing live yet");
    }

    #[test]
    fn an_adopted_user_must_resolve_back_to_itself() {
        let users = |n: &str| {
            Ok(match n {
                "signin" => Some((990, 990)),
                "ghost" => None,
                _ => None,
            })
        };
        let uid_name = |u: u32| Ok(if u == 990 { Some("someone".into()) } else { Some("signin".into()) });
        let gid_name = |g: u32| Ok(Some(if g == 990 { "signin".into() } else { "x".into() }));
        let f = AccountFacts { user: &users, uid_name: &uid_name, gid_name: &gid_name };
        let u = |id| RecordedAccount { env: "auth".into(), id, group_only: false };
        let r = Record::default();
        assert!(adopt_identity("ghost", &u(990), &f, &r).unwrap_err().0.contains("isn't there"));
        assert!(adopt_identity("signin", &u(990), &f, &r).unwrap_err().0.contains("resolves to another name"), "the uid's name differs");
        assert!(adopt_identity("signin", &u(989), &f, &r).unwrap_err().0.contains("resolves to another name"), "the recorded id is not the live uid");
    }
}
