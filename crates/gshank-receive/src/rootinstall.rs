//! Installing and putting back a deploy's root files (docs/apply-root.md §7), as root, from
//! the folder `gshank-apply-root` staged after the approver confirmed them:
//!
//! - `<dir>/confirmed`: `{"seq": N, "files": [{"dest", "sha256"}]}`, written by apply-root;
//! - `<dir>/root/<n>`: the n-th file's bytes, copied from the verified artifact;
//! - written here: `<dir>/before.json` and `<dir>/before/<n>` (what each `dest` was), then
//!   `<dir>/installed` or `<dir>/restored`.
//!
//! The folder is root's (0700); nothing in it comes from gshank-recv. Each runs at most once
//! per seq. Install is all or nothing: if anything fails, what it changed is put back first.

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::Refused;
use crate::rootkinds::AccountLine;
use crate::settings::{EnvSettings, RootKind, RootPath};

/// What `gshank-apply-root` staged and the approver confirmed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Confirmed {
    pub seq: u64,
    pub files: Vec<ConfirmedFile>,
    /// Accounts that exist and that root's record says this env made (with the id they
    /// had then): the only existing names an `accounts` file may list.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accounts_ok: Vec<MadeAccount>,
}

/// An account the helper made for an env: a user (with its user group) or a group alone.
/// The helper lists them in `<dir>/accounts-made.json` as it makes them; apply-root folds
/// them into root's record on its next run (docs/root-kinds.md, "accounts").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MadeAccount {
    pub name: String,
    /// The uid, or the gid for a group alone.
    pub id: u32,
    pub group_only: bool,
}

/// Where the helper lists the accounts an install made.
pub const ACCOUNTS_MADE: &str = "accounts-made.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfirmedFile {
    pub dest: String,
    pub sha256: String,
    /// For the newer kinds: the sha256 of the live file the operator was shown, or none if there
    /// was none. The install refuses if it changed since (docs/root-kinds.md).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub was: Option<String>,
}

/// What a `dest` was before the install: absent, or a regular file with this owner and mode
/// (its bytes are in `before/<n>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Prior {
    pub dest: String,
    pub was: Option<Meta>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Meta {
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
}

/// What the install needs from the machine, so the logic can be tested without root.
pub trait Machine {
    /// Whether `unit` is active, activating, deactivating or reloading.
    fn running(&self, unit: &str) -> Result<bool, Refused>;
    fn daemon_reload(&self) -> Result<(), Refused>;
    /// The service a timer starts.
    fn timer_service(&self, timer: &str) -> Result<String, Refused>;
    /// The receiver's unit checks (privileged::check_units) on `units`, plus the extra
    /// checks for units installed this way ([`installed_unit_refusal`]).
    fn check_units(&self, e: &EnvSettings, units: &[String]) -> Result<(), Refused>;
    /// The gid of a group.
    fn gid(&self, group: &str) -> Result<u32, Refused>;
    /// Whether every folder from `/` down to `path` is root's and not group/other writable.
    fn root_controlled(&self, path: &str) -> Result<bool, Refused>;
    /// Set a file's owner (only root can; tests leave it).
    fn chown(&self, f: &File, uid: u32, gid: u32) -> Result<(), Refused>;
    /// Where live paths are: `/` on a machine, a test folder in tests.
    fn base(&self) -> &Path;
    /// The folders on root's PATH, sudo's secure_path and systemd's default PATH.
    fn path_dirs(&self) -> Vec<String>;
    /// The uid of user `name`, if there is one (through NSS, so a running DynamicUser's
    /// name counts as taken).
    fn user_id(&self, name: &str) -> Result<Option<u32>, Refused>;
    /// The gid of group `name`, if there is one.
    fn group_id(&self, name: &str) -> Result<Option<u32>, Refused>;
    /// Refused if making an account here would also make a mail spool.
    fn useradd_defaults(&self) -> Result<(), Refused>;
    /// Make the account with the fixed options (`useradd --system --no-create-home
    /// --user-group --shell /usr/sbin/nologin`, or `groupadd --system`); its uid or gid.
    fn make_account(&self, line: &AccountLine) -> Result<u32, Refused>;
    /// Remove an account this install just made (when its check after fails).
    fn remove_account(&self, line: &AccountLine) -> Result<(), Refused>;
    /// The deploy-model §4 account check, and no subuid or subgid range.
    fn account_check(&self, e: &EnvSettings, line: &AccountLine) -> Result<(), Refused>;
    /// `systemd-tmpfiles --create <dest>`.
    fn tmpfiles_create(&self, dest: &str) -> Result<(), Refused>;
    /// Refused unless `fs.protected_hardlinks` and `fs.protected_symlinks` are on.
    fn link_protection(&self) -> Result<(), Refused>;
    /// Before an nginx file is written: nginx is active, `nginx -t` passes on what is live
    /// (so a broken nginx is never blamed on this deploy), and its log folder is root's and
    /// not writable by its workers.
    fn nginx_ready(&self) -> Result<(), Refused>;
    /// `nginx -t`.
    fn nginx_test(&self) -> Result<(), Refused>;
    /// `systemctl reload nginx`, confirmed: the same master with a new set of workers within
    /// 15 seconds (`nginxproc`), or it counts as failed.
    fn nginx_reload(&self) -> Result<(), Refused>;
}

fn account_name(l: &AccountLine) -> (&str, bool) {
    match l {
        AccountLine::User { name, .. } => (name, false),
        AccountLine::Group { name } => (name, true),
    }
}

/// An `accounts` file's lines, checked against the env's settings, and the ones still to
/// make. A name that exists already must be one root's record says this env made, with the
/// same id; a user's name must also not be taken by someone else's group, nor a group's by a
/// user (`--user-group`, and so no one's group is handed to the env).
fn account_plan(m: &dyn Machine, e: &EnvSettings, known: &[MadeAccount], dest: &str, bytes: &[u8]) -> Result<Vec<AccountLine>, Refused> {
    let text = std::str::from_utf8(bytes).map_err(|_| Refused(format!("{dest}: not UTF-8")))?;
    let lines = crate::rootkinds::check_accounts(text, crate::rootkinds::AccountRules { accounts: &e.accounts, homes: &e.tmpfiles_dirs })
        .map_err(|r| Refused(format!("{dest}: {}", r.0)))?;
    let mut todo = vec![];
    for l in lines {
        let (name, group_only) = account_name(&l);
        let (u, g) = (m.user_id(name)?, m.group_id(name)?);
        let ours = |id: Option<u32>, go: bool| id.is_some_and(|id| known.iter().any(|k| k.name == name && k.id == id && k.group_only == go));
        let fine = match (group_only, u, g) {
            (false, None, None) | (true, None, None) => {
                todo.push(l);
                continue;
            }
            // Ours as made: a user with its own group, or a group alone.
            (false, Some(_), Some(_)) => ours(u, false),
            (true, None, Some(_)) => ours(g, true),
            _ => false,
        };
        if !fine {
            return Err(Refused(format!(
                "{dest}: {name} already exists as a user or group this env didn't make (if a deploy crashed while making it, remove it with userdel or groupdel and deploy again)"
            )));
        }
        // Checked again every deploy: a sudoers or polkit rule may have come since (review round 1).
        m.account_check(e, &l).map_err(|why| Refused(format!("{dest}: {name}: {}", why.0)))?;
    }
    Ok(todo)
}

/// Make the planned accounts, listing each in `<dir>/accounts-made.json` as soon as it is
/// made, then check each. One that fails its check is removed again. Accounts made stay if
/// the install fails later: they own nothing the install didn't give them (docs/root-kinds.md).
fn make_accounts(m: &dyn Machine, e: &EnvSettings, dir: &Path, todo: &[AccountLine], made: &mut Vec<MadeAccount>) -> Result<(), Refused> {
    if todo.is_empty() {
        return Ok(());
    }
    m.useradd_defaults()?;
    for l in todo {
        let (name, group_only) = account_name(l);
        let id = m.make_account(l)?;
        made.push(MadeAccount { name: name.to_string(), id, group_only });
        save_made(dir, made)?;
        if let Err(why) = m.account_check(e, l) {
            let removed = m.remove_account(l);
            if removed.is_ok() {
                made.pop();
                save_made(dir, made)?;
            }
            return Err(Refused(format!("{name}: {}{}", why.0, if removed.is_ok() { "; it was removed again" } else { "; removing it failed too" })));
        }
    }
    Ok(())
}

/// What a failed install says about the accounts it made, which stay.
fn kept(made: &[MadeAccount]) -> String {
    if made.is_empty() { String::new() } else { format!("; the accounts it made stay: {}", made.iter().map(|a| a.name.as_str()).collect::<Vec<_>>().join(", ")) }
}

/// Replace `<dir>/accounts-made.json` durably.
fn save_made(dir: &Path, made: &[MadeAccount]) -> Result<(), Refused> {
    let tmp = dir.join(format!("{ACCOUNTS_MADE}.tmp"));
    let _ = std::fs::remove_file(&tmp);
    write_new(&tmp, serde_json::to_string(made).expect("plain").as_bytes())?;
    std::fs::rename(&tmp, dir.join(ACCOUNTS_MADE)).map_err(|e| io(ACCOUNTS_MADE, e))
}

fn io(what: &str, e: std::io::Error) -> Refused {
    Refused(format!("{what}: {e}"))
}

fn sha256_hex(b: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(b).iter().map(|x| format!("{x:02x}")).collect()
}

/// Read a file of root's staging folder (never through a link, capped).
fn read_staged(p: &Path, cap: u64) -> Result<Vec<u8>, Refused> {
    use std::os::unix::fs::OpenOptionsExt;
    let f = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(p).map_err(|e| io(&p.display().to_string(), e))?;
    if !f.metadata().map_err(|e| io(&p.display().to_string(), e))?.is_file() {
        return Err(Refused(format!("{} is not a plain file", p.display())));
    }
    let mut b = vec![];
    f.take(cap + 1).read_to_end(&mut b).map_err(|e| io(&p.display().to_string(), e))?;
    if b.len() as u64 > cap {
        return Err(Refused(format!("{} is too big", p.display())));
    }
    Ok(b)
}

/// Write `bytes` to `p` and fsync it, refusing to replace anything (`O_EXCL`).
fn write_new(p: &Path, bytes: &[u8]) -> Result<(), Refused> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(p).map_err(|e| io(&p.display().to_string(), e))?;
    f.write_all(bytes).and_then(|()| f.sync_all()).map_err(|e| io(&p.display().to_string(), e))
}

/// The confirmed list for `seq`, read from root's staging folder.
pub fn confirmed(dir: &Path, seq: u64) -> Result<Confirmed, Refused> {
    let c: Confirmed = serde_json::from_slice(&read_staged(&dir.join("confirmed"), 1 << 20)?).map_err(|e| Refused(format!("confirmed: {e}")))?;
    if c.seq != seq {
        return Err(Refused(format!("the confirmed root files are for seq {}, not {seq}", c.seq)));
    }
    Ok(c)
}

/// The unit a root file affects, if it is a unit: `x.service` and `x.timer` themselves, and
/// `x.service` for a drop-in in `x.service.d/`.
pub fn affected_unit(dest: &str) -> Option<String> {
    let rest = dest.strip_prefix("/etc/systemd/system/")?;
    match rest.split_once('/') {
        None => Some(rest.to_string()),
        Some((dir, _)) => dir.strip_suffix(".d").map(str::to_string),
    }
}

/// Open the folder holding `dest` without following any link on the way, so the write and
/// the rename happen in exactly the folder that was checked.
pub(crate) fn open_parent(m: &dyn Machine, dest: &str) -> Result<(OwnedFd, std::ffi::CString), Refused> {
    let full = m.base().join(dest.trim_start_matches('/'));
    let parent = full.parent().ok_or_else(|| Refused(format!("{dest} has no folder")))?;
    let name = full.file_name().ok_or_else(|| Refused(format!("{dest} has no file name")))?;
    let mut fd = {
        let root = std::ffi::CString::new(m.base().as_os_str().as_bytes()).map_err(|_| Refused("bad base".into()))?;
        // SAFETY: a valid C string; the result is checked.
        let r = unsafe { libc::open(root.as_ptr(), libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
        if r < 0 {
            return Err(io("/", std::io::Error::last_os_error()));
        }
        // SAFETY: a fresh fd we own.
        unsafe { OwnedFd::from_raw_fd(r) }
    };
    let rel = parent.strip_prefix(m.base()).map_err(|_| Refused(format!("{dest} is outside the machine's root")))?;
    for part in rel.components() {
        let c = std::ffi::CString::new(part.as_os_str().as_bytes()).map_err(|_| Refused(format!("{dest}: bad path")))?;
        // SAFETY: a valid dirfd and C string; the result is checked.
        let r = unsafe { libc::openat(fd.as_raw_fd(), c.as_ptr(), libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
        if r < 0 {
            return Err(io(&format!("{dest}: the folder {}", part.as_os_str().to_string_lossy()), std::io::Error::last_os_error()));
        }
        // SAFETY: a fresh fd we own.
        fd = unsafe { OwnedFd::from_raw_fd(r) };
    }
    let name = std::ffi::CString::new(name.as_bytes()).map_err(|_| Refused(format!("{dest}: bad name")))?;
    Ok((fd, name))
}

/// What is at `name` in the folder `dir` now: absent, or a regular file (its bytes and
/// metadata). Anything else (a link, a folder, a FIFO) is refused.
fn live(dir: &OwnedFd, name: &std::ffi::CStr, dest: &str) -> Result<Option<(Vec<u8>, Meta)>, Refused> {
    // SAFETY: valid dirfd and C string; the result is checked.
    let r = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC) };
    if r < 0 {
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::ENOENT) {
            return Ok(None);
        }
        if e.raw_os_error() == Some(libc::ELOOP) {
            return Err(Refused(format!("{dest} is a link, not a plain file")));
        }
        return Err(io(&format!("{dest} (the live file)"), e));
    }
    // SAFETY: a fresh fd we own.
    let f = unsafe { File::from_raw_fd(r) };
    use std::os::unix::fs::MetadataExt;
    let md = f.metadata().map_err(|e| io(dest, e))?;
    if !md.is_file() {
        return Err(Refused(format!("{dest} is there but isn't a plain file")));
    }
    let mut b = vec![];
    f.take(crate::ROOT_FILE_KEEP_MAX + 1).read_to_end(&mut b).map_err(|e| io(dest, e))?;
    if b.len() as u64 > crate::ROOT_FILE_KEEP_MAX {
        return Err(Refused(format!("{dest} is too big to keep a copy of")));
    }
    Ok(Some((b, Meta { uid: md.uid(), gid: md.gid(), mode: md.mode() & 0o7777 })))
}

/// Write `bytes` to `name` in `dir` with this owner and mode, atomically: a temp file
/// created there with `O_EXCL` and mode 0600, given its owner and mode, synced, renamed over
/// the name, and the folder synced.
fn put(m: &dyn Machine, dir: &OwnedFd, name: &std::ffi::CStr, n: usize, bytes: &[u8], meta: Meta, dest: &str) -> Result<(), Refused> {
    let tmp = std::ffi::CString::new(format!(".{n}.gshank-tmp")).expect("plain");
    // SAFETY: valid dirfd and C strings; results checked.
    unsafe { libc::unlinkat(dir.as_raw_fd(), tmp.as_ptr(), 0) };
    let r = unsafe { libc::openat(dir.as_raw_fd(), tmp.as_ptr(), libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC, 0o600 as libc::c_uint) };
    if r < 0 {
        return Err(io(&format!("{dest} (temp file)"), std::io::Error::last_os_error()));
    }
    // SAFETY: a fresh fd we own.
    let mut f = unsafe { File::from_raw_fd(r) };
    let done = (|| {
        f.write_all(bytes).map_err(|e| io(dest, e))?;
        m.chown(&f, meta.uid, meta.gid)?;
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(std::fs::Permissions::from_mode(meta.mode)).map_err(|e| io(dest, e))?;
        f.sync_all().map_err(|e| io(dest, e))?;
        // SAFETY: valid dirfd and C strings.
        if unsafe { libc::renameat(dir.as_raw_fd(), tmp.as_ptr(), dir.as_raw_fd(), name.as_ptr()) } < 0 {
            return Err(io(&format!("{dest} (rename)"), std::io::Error::last_os_error()));
        }
        // SAFETY: a valid fd.
        unsafe { libc::fsync(dir.as_raw_fd()) };
        Ok(())
    })();
    if done.is_err() {
        // SAFETY: valid dirfd and C string.
        unsafe { libc::unlinkat(dir.as_raw_fd(), tmp.as_ptr(), 0) };
    }
    done
}

fn remove(dir: &OwnedFd, name: &std::ffi::CStr, dest: &str) -> Result<(), Refused> {
    // SAFETY: valid dirfd and C string.
    if unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) } < 0 {
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() != Some(libc::ENOENT) {
            return Err(io(&format!("{dest} (remove)"), e));
        }
    }
    // SAFETY: a valid fd.
    unsafe { libc::fsync(dir.as_raw_fd()) };
    Ok(())
}

/// Why `dest` can't be installed for env `e` now, if it can't: it must be one of the env's
/// `root_paths` (whose kind, owner and mode are used), its folders root-controlled, and a
/// `/usr/local/bin` name must not exist in another folder on root's PATH.
pub fn allowed<'a>(m: &dyn Machine, e: &'a EnvSettings, dest: &str) -> Result<&'a RootPath, Refused> {
    let rp = e.root_paths.iter().find(|rp| rp.path == dest).ok_or_else(|| Refused(format!("{dest} is not one of this env's root_paths")))?;
    // The tool-run kinds' checks and put-backs are being built (docs/root-kinds.md); until
    // then, only `sbin`, which no tool runs.

    let parent = Path::new(dest).parent().map(|p| p.display().to_string()).unwrap_or_default();
    if !m.root_controlled(&parent)? {
        return Err(Refused(format!("{parent} isn't root-controlled all the way down")));
    }
    if matches!(rp.kind, RootKind::File | RootKind::Sbin) {
        let name = Path::new(dest).file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        for d in m.path_dirs() {
            if d != parent && m.base().join(d.trim_start_matches('/')).join(&name).exists() {
                return Err(Refused(format!("{dest} would shadow {d}/{name}, which root's PATH also reaches")));
            }
        }
    }
    Ok(rp)
}

/// What `install` recorded before its first write, in `before.json`: what each `dest` was,
/// and the drop-in folders it had to make (removed again by a restore if empty).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Before {
    pub priors: Vec<Prior>,
    pub made: Vec<String>,
}

/// Every unit of the env, the units the root files touch, and the services their timers
/// start, all of which must be stopped while root files change. A timer's service that
/// can't be looked up yet (a new timer) can't be running either.
fn must_be_stopped(m: &dyn Machine, e: &EnvSettings, dests: &[String]) -> Vec<String> {
    let mut units: Vec<String> = e.units.iter().map(|u| u.name.clone()).collect();
    units.extend(dests.iter().filter_map(|d| affected_unit(d)));
    let timers: Vec<String> = units.iter().filter(|u| u.ends_with(".timer")).cloned().collect();
    for t in timers {
        if let Ok(s) = m.timer_service(&t) {
            units.push(s);
        }
    }
    units.sort();
    units.dedup();
    units
}

fn refuse_running(m: &dyn Machine, units: &[String]) -> Result<(), Refused> {
    for u in units {
        if m.running(u)? {
            return Err(Refused(format!("{u} is running; root files change only while the env's units are stopped")));
        }
    }
    Ok(())
}

/// A missing `<unit>.service.d/` folder for a drop-in, made by root (0755) once its parent
/// is checked; `None` if it was there already.
fn make_dropin_dir(m: &dyn Machine, dest: &str) -> Result<Option<String>, Refused> {
    let Some(parent) = Path::new(dest).parent() else { return Ok(None) };
    let p = parent.display().to_string();
    if !p.starts_with("/etc/systemd/system/") || !p.ends_with(".service.d") {
        return Ok(None);
    }
    let full = m.base().join(p.trim_start_matches('/'));
    match std::fs::symlink_metadata(&full) {
        Ok(md) if md.is_dir() => return Ok(None),
        Ok(_) => return Err(Refused(format!("{p} is there but isn't a folder"))),
        Err(_) => {}
    }
    if !m.root_controlled("/etc/systemd/system")? {
        return Err(Refused("/etc/systemd/system isn't root-controlled all the way down".into()));
    }
    let (pdir, name) = open_parent(m, &p)?;
    // SAFETY: a valid dirfd and C string; the result is checked.
    if unsafe { libc::mkdirat(pdir.as_raw_fd(), name.as_ptr(), 0o755) } < 0 {
        return Err(io(&p, std::io::Error::last_os_error()));
    }
    Ok(Some(p))
}

/// Install the confirmed root files for `seq` (`root-install`). Refuses a second run, any
/// of the env's units running, and anything not allowed; on any failure, puts back what it
/// changed (and reloads) before returning the error.
pub fn install(m: &dyn Machine, e: &EnvSettings, dir: &Path, seq: u64) -> Result<(), Refused> {
    if dir.join("before.json").exists() || dir.join("installed").exists() || dir.join("restored").exists() {
        return Err(Refused(format!("the root files for seq {seq} were already installed once")));
    }
    let c = confirmed(dir, seq)?;
    let dests: Vec<String> = c.files.iter().map(|f| f.dest.clone()).collect();
    // One file per path: a path listed twice would make the second "before" copy the first
    // new file, so a restore couldn't put the original back.
    let mut seen = std::collections::HashSet::new();
    if let Some(d) = dests.iter().find(|d| !seen.insert(d.as_str())) {
        return Err(Refused(format!("{d} is listed twice in the confirmed root files")));
    }
    // The env's units must be stopped: new settings must never take effect unchecked.
    refuse_running(m, &must_be_stopped(m, e, &dests))?;
    // Check everything, and read it all, before changing anything.
    let mut checked = vec![];
    let mut accounts = vec![];
    let mut names = std::collections::HashSet::new();
    let (mut tmp_lines, mut tmp_dests) = (vec![], vec![]);
    let mut nginx_files = vec![];
    for (n, f) in c.files.iter().enumerate() {
        let rp = allowed(m, e, &f.dest)?;
        let bytes = read_staged(&dir.join("root").join(n.to_string()), gshank_core::rootfile::MAX_ROOT_FILE as u64)?;
        gshank_core::rootfile::check_text(&bytes).map_err(|why| Refused(format!("{}: {why}", f.dest)))?;
        if sha256_hex(&bytes) != f.sha256 {
            return Err(Refused(format!("{}: the staged bytes aren't the confirmed ones", f.dest)));
        }
        if rp.kind == RootKind::Accounts {
            let text = String::from_utf8_lossy(&bytes);
            for l in crate::rootkinds::check_accounts(&text, crate::rootkinds::AccountRules { accounts: &e.accounts, homes: &e.tmpfiles_dirs }).unwrap_or_default() {
                let n = account_name(&l).0.to_string();
                if !names.insert(n.clone()) {
                    return Err(Refused(format!("{n} is in two accounts files")));
                }
            }
            accounts.extend(account_plan(m, e, &c.accounts_ok, &f.dest, &bytes)?);
        }
        if rp.kind == RootKind::Nginx {
            nginx_files.push((f.dest.clone(), crate::rootnginx::check(e, &f.dest, &bytes)?));
        }
        if rp.kind == RootKind::Tmpfiles {
            m.link_protection()?;
            let lines = crate::roottmp::check(e, &f.dest, &bytes)?;
            tmp_lines.extend(lines);
            tmp_dests.push(f.dest.clone());
        }
        checked.push((n, f.dest.clone(), bytes, Meta { uid: 0, gid: m.gid(&rp.group)?, mode: rp.mode_bits() }));
    }
    if !nginx_files.is_empty() {
        let live = |d: &str| -> Result<Option<Vec<u8>>, Refused> {
            let (pdir, name) = open_parent(m, d)?;
            Ok(live(&pdir, &name, d)?.map(|(b, _)| b))
        };
        crate::rootnginx::check_set(e, &nginx_files, &live)?;
        m.nginx_ready()?;
    }
    // What the tmpfiles lines reach, read before anything is recorded, so a refusal here
    // (a link, a second name) leaves the seq free to try again (review round 1).
    let tmp_record = if tmp_dests.is_empty() { None } else { Some(crate::roottmp::reached(m, e, &tmp_lines)?) };
    // Record what each was, durably, before the first write; make drop-in folders.
    let before = dir.join("before");
    std::fs::create_dir(&before).map_err(|e| io("before/", e))?;
    let mut made = vec![];
    let mut plan = vec![];
    let mut priors = vec![];
    let prepared = (|| {
        for (n, dest, bytes, meta) in checked {
            if let Some(d) = make_dropin_dir(m, &dest)? {
                made.push(d);
            }
            let (pdir, name) = open_parent(m, &dest)?;
            let was = live(&pdir, &name, &dest)?;
            if e.root_paths.iter().any(|rp| rp.path == dest && rp.kind.is_newer()) {
                let now = was.as_ref().map(|(b, _)| sha256_hex(b));
                if now != c.files[n].was {
                    return Err(Refused(format!("{dest} changed since the operator was shown it")));
                }
            }
            if let Some((b, _)) = &was {
                write_new(&before.join(n.to_string()), b)?;
            }
            priors.push(Prior { dest: dest.clone(), was: was.as_ref().map(|(_, m)| *m) });
            plan.push((n, dest, pdir, name, bytes, meta, was));
        }
        write_new(&dir.join("before.json"), serde_json::to_string(&Before { priors: priors.clone(), made: made.clone() }).expect("plain").as_bytes())?;
        if let Some(t) = &tmp_record {
            crate::roottmp::save(dir, t)?;
        }
        Ok(())
    })();
    if let Err(why) = prepared {
        remove_made(m, &made);
        return Err(why);
    }
    // Write; reload; check the units as systemd now sees them; record. Any failure puts
    // back what was written.
    let units: Vec<String> = dests.iter().filter_map(|d| affected_unit(d)).collect();
    let mut written = 0;
    let mut made_accounts = vec![];
    let mut reload_tried = false;
    let result = (|| {
        // Accounts first: once the sysusers file is live, a systemd-sysusers run (at boot,
        // say) would make them its own way (review round 1).
        make_accounts(m, e, dir, &accounts, &mut made_accounts)?;
        for (n, dest, pdir, name, bytes, meta, _) in &plan {
            put(m, pdir, name, *n, bytes, *meta, dest)?;
            written += 1;
        }
        // Read again just before the run: nothing may have changed since the record (an
        // app process outside the env's units, say: review round 2).
        if let Some(t) = &tmp_record
            && crate::roottmp::reached(m, e, &tmp_lines)? != *t
        {
            return Err(Refused("what the tmpfiles lines reach changed since it was recorded".into()));
        }
        for d in &tmp_dests {
            m.tmpfiles_create(d)?;
        }
        if !units.is_empty() {
            m.daemon_reload()?;
            let mut services: Vec<String> = units.iter().filter(|u| u.ends_with(".service")).cloned().collect();
            for t in units.iter().filter(|u| u.ends_with(".timer")) {
                services.push(m.timer_service(t)?);
            }
            m.check_units(e, &services)?;
        }
        // nginx last: its own test, then a reload that must be seen to take.
        if !nginx_files.is_empty() {
            m.nginx_test()?;
            reload_tried = true;
            m.nginx_reload()?;
        }
        write_new(&dir.join("installed"), b"")
    })();
    if let Err(why) = result {
        let mut left = 0;
        let tmp_back = crate::roottmp::load(dir).and_then(|t| crate::roottmp::put_back(m, &t)).map(|notes| left = crate::roottmp::save_notes(dir, &notes));
        let files_back = put_back(m, &plan.iter().take(written).map(|(n, d, p, nm, _, _, w)| (*n, d.clone(), p, nm, w.clone())).collect::<Vec<_>>(), &before);
        // nginx is judged on its own files' put-back (round 2).
        let nginx_files_back = files_back.is_ok();
        let back = tmp_back.and(files_back).and_then(|()| rerun_old_tmpfiles(m, &tmp_dests, &priors));
        remove_made(m, &made);
        let reload = if units.is_empty() { Ok(()) } else { m.daemon_reload() };
        // The old nginx files are back: nginx must pass its test on them, and serve them
        // again if a reload was tried. Not when the put-back failed: nginx would load a mix
        // (review round 1). Independent of the daemon-reload's result.
        let nginx_after = if nginx_files.is_empty() || written == 0 {
            Ok(())
        } else if !nginx_files_back {
            Err(Refused(format!(
                "nginx's files on disk are a mix of old and new, so nginx was {}; don't restart nginx until they are fixed",
                if reload_tried { "left serving whatever its last reload loaded" } else { "not reloaded and still serves the previous files" }
            )))
        } else {
            m.nginx_test()
                .and_then(|()| if reload_tried { m.nginx_reload() } else { Ok(()) })
                .map_err(|r| if reload_tried { Refused(format!("{}; nginx may still be serving the new files: check `nginx -t`, then `systemctl reload nginx`", r.0)) } else { r })
        };
        let reload = match (reload, nginx_after) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(a), Ok(())) | (Ok(()), Err(a)) => Err(a),
            (Err(a), Err(b)) => Err(Refused(format!("{}; {}", a.0, b.0))),
        };
        if back.is_ok() {
            let _ = write_new(&dir.join("restored"), b"");
        }
        return Err(match (back, reload) {
            (Ok(()), Ok(())) => Refused(format!(
                "{}; the root files were put back as they were{}{}",
                why.0,
                kept(&made_accounts),
                if left > 0 {
                    format!("; {left} path(s) the app changed since were left as they are (see {})", dir.join(crate::roottmp::TMPFILES_LEFT).display())
                } else {
                    String::new()
                }
            )),
            (Err(b), r) => Refused(format!(
                "{}; putting the root files back failed too: {} (the originals are in {}){}",
                why.0,
                b.0,
                before.display(),
                r.err().map(|r| format!("; {}", r.0)).unwrap_or_default()
            )),
            (Ok(()), Err(r)) => Refused(format!("{}; the root files were put back, but what follows failed: {}", why.0, r.0)),
        });
    }
    Ok(())
}

/// After a put-back, run the old tmpfiles files again, only those that were there before
/// (docs/root-kinds.md: a new kind's put-back doesn't run its tool for a file that was new).
fn rerun_old_tmpfiles(m: &dyn Machine, tmp_dests: &[String], priors: &[Prior]) -> Result<(), Refused> {
    for d in tmp_dests {
        if priors.iter().any(|p| p.dest == *d && p.was.is_some()) {
            m.tmpfiles_create(d)?;
        }
    }
    Ok(())
}

/// Remove the drop-in folders an install made, if they're empty again.
fn remove_made(m: &dyn Machine, made: &[String]) {
    for d in made {
        let _ = std::fs::remove_dir(m.base().join(d.trim_start_matches('/')));
    }
}

type Back<'a> = (usize, String, &'a OwnedFd, &'a std::ffi::CString, Option<(Vec<u8>, Meta)>);

fn put_back(m: &dyn Machine, items: &[Back], before: &Path) -> Result<(), Refused> {
    let mut first_err = None;
    for (n, dest, pdir, name, was) in items {
        let r = match was {
            Some((_, meta)) => read_staged(&before.join(n.to_string()), crate::ROOT_FILE_KEEP_MAX).and_then(|b| put(m, pdir, name, *n, &b, *meta, dest)),
            None => remove(pdir, name, dest),
        };
        if let Err(e) = r {
            first_err.get_or_insert(e);
        }
    }
    first_err.map_or(Ok(()), Err)
}

/// Put back what `install` replaced for `seq` (`root-restore`), exactly: files that were new
/// are removed; the rest get their old bytes, owner and mode; drop-in folders it made are
/// removed if empty. Then reload. It runs whenever an install began (even one that was
/// interrupted), not after an earlier restore, and only while the env's units are stopped.
pub fn restore(m: &dyn Machine, e: &EnvSettings, dir: &Path, seq: u64) -> Result<(), Refused> {
    if !dir.join("before.json").exists() {
        return Err(Refused(format!("nothing was installed for seq {seq}, so there is nothing to put back")));
    }
    if dir.join("restored").exists() {
        return Err(Refused(format!("the root files for seq {seq} were already put back")));
    }
    confirmed(dir, seq)?;
    let b: Before = serde_json::from_slice(&read_staged(&dir.join("before.json"), 1 << 20)?).map_err(|e| Refused(format!("before.json: {e}")))?;
    let dests: Vec<String> = b.priors.iter().map(|p| p.dest.clone()).collect();
    refuse_running(m, &must_be_stopped(m, e, &dests))?;
    let mut items = vec![];
    for (n, p) in b.priors.iter().enumerate() {
        let (pdir, name) = open_parent(m, &p.dest)?;
        items.push((n, p.dest.clone(), pdir, name, p.was.map(|meta| (vec![], meta))));
    }
    let refs: Vec<Back> = items.iter().map(|(n, d, p, nm, w)| (*n, d.clone(), p, nm, w.clone())).collect();
    // nginx's files after the put-back must still hang together: if not, nothing goes back
    // (round 2, below).
    let ngx = crate::rootnginx::nginx_dests(e, &dests);
    let nginx_set = if ngx.is_empty() {
        Ok(())
    } else {
        (|| -> Result<(), Refused> {
            let mut after = vec![];
            for (n, p) in b.priors.iter().enumerate() {
                if ngx.iter().any(|d| d.as_path() == Path::new(&p.dest)) && p.was.is_some() {
                    let bytes = read_staged(&dir.join("before").join(n.to_string()), crate::ROOT_FILE_KEEP_MAX)?;
                    after.push((p.dest.clone(), crate::rootnginx::check(e, &p.dest, &bytes)?));
                }
            }
            let gone: Vec<String> = b.priors.iter().filter(|p| p.was.is_none()).map(|p| p.dest.clone()).collect();
            let live = |d: &str| -> Result<Option<Vec<u8>>, Refused> {
                if gone.iter().any(|g| g == d) {
                    return Ok(None);
                }
                let (pdir, name) = open_parent(m, d)?;
                Ok(live(&pdir, &name, d)?.map(|(b, _)| b))
            };
            crate::rootnginx::check_set(e, &after, &live)
        })()
    };
    // nginx must be able to take the old files before anything goes back: otherwise disk and
    // what nginx serves would differ, for the next reload by anyone to pick up unchecked
    // (round 2). Putting them back anyway is the operator's call, by hand.
    if !ngx.is_empty() {
        nginx_set.map_err(|r| Refused(format!("nothing was put back: nginx's files after it wouldn't hang together: {}", r.0)))?;
        m.nginx_ready().map_err(|r| Refused(format!("nothing was put back: {}", r.0)))?;
    }
    // Owners and modes first; the files go back even if that part failed, and the error
    // is reported at the end (review round 1).
    let tmp_back = crate::roottmp::load(dir).and_then(|t| crate::roottmp::put_back(m, &t)).map(|notes| {
        crate::roottmp::save_notes(dir, &notes);
    });
    put_back(m, &refs, &dir.join("before"))?;
    remove_made(m, &b.made);
    // The files are back: once only, whatever follows (round 2).
    write_new(&dir.join("restored"), b"")?;
    let tmp_dests: Vec<String> = dests.iter().filter(|d| e.root_paths.iter().any(|rp| rp.path == **d && rp.kind == RootKind::Tmpfiles)).cloned().collect();
    let mut errs: Vec<String> = vec![];
    if let Err(r) = tmp_back.and_then(|()| rerun_old_tmpfiles(m, &tmp_dests, &b.priors)) {
        errs.push(format!("{} (owners and modes: see {} and fix by hand)", r.0, dir.join(crate::roottmp::TMPFILES_BEFORE).display()));
    }
    if dests.iter().any(|d| affected_unit(d).is_some())
        && let Err(r) = m.daemon_reload()
    {
        errs.push(format!("{}; run `systemctl daemon-reload`", r.0));
    }
    if !ngx.is_empty()
        && let Err(r) = m.nginx_test().and_then(|()| m.nginx_reload())
    {
        errs.push(format!("{}; nginx may still be serving the deploy's files: check `nginx -t`, then `systemctl reload nginx`", r.0));
    }
    if errs.is_empty() { Ok(()) } else { Err(Refused(format!("the root files were put back, but: {}", errs.join("; ")))) }
}

/// What the module path held before `module_install` for a seq, kept in the env's snapshot
/// folder as `module.before.<seq>.json` (its bytes, if any, in `module.before.<seq>`), and
/// the sha256 of the module that install wrote.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModuleBefore {
    pub seq: u64,
    pub path: String,
    pub was: Option<Meta>,
    pub sha256: Option<String>,
    pub installed: String,
}

/// How many deploys' module records the snapshot folder keeps.
pub const MODULE_RECORDS_KEPT: usize = 10;

fn module_record(snap: &Path, seq: u64) -> (PathBuf, PathBuf, PathBuf) {
    (snap.join(format!("module.before.{seq}.json")), snap.join(format!("module.before.{seq}")), snap.join(format!("module.restored.{seq}")))
}

/// Make the env's snapshot folder (root's, 0700) if it is missing, in a folder root controls
/// all the way down; refuse anything there that isn't a folder of root's alone.
fn snapshot_folder(m: &dyn Machine, snap: &Path) -> Result<(), Refused> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    let parent = snap.parent().ok_or_else(|| Refused(format!("{} has no folder", snap.display())))?;
    if !m.root_controlled(&parent.display().to_string())? {
        return Err(Refused(format!("{} isn't root-controlled all the way down", parent.display())));
    }
    // SAFETY: no arguments; always succeeds.
    let me = unsafe { libc::geteuid() };
    match std::fs::symlink_metadata(snap) {
        Ok(md) if md.is_dir() && md.permissions().mode() & 0o077 == 0 && md.uid() == me => Ok(()),
        Ok(_) => Err(Refused(format!("{} is there but isn't a folder only root can enter", snap.display()))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::DirBuilder::new().recursive(true).mode(0o700).create(snap).map_err(|e| io(&snap.display().to_string(), e))?;
            std::fs::set_permissions(snap, std::fs::Permissions::from_mode(0o700)).map_err(|e| io(&snap.display().to_string(), e))
        }
        Err(e) => Err(io(&snap.display().to_string(), e)),
    }
}

/// The seqs of the module records in `snap`.
fn module_record_seqs(snap: &Path) -> Vec<u64> {
    let Ok(list) = std::fs::read_dir(snap) else { return vec![] };
    list.flatten()
        .filter_map(|e| e.file_name().to_str().and_then(|n| n.strip_prefix("module.before.")).and_then(|n| n.strip_suffix(".json")).and_then(|n| n.parse().ok()))
        .collect()
}

/// Remove the module records of all but the newest [`MODULE_RECORDS_KEPT`] seqs, never
/// `keep`'s.
fn prune_module_records(snap: &Path, keep: u64) {
    let mut seqs = module_record_seqs(snap);
    seqs.sort_unstable();
    seqs.reverse();
    for old in seqs.into_iter().skip(MODULE_RECORDS_KEPT).filter(|s| *s != keep) {
        let (rec, bytes, restored) = module_record(snap, old);
        for f in [bytes, restored, rec] {
            let _ = std::fs::remove_file(f);
        }
    }
}

/// Put a module env's checked copy (`copy`, made by the module check) live at
/// `<modules_dir>/<service>.toml`, root:root 0644 (docs/module-envs.md step 3). Once per seq.
/// Before the write it records, durably, what the path held (bytes, owner and mode, or
/// nothing) and the new module's sha256 in `snap`, the env's snapshot folder, made if
/// missing. The write is one rename in a folder opened without following links, so a failure
/// leaves the old file as it was.
pub fn module_install(m: &dyn Machine, ms: &crate::settings::ModuleSettings, copy: &Path, snap: &Path, seq: u64) -> Result<(), Refused> {
    let dest = ms.path().display().to_string();
    let (rec, bytes_at, restored) = module_record(snap, seq);
    snapshot_folder(m, snap)?;
    if rec.exists() || bytes_at.exists() || restored.exists() {
        return Err(Refused(format!("the module for seq {seq} was already installed once")));
    }
    // Seqs only grow: a record from a later one means this is a replay, or the receiver's
    // state was reset (then the operator clears the old records by hand).
    if let Some(later) = module_record_seqs(snap).into_iter().find(|s| *s > seq) {
        return Err(Refused(format!("{} has a record of seq {later}, later than {seq}", snap.display())));
    }
    let bytes = read_staged(copy, crate::modulecheck::MAX_BYTES)?;
    if std::str::from_utf8(&bytes).is_err() {
        return Err(Refused(format!("{}: the module is not UTF-8 text", copy.display())));
    }
    if !m.root_controlled(&ms.modules_dir.display().to_string())? {
        return Err(Refused(format!("{} isn't root-controlled all the way down", ms.modules_dir.display())));
    }
    let (pdir, name) = open_parent(m, &dest)?;
    let was = live(&pdir, &name, &dest)?;
    if let Some((b, _)) = &was {
        write_new(&bytes_at, b)?;
    }
    let before =
        ModuleBefore { seq, path: dest.clone(), was: was.as_ref().map(|(_, meta)| *meta), sha256: was.as_ref().map(|(b, _)| sha256_hex(b)), installed: sha256_hex(&bytes) };
    write_new(&rec, serde_json::to_string(&before).expect("plain").as_bytes())?;
    prune_module_records(snap, seq);
    put(m, &pdir, &name, 0, &bytes, Meta { uid: 0, gid: 0, mode: 0o644 }, &dest).map_err(|e| Refused(format!("{}; the old module is still in place", e.0)))
}

/// Put back what `module_install` replaced for `seq`: the old bytes, owner and mode, or no file
/// if there was none. Once per seq. Nothing to do if that install never recorded anything
/// (it refused before writing) or the old module is still there (its write failed). Refused if
/// the live file is neither what that install wrote nor what was there before: a later deploy's
/// module is never replaced by an older one's record.
pub fn module_restore(m: &dyn Machine, ms: &crate::settings::ModuleSettings, snap: &Path, seq: u64) -> Result<(), Refused> {
    let dest = ms.path().display().to_string();
    let (rec, bytes_at, restored) = module_record(snap, seq);
    if restored.exists() {
        return Err(Refused(format!("the module for seq {seq} was already put back")));
    }
    if !rec.exists() {
        // The install refused before its record (and so before any write); a stray copy of
        // the old bytes from an install cut off just after it is removed.
        let _ = std::fs::remove_file(&bytes_at);
        return Ok(());
    }
    // Only the latest install can be put back: a later one owns the file now, even if it
    // wrote the same bytes.
    if let Some(later) = module_record_seqs(snap).into_iter().find(|s| *s > seq) {
        return Err(Refused(format!("seq {later} installed a module after seq {seq}; leaving it")));
    }
    let b: ModuleBefore = serde_json::from_slice(&read_staged(&rec, 1 << 16)?).map_err(|e| Refused(format!("{}: {e}", rec.display())))?;
    if b.seq != seq || b.path != dest {
        return Err(Refused(format!("{} is for seq {} at {}, not seq {seq} at {dest}", rec.display(), b.seq, b.path)));
    }
    let (pdir, name) = open_parent(m, &dest)?;
    let now = live(&pdir, &name, &dest)?.map(|(bytes, _)| sha256_hex(&bytes));
    if now.as_deref() != Some(b.installed.as_str()) {
        if now == b.sha256 {
            return write_new(&restored, b"");
        }
        return Err(Refused(format!("{dest} is neither the module seq {seq} installed nor the one before it; leaving it")));
    }
    match (b.was, b.sha256) {
        (Some(meta), Some(sum)) => {
            let old = read_staged(&bytes_at, crate::ROOT_FILE_KEEP_MAX)?;
            if sha256_hex(&old) != sum {
                return Err(Refused(format!("{} isn't the module that was there before", bytes_at.display())));
            }
            put(m, &pdir, &name, 0, &old, meta, &dest)?;
        }
        (None, None) => remove(&pdir, &name, &dest)?,
        _ => return Err(Refused(format!("{} is inconsistent", rec.display()))),
    }
    write_new(&restored, b"")
}

/// The extra checks on a unit installed this way, from its `systemctl show` properties
/// (docs/apply-root.md §7): `User=` empty or the env's app user (even with `DynamicUser`);
/// a `*Directory=` that already exists must be the app user's (with `DynamicUser`, it may not
/// exist yet at all); no `*DirectorySymlink=`.
/// Folder names under /etc, /run, /var/lib, /var/cache or /var/log that root reads config or
/// credentials from: no unit installed this way may name one, even if it is its own name.
pub(crate) fn root_reads_dir(name: &str) -> bool {
    ROOT_READ_DIRS.contains(&name) || name.starts_with("systemd")
}

const ROOT_READ_DIRS: &[&str] = &[
    "polkit-1",
    "polkit",
    "credstore",
    "credstore.encrypted",
    "sysctl.d",
    "tmpfiles.d",
    "sysusers.d",
    "binfmt.d",
    "modules-load.d",
    "udev",
    "extensions",
    "confexts",
    "sudoers.d",
    "ssh",
    "sshd",
    "pam.d",
    "security",
    "cron.d",
    "apparmor.d",
    "dbus-1",
    "NetworkManager",
    "environment.d",
    "repart.d",
    "kernel",
    "initramfs-tools",
    "apt",
    "dpkg",
    "netplan",
    "nftables.d",
    "docker",
    "containers",
];

pub fn installed_unit_refusal(unit: &str, props: &std::collections::HashMap<String, String>, app_user: &str, own_dirs: &[String], app_uid: u32, base: &Path) -> Option<String> {
    let stem = unit.strip_suffix(".service").unwrap_or(unit);
    let user = props.get("User").map(String::as_str).unwrap_or("");
    if !user.is_empty() && user != app_user {
        return Some(format!("User={user}: a unit installed this way runs as the app's own user, {app_user}"));
    }
    let dynamic = props.get("DynamicUser").is_some_and(|v| v == "yes");
    for k in ["StateDirectorySymlink", "RuntimeDirectorySymlink", "CacheDirectorySymlink", "LogsDirectorySymlink"] {
        // systemd 259 shows every plain entry as `name:` (nothing after the colon: no links). Anything else (a link after the colon, or a word with no colon)
        // would have systemd make links as root.
        if props.get(k).is_some_and(|v| v.split_whitespace().any(|e| e.split_once(':').is_none_or(|(_, links)| !links.is_empty()))) {
            return Some(format!("{k}: systemd would make links for it as root"));
        }
    }
    for (key, root) in
        [("StateDirectory", "var/lib"), ("RuntimeDirectory", "run"), ("CacheDirectory", "var/cache"), ("LogsDirectory", "var/log"), ("ConfigurationDirectory", "etc")]
    {
        let names: Vec<&str> = props.get(key).map(String::as_str).unwrap_or("").split_whitespace().map(|n| n.split(':').next().unwrap_or(n)).collect();
        if let Err(why) = crate::helper::dir_names_ok(&names) {
            return Some(format!("{key}: {why}"));
        }
        for name in &names {
            // One part, and the app's own: systemd makes a missing folder the app user's, so a
            // name root reads (polkit-1, credstore, sysctl.d) or a longer one (whose parts the
            // app could swap for a link before the next start) would hand root's ground to the
            // app (challenger rounds 1 and 2, 1 Dec).
            let own = *name == app_user || *name == stem || name.starts_with(&format!("{app_user}-")) || own_dirs.iter().any(|d| d == name);
            // ...and never a folder root reads, whatever the app user is called (an app user
            // `polkit` would make `polkit-1` its own; challenger round 3).
            let roots = root_reads_dir(name);
            if name.contains('/') || !own || roots {
                return Some(format!("{key}={name}: a unit installed this way may use only its own one-part folder ({app_user}, {stem} or {app_user}-…)"));
            }
        }
        for name in names {
            let p: PathBuf = base.join(root).join(name);
            let Ok(md) = std::fs::symlink_metadata(&p) else { continue };
            use std::os::unix::fs::MetadataExt;
            // With DynamicUser, systemd would hand over whatever is already there (another
            // dynamic service's state, say): refuse any existing folder.
            let ok = !dynamic && !md.file_type().is_symlink() && md.uid() == app_uid;
            if !ok {
                return Some(format!("{key}={name}: {} already exists and isn't {app_user}'s, so systemd would hand it over", p.display()));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    type Ids = (Option<u32>, Option<u32>);

    struct Fake {
        base: tempfile::TempDir,
        running: Vec<&'static str>,
        refuse_units: bool,
        reloads: RefCell<u32>,
        /// name -> (uid, gid) of the machine's accounts.
        accounts: RefCell<std::collections::BTreeMap<String, Ids>>,
        /// Accounts whose check after making fails.
        bad_accounts: Vec<&'static str>,
        mail_spool: bool,
        /// The tmpfiles files run, in order; a run of a file containing `FAIL` fails after
        /// applying the lines before it.
        tmp_runs: RefCell<Vec<String>>,
        /// nginx calls, in order; the next reload fails once if set; the live config is broken.
        nginx: RefCell<Vec<String>>,
        reload_fails: std::cell::Cell<bool>,
        nginx_broken: bool,
    }

    impl Machine for Fake {
        fn running(&self, unit: &str) -> Result<bool, Refused> {
            Ok(self.running.contains(&unit))
        }
        fn daemon_reload(&self) -> Result<(), Refused> {
            *self.reloads.borrow_mut() += 1;
            Ok(())
        }
        fn timer_service(&self, timer: &str) -> Result<String, Refused> {
            Ok(timer.replace(".timer", ".service"))
        }
        fn check_units(&self, _e: &EnvSettings, _units: &[String]) -> Result<(), Refused> {
            if self.refuse_units { Err(Refused("User=root: a unit installed this way runs as the app's own user".into())) } else { Ok(()) }
        }
        fn gid(&self, _group: &str) -> Result<u32, Refused> {
            Ok(unsafe { libc::getgid() })
        }
        fn root_controlled(&self, _path: &str) -> Result<bool, Refused> {
            Ok(true)
        }
        fn chown(&self, _f: &File, _uid: u32, _gid: u32) -> Result<(), Refused> {
            Ok(())
        }
        fn base(&self) -> &Path {
            self.base.path()
        }
        fn path_dirs(&self) -> Vec<String> {
            vec!["/usr/local/bin".into(), "/usr/bin".into()]
        }
        fn user_id(&self, name: &str) -> Result<Option<u32>, Refused> {
            Ok(self.accounts.borrow().get(name).and_then(|a| a.0))
        }
        fn group_id(&self, name: &str) -> Result<Option<u32>, Refused> {
            Ok(self.accounts.borrow().get(name).and_then(|a| a.1))
        }
        fn useradd_defaults(&self) -> Result<(), Refused> {
            if self.mail_spool { Err(Refused("CREATE_MAIL_SPOOL=yes".into())) } else { Ok(()) }
        }
        fn make_account(&self, line: &AccountLine) -> Result<u32, Refused> {
            let mut a = self.accounts.borrow_mut();
            let id = 900 + a.len() as u32;
            let (name, group_only) = account_name(line);
            a.insert(name.into(), if group_only { (None, Some(id)) } else { (Some(id), Some(id)) });
            Ok(id)
        }
        fn remove_account(&self, line: &AccountLine) -> Result<(), Refused> {
            self.accounts.borrow_mut().remove(account_name(line).0);
            Ok(())
        }
        fn tmpfiles_create(&self, dest: &str) -> Result<(), Refused> {
            use std::os::unix::fs::PermissionsExt;
            self.tmp_runs.borrow_mut().push(dest.to_string());
            let text = std::fs::read_to_string(at(self, dest)).map_err(|e| Refused(e.to_string()))?;
            for l in text.lines() {
                if l.contains("FAIL") {
                    return Err(Refused("systemd-tmpfiles --create failed".into()));
                }
                let f: Vec<&str> = l.split_whitespace().collect();
                if f.len() < 3 || f[0].starts_with('#') {
                    continue;
                }
                let p = at(self, f[1]);
                let mode = u32::from_str_radix(f[2], 8).unwrap();
                let targets: Vec<PathBuf> = if let Some((_, suffix)) = f[1].rsplit_once('*') {
                    let suffix = suffix.to_string();
                    std::fs::read_dir(p.parent().unwrap())
                        .map(|r| r.flatten().filter(|e| e.file_name().to_str().is_some_and(|n| n.ends_with(&suffix) && !n.starts_with('.'))).map(|e| e.path()).collect())
                        .unwrap_or_default()
                } else {
                    vec![p.clone()]
                };
                match f[0] {
                    "d" => std::fs::create_dir_all(&p).unwrap(),
                    "f" if !p.exists() => std::fs::write(&p, "").unwrap(),
                    _ => {}
                }
                for t in targets.iter().filter(|t| t.exists()) {
                    std::fs::set_permissions(t, std::fs::Permissions::from_mode(mode)).unwrap();
                }
            }
            Ok(())
        }
        fn link_protection(&self) -> Result<(), Refused> {
            Ok(())
        }
        fn nginx_ready(&self) -> Result<(), Refused> {
            self.nginx.borrow_mut().push("ready".into());
            if self.nginx_broken { Err(Refused("the live nginx config already fails its test".into())) } else { Ok(()) }
        }
        fn nginx_test(&self) -> Result<(), Refused> {
            // Fails while any live nginx file holds the word BAD.
            self.nginx.borrow_mut().push("test".into());
            for d in ["etc/nginx/conf.d", "etc/nginx/snippets"] {
                for f in std::fs::read_dir(self.base.path().join(d)).unwrap().flatten() {
                    if std::fs::read_to_string(f.path()).unwrap_or_default().contains("BAD") {
                        return Err(Refused("nginx -t failed".into()));
                    }
                }
            }
            Ok(())
        }
        fn nginx_reload(&self) -> Result<(), Refused> {
            self.nginx.borrow_mut().push("reload".into());
            if self.reload_fails.replace(false) { Err(Refused("no new workers took over within 15 seconds".into())) } else { Ok(()) }
        }
        fn account_check(&self, _e: &EnvSettings, line: &AccountLine) -> Result<(), Refused> {
            if self.bad_accounts.contains(&account_name(line).0) { Err(Refused("sudo grants it rights".into())) } else { Ok(()) }
        }
    }

    fn fake() -> Fake {
        let base = tempfile::tempdir().unwrap();
        for d in ["etc/systemd/system", "usr/local/bin", "usr/local/sbin", "usr/bin", "etc/tmpfiles.d", "etc/sysusers.d", "var/lib", "etc/nginx/conf.d", "etc/nginx/snippets"] {
            std::fs::create_dir_all(base.path().join(d)).unwrap();
        }
        Fake {
            base,
            running: vec![],
            refuse_units: false,
            reloads: RefCell::new(0),
            accounts: RefCell::new(Default::default()),
            bad_accounts: vec![],
            mail_spool: false,
            tmp_runs: RefCell::new(vec![]),
            nginx: RefCell::new(vec![]),
            reload_fails: std::cell::Cell::new(false),
            nginx_broken: false,
        }
    }

    const UNIT: &str = "/etc/systemd/system/wiki.service";
    const SCRIPT: &str = "/usr/local/bin/wiki-check";

    fn env() -> EnvSettings {
        let t = format!(
            "host = \"a\"\n[env.e]\napp = \"notes\"\napp_dir = \"/services/notes\"\napp_user = \"wiki\"\nunits = [\"wiki.service\"]\ngated = true\npasskeys = [\"{}\"]\norigin = \"https://x\"\n[[env.e.root_paths]]\npath = \"{UNIT}\"\nkind = \"unit\"\nowner = \"root\"\ngroup = \"root\"\nmode = \"0644\"\n[[env.e.root_paths]]\npath = \"{SCRIPT}\"\nkind = \"file\"\nowner = \"root\"\ngroup = \"root\"\nmode = \"0755\"\n",
            crate::passkey::testkit::pinned(&crate::passkey::testkit::key(7))
        );
        crate::settings::Settings::parse(&t).unwrap().env("e").unwrap().clone()
    }

    /// Stage `files` (dest, bytes) for seq 5, as gshank-apply-root does.
    fn stage(files: &[(&str, &str)]) -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir(d.path().join("root")).unwrap();
        let mut list = vec![];
        for (n, (dest, b)) in files.iter().enumerate() {
            std::fs::write(d.path().join("root").join(n.to_string()), b).unwrap();
            list.push(ConfirmedFile { dest: dest.to_string(), sha256: sha256_hex(b.as_bytes()), was: None });
        }
        std::fs::write(d.path().join("confirmed"), serde_json::to_string(&Confirmed { seq: 5, files: list, accounts_ok: vec![] }).unwrap()).unwrap();
        d
    }

    fn at(m: &Fake, dest: &str) -> PathBuf {
        m.base.path().join(dest.trim_start_matches('/'))
    }

    fn mode(p: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(p).unwrap().permissions().mode() & 0o7777
    }

    const SBIN: &str = "/usr/local/sbin/wiki-rotate";
    const ACCOUNTS: &str = "/etc/sysusers.d/wiki-account.conf";
    const MAPS: &str = "/etc/nginx/conf.d/wiki-maps.conf";
    const SNIP: &str = "/etc/nginx/snippets/wiki-proxy.conf";
    const TMPFILES: &str = "/etc/tmpfiles.d/wiki-dirs.conf";

    /// env() with the newer kinds: an `sbin` script and a `tmpfiles` file.
    fn newer_env() -> EnvSettings {
        let mut e = env();
        e.file_prefix = Some("wiki-".into());
        e.tmpfiles_dirs = vec![PathBuf::from("/var/lib/wiki")];
        e.accounts = vec!["wiki".into(), "wiki-db".into()];
        e.nginx_prefix = Some("wiki_".into());
        e.nginx_ports = vec![8790];
        e.hostnames = vec!["wiki.example.com".into()];
        for (path, kind, mode) in [(MAPS, RootKind::Nginx, "0644"), (SNIP, RootKind::Nginx, "0644")] {
            e.root_paths.push(RootPath { path: path.into(), kind, owner: "root".into(), group: "root".into(), mode: mode.into() });
        }
        for (path, kind, mode) in [(SBIN, RootKind::Sbin, "0755"), (TMPFILES, RootKind::Tmpfiles, "0644"), (ACCOUNTS, RootKind::Accounts, "0644")] {
            e.root_paths.push(RootPath { path: path.into(), kind, owner: "root".into(), group: "root".into(), mode: mode.into() });
        }
        e
    }

    /// stage() with the live sha256 the operator was shown for each file.
    fn stage_was(files: &[(&str, &str, Option<&str>)]) -> tempfile::TempDir {
        let d = stage(&files.iter().map(|(a, b, _)| (*a, *b)).collect::<Vec<_>>());
        let mut c = confirmed(d.path(), 5).unwrap();
        for (f, (_, _, was)) in c.files.iter_mut().zip(files) {
            f.was = was.map(|w| sha256_hex(w.as_bytes()));
        }
        std::fs::write(d.path().join("confirmed"), serde_json::to_string(&c).unwrap()).unwrap();
        d
    }

    #[test]
    fn an_sbin_script_installs_and_is_put_back() {
        let m = fake();
        let s = stage_was(&[(SBIN, "#!/bin/sh\necho rotate\n", None)]);
        install(&m, &newer_env(), s.path(), 5).unwrap();
        assert_eq!(mode(&at(&m, SBIN)), 0o755);
        assert_eq!(*m.reloads.borrow(), 0, "no unit, no reload");
        restore(&m, &newer_env(), s.path(), 5).unwrap();
        assert!(!at(&m, SBIN).exists());
        // One already there, as the operator was shown it, is replaced and put back.
        let m = fake();
        std::fs::write(at(&m, SBIN), "old\n").unwrap();
        let s = stage_was(&[(SBIN, "new\n", Some("old\n"))]);
        install(&m, &newer_env(), s.path(), 5).unwrap();
        restore(&m, &newer_env(), s.path(), 5).unwrap();
        assert_eq!(std::fs::read_to_string(at(&m, SBIN)).unwrap(), "old\n");
    }

    #[test]
    fn a_newer_kind_file_that_changed_since_alice_saw_it_is_refused() {
        for (live, was) in [(Some("appeared\n"), None), (None, Some("old\n")), (Some("edited\n"), Some("old\n"))] {
            let m = fake();
            if let Some(l) = live {
                std::fs::write(at(&m, SBIN), l).unwrap();
            }
            let s = stage_was(&[(SBIN, "new\n", was)]);
            let e = install(&m, &newer_env(), s.path(), 5).unwrap_err();
            assert!(e.0.contains("changed since"), "{e:?}");
            assert_eq!(std::fs::read_to_string(at(&m, SBIN)).ok().as_deref(), live, "unchanged");
            assert!(!s.path().join("before.json").exists());
        }
    }

    fn made(dir: &Path) -> Vec<MadeAccount> {
        serde_json::from_slice(&std::fs::read(dir.join(ACCOUNTS_MADE)).unwrap_or_else(|_| b"[]".to_vec())).unwrap()
    }

    #[test]
    fn an_accounts_file_makes_its_accounts_once_and_lists_them() {
        let m = fake();
        let file = "u wiki - \"Notes\" /nonexistent\ng wiki-db -\n";
        let s = stage_was(&[(ACCOUNTS, file, None)]);
        install(&m, &newer_env(), s.path(), 5).unwrap();
        assert_eq!(m.accounts.borrow().get("wiki"), Some(&(Some(900), Some(900))));
        assert_eq!(m.accounts.borrow().get("wiki-db"), Some(&(None, Some(901))));
        let listed = made(s.path());
        assert_eq!(listed, vec![MadeAccount { name: "wiki".into(), id: 900, group_only: false }, MadeAccount { name: "wiki-db".into(), id: 901, group_only: true }]);
        // The next deploy: they exist, and root's record (accounts_ok) says this env made them.
        std::fs::remove_file(at(&m, ACCOUNTS)).unwrap();
        let s2 = stage_was(&[(ACCOUNTS, file, None)]);
        let mut c = confirmed(s2.path(), 5).unwrap();
        c.accounts_ok = listed;
        std::fs::write(s2.path().join("confirmed"), serde_json::to_string(&c).unwrap()).unwrap();
        install(&m, &newer_env(), s2.path(), 5).unwrap();
        assert_eq!(m.accounts.borrow().len(), 2, "nothing made twice");
        assert!(made(s2.path()).is_empty());
        // Putting the file back leaves the accounts.
        restore(&m, &newer_env(), s2.path(), 5).unwrap();
        assert_eq!(m.accounts.borrow().len(), 2);
    }

    #[test]
    fn existing_accounts_not_made_by_the_env_are_refused_before_anything_changes() {
        for (have, accounts_ok, why) in [
            (("wiki", (Some(1000), Some(1000))), vec![], "an account made by hand"),
            (("wiki", (None, Some(50))), vec![], "someone's group with the user's name"),
            (("wiki", (Some(1000), None)), vec![], "a user without its group"),
            (("wiki", (Some(1001), Some(1001))), vec![MadeAccount { name: "wiki".into(), id: 1000, group_only: false }], "made by the env, but the id changed since"),
            (("wiki", (Some(1000), Some(1000))), vec![MadeAccount { name: "wiki".into(), id: 1000, group_only: true }], "recorded as a group alone"),
        ] {
            let m = fake();
            m.accounts.borrow_mut().insert(have.0.into(), have.1);
            let s = stage_was(&[(ACCOUNTS, "u wiki - \"Notes\" /nonexistent\n", None)]);
            let mut c = confirmed(s.path(), 5).unwrap();
            c.accounts_ok = accounts_ok;
            std::fs::write(s.path().join("confirmed"), serde_json::to_string(&c).unwrap()).unwrap();
            let e = install(&m, &newer_env(), s.path(), 5).unwrap_err();
            assert!(e.0.contains("didn't make"), "{why}: {e:?}");
            assert!(!at(&m, ACCOUNTS).exists(), "{why}: nothing written");
            assert!(!s.path().join("before.json").exists(), "{why}");
        }
    }

    #[test]
    fn a_tmpfiles_file_runs_and_a_restore_removes_what_it_made() {
        let m = fake();
        let s = stage_was(&[(TMPFILES, "d /var/lib/wiki/sub 0700 wiki wiki -\nf /var/lib/wiki/sub/state 0640 wiki wiki -\n", None)]);
        install(&m, &newer_env(), s.path(), 5).unwrap();
        assert_eq!(mode(&at(&m, "/var/lib/wiki/sub")), 0o700);
        assert!(at(&m, "/var/lib/wiki/sub/state").exists());
        assert_eq!(*m.tmp_runs.borrow(), [TMPFILES]);
        restore(&m, &newer_env(), s.path(), 5).unwrap();
        assert!(!at(&m, "/var/lib/wiki").exists(), "the folders it made, missing parent included, are gone");
        assert_eq!(m.tmp_runs.borrow().len(), 1, "a new file's put-back doesn't run the tool");
    }

    #[test]
    fn owners_and_modes_come_back_and_the_old_file_runs_again() {
        use std::os::unix::fs::PermissionsExt;
        let m = fake();
        std::fs::create_dir_all(at(&m, "/var/lib/wiki")).unwrap();
        for (f, md) in [("/var/lib/wiki/a.pem", 0o644), ("/var/lib/wiki/b.pem", 0o640), ("/var/lib/wiki/.hidden.pem", 0o644)] {
            std::fs::write(at(&m, f), "k").unwrap();
            std::fs::set_permissions(at(&m, f), std::fs::Permissions::from_mode(md)).unwrap();
        }
        std::fs::set_permissions(at(&m, "/var/lib/wiki"), std::fs::Permissions::from_mode(0o755)).unwrap();
        let old = "d /var/lib/wiki 0755 wiki wiki -\n";
        std::fs::write(at(&m, TMPFILES), old).unwrap();
        let s = stage_was(&[(TMPFILES, "d /var/lib/wiki 0750 wiki wiki -\nz /var/lib/wiki/*.pem 0600 wiki wiki -\n", Some(old))]);
        install(&m, &newer_env(), s.path(), 5).unwrap();
        assert_eq!((mode(&at(&m, "/var/lib/wiki")), mode(&at(&m, "/var/lib/wiki/a.pem")), mode(&at(&m, "/var/lib/wiki/b.pem"))), (0o750, 0o600, 0o600));
        let rec = crate::roottmp::load(s.path()).unwrap();
        assert!(!rec.iter().any(|t| t.path.contains(".hidden")), "a wildcard never matches a leading dot");
        restore(&m, &newer_env(), s.path(), 5).unwrap();
        assert_eq!((mode(&at(&m, "/var/lib/wiki")), mode(&at(&m, "/var/lib/wiki/a.pem")), mode(&at(&m, "/var/lib/wiki/b.pem"))), (0o755, 0o644, 0o640));
        assert_eq!(std::fs::read_to_string(at(&m, TMPFILES)).unwrap(), old);
        assert_eq!(m.tmp_runs.borrow().len(), 2, "the old file was there, so it runs again");
    }

    #[test]
    fn a_failed_tmpfiles_run_is_put_back_and_links_are_refused_first() {
        let m = fake();
        let s = stage_was(&[(TMPFILES, "d /var/lib/wiki 0750 wiki wiki -\nd /var/lib/wiki/FAIL 0750 wiki wiki -\n", None)]);
        let e = install(&m, &newer_env(), s.path(), 5).unwrap_err();
        assert!(e.0.contains("systemd-tmpfiles") && e.0.contains("put back"), "{e:?}");
        assert!(!at(&m, "/var/lib/wiki").exists() && !at(&m, TMPFILES).exists());
        // Something left in a folder it made keeps the folder.
        let m = fake();
        let s = stage_was(&[(TMPFILES, "d /var/lib/wiki 0750 wiki wiki -\n", None)]);
        install(&m, &newer_env(), s.path(), 5).unwrap();
        std::fs::write(at(&m, "/var/lib/wiki/data"), "x").unwrap();
        restore(&m, &newer_env(), s.path(), 5).unwrap();
        assert!(at(&m, "/var/lib/wiki/data").exists());
        // A link anywhere a line reaches refuses before anything changes.
        for (link_at, line) in [
            ("/var/lib/wiki/k.pem", "z /var/lib/wiki/*.pem 0600 wiki wiki -\n"),
            ("/var/lib/wiki/sub", "d /var/lib/wiki/sub/x 0700 wiki wiki -\n"),
            ("/var/lib/wiki", "d /var/lib/wiki 0750 wiki wiki -\n"),
        ] {
            let m = fake();
            if link_at != "/var/lib/wiki" {
                std::fs::create_dir_all(at(&m, "/var/lib/wiki")).unwrap();
            }
            std::os::unix::fs::symlink("/etc", at(&m, link_at)).unwrap();
            let s = stage_was(&[(TMPFILES, line, None)]);
            let e = install(&m, &newer_env(), s.path(), 5).unwrap_err();
            assert!(e.0.contains("link"), "{link_at}: {e:?}");
            assert!(!at(&m, TMPFILES).exists() && m.tmp_runs.borrow().is_empty(), "{link_at}");
        }
        // A line the checker refuses (outside tmpfiles_dirs) never runs.
        let m = fake();
        let s = stage_was(&[(TMPFILES, "d /etc/wiki 0750 wiki wiki -\n", None)]);
        assert!(install(&m, &newer_env(), s.path(), 5).is_err());
        assert!(m.tmp_runs.borrow().is_empty());
    }

    /// tmpfiles review round 1: the app changes its folder after the record.
    #[test]
    fn a_put_back_leaves_what_the_app_changed_since_and_still_finishes() {
        use std::os::unix::fs::PermissionsExt;
        let setup = || {
            let m = fake();
            std::fs::create_dir_all(at(&m, "/var/lib/wiki")).unwrap();
            for f in ["/var/lib/wiki/old.pem", "/var/lib/wiki/swap.pem"] {
                std::fs::write(at(&m, f), "k").unwrap();
                std::fs::set_permissions(at(&m, f), std::fs::Permissions::from_mode(0o644)).unwrap();
            }
            let s = stage_was(&[(TMPFILES, "z /var/lib/wiki/*.pem 0600 wiki wiki -\n", None)]);
            install(&m, &newer_env(), s.path(), 5).unwrap();
            (m, s)
        };
        let (m, s) = setup();
        // A rotated certificate, and one swapped for the app's own file.
        std::fs::remove_file(at(&m, "/var/lib/wiki/old.pem")).unwrap();
        std::fs::remove_file(at(&m, "/var/lib/wiki/swap.pem")).unwrap();
        std::fs::write(at(&m, "/var/lib/wiki/swap.pem"), "app's").unwrap();
        std::fs::set_permissions(at(&m, "/var/lib/wiki/swap.pem"), std::fs::Permissions::from_mode(0o600)).unwrap();
        restore(&m, &newer_env(), s.path(), 5).unwrap();
        assert!(!at(&m, TMPFILES).exists(), "the file still went back");
        assert_eq!(mode(&at(&m, "/var/lib/wiki/swap.pem")), 0o600, "not the recorded file, so untouched");
        let notes = std::fs::read_to_string(s.path().join("tmpfiles-left.txt")).unwrap();
        assert!(notes.contains("old.pem is gone") && notes.contains("swap.pem is no longer the same file"), "{notes}");
        // A second name made since is left alone too.
        let (m, s) = setup();
        std::fs::write(at(&m, "/var/lib/other"), "x").unwrap();
        std::fs::remove_file(at(&m, "/var/lib/wiki/old.pem")).unwrap();
        std::fs::hard_link(at(&m, "/var/lib/other"), at(&m, "/var/lib/wiki/old.pem")).unwrap();
        restore(&m, &newer_env(), s.path(), 5).unwrap();
        assert_eq!(mode(&at(&m, "/var/lib/other")), mode(&at(&m, "/var/lib/wiki/old.pem")));
        assert!(std::fs::read_to_string(s.path().join("tmpfiles-left.txt")).unwrap().contains("old.pem"));
    }

    /// tmpfiles review round 2: a new file at a recorded path may get the old inode number.
    #[test]
    fn a_new_file_with_a_reused_inode_number_is_left_alone_and_setuid_is_refused() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let m = fake();
        std::fs::create_dir_all(at(&m, "/var/lib/wiki")).unwrap();
        let k = at(&m, "/var/lib/wiki/k.pem");
        std::fs::write(&k, "old").unwrap();
        std::fs::set_permissions(&k, std::fs::Permissions::from_mode(0o644)).unwrap();
        let s = stage_was(&[(TMPFILES, "z /var/lib/wiki/*.pem 0600 wiki wiki -\n", None)]);
        install(&m, &newer_env(), s.path(), 5).unwrap();
        let ino = std::fs::metadata(&k).unwrap().ino();
        std::fs::remove_file(&k).unwrap();
        std::fs::write(&k, "the app's new secret").unwrap();
        std::fs::set_permissions(&k, std::fs::Permissions::from_mode(0o600)).unwrap();
        restore(&m, &newer_env(), s.path(), 5).unwrap();
        assert_eq!(mode(&k), 0o600, "never made readable again (inode {} then {})", ino, std::fs::metadata(&k).unwrap().ino());
        // A setuid or setgid file is never reached.
        let m = fake();
        std::fs::create_dir_all(at(&m, "/var/lib/wiki")).unwrap();
        std::fs::write(at(&m, "/var/lib/wiki/x.pem"), "").unwrap();
        if crate::testenv::setuid_refused(&at(&m, "/var/lib/wiki/x.pem"), 0o4755) {
            return;
        }
        let s = stage_was(&[(TMPFILES, "z /var/lib/wiki/*.pem 0600 wiki wiki -\n", None)]);
        assert!(install(&m, &newer_env(), s.path(), 5).unwrap_err().0.contains("setuid"));
    }

    #[test]
    fn every_entry_recorded_as_present_has_a_birth_time() {
        let m = fake();
        std::fs::create_dir_all(at(&m, "/var/lib/wiki")).unwrap();
        std::fs::write(at(&m, "/var/lib/wiki/a.pem"), "k").unwrap();
        let s = stage_was(&[(TMPFILES, "d /var/lib/wiki 0750 wiki wiki -\nz /var/lib/wiki/*.pem 0600 wiki wiki -\n", None)]);
        install(&m, &newer_env(), s.path(), 5).unwrap();
        let rec = crate::roottmp::load(s.path()).unwrap();
        assert!(rec.iter().filter(|t| t.was.is_some()).all(|t| t.btime.is_some()), "{rec:?}");
        assert!(rec.iter().any(|t| t.was.is_some()));
    }

    #[test]
    fn a_hard_link_refuses_at_the_record_and_the_seq_can_be_tried_again() {
        let m = fake();
        std::fs::create_dir_all(at(&m, "/var/lib/wiki")).unwrap();
        std::fs::write(at(&m, "/var/lib/other"), "x").unwrap();
        std::fs::hard_link(at(&m, "/var/lib/other"), at(&m, "/var/lib/wiki/k.pem")).unwrap();
        let s = stage_was(&[(TMPFILES, "z /var/lib/wiki/*.pem 0600 wiki wiki -\n", None)]);
        assert!(install(&m, &newer_env(), s.path(), 5).unwrap_err().0.contains("another name"));
        assert!(!s.path().join("before.json").exists() && !s.path().join("before").exists(), "nothing recorded");
        std::fs::remove_file(at(&m, "/var/lib/wiki/k.pem")).unwrap();
        install(&m, &newer_env(), s.path(), 5).unwrap();
    }

    const GOOD_MAPS: &str = "upstream wiki_ui {\n    server 127.0.0.1:8790;\n}\n";
    const GOOD_SNIP: &str = "location /wiki/ {\n    proxy_pass http://wiki_ui;\n}\n";

    #[test]
    fn nginx_files_go_live_after_a_test_and_a_confirmed_reload_and_come_back_the_same_way() {
        let m = fake();
        let s = stage_was(&[(MAPS, GOOD_MAPS, None), (SNIP, GOOD_SNIP, None)]);
        install(&m, &newer_env(), s.path(), 5).unwrap();
        assert_eq!(*m.nginx.borrow(), ["ready", "test", "reload"]);
        assert_eq!(std::fs::read_to_string(at(&m, SNIP)).unwrap(), GOOD_SNIP);
        restore(&m, &newer_env(), s.path(), 5).unwrap();
        assert!(!at(&m, SNIP).exists() && !at(&m, MAPS).exists());
        assert_eq!(*m.nginx.borrow(), ["ready", "test", "reload", "ready", "test", "reload"]);
    }

    #[test]
    fn a_failed_nginx_test_or_reload_puts_the_old_files_back_and_nginx_on_them() {
        // The test fails on the new files: back, tested again, never reloaded.
        let m = fake();
        std::fs::write(at(&m, MAPS), GOOD_MAPS).unwrap();
        let bad = format!("{GOOD_MAPS}# BAD\n");
        let s = stage_was(&[(MAPS, &bad, Some(GOOD_MAPS))]);
        let e = install(&m, &newer_env(), s.path(), 5).unwrap_err();
        assert!(e.0.contains("nginx -t") && e.0.contains("put back"), "{e:?}");
        assert_eq!(std::fs::read_to_string(at(&m, MAPS)).unwrap(), GOOD_MAPS);
        assert_eq!(*m.nginx.borrow(), ["ready", "test", "test"]);
        // The reload doesn't take: back, tested, reloaded onto the old files.
        let m = fake();
        m.reload_fails.set(true);
        std::fs::write(at(&m, MAPS), GOOD_MAPS).unwrap();
        let s = stage_was(&[(MAPS, "upstream wiki_ui {\n    server 127.0.0.1:8790;\n    keepalive 4;\n}\n", Some(GOOD_MAPS))]);
        let e = install(&m, &newer_env(), s.path(), 5).unwrap_err();
        assert!(e.0.contains("15 seconds") && e.0.contains("put back"), "{e:?}");
        assert_eq!(std::fs::read_to_string(at(&m, MAPS)).unwrap(), GOOD_MAPS);
        assert_eq!(*m.nginx.borrow(), ["ready", "test", "reload", "test", "reload"]);
    }

    /// nginx review round 1.
    #[test]
    fn a_live_snippet_keeps_its_upstream_and_a_restore_checks_what_it_leaves() {
        // The live snippet uses wiki_ui; a deploy whose maps stop defining it is refused.
        let m = fake();
        std::fs::write(at(&m, MAPS), GOOD_MAPS).unwrap();
        std::fs::write(at(&m, SNIP), GOOD_SNIP).unwrap();
        let s = stage_was(&[(MAPS, "upstream wiki_other {\n    server 127.0.0.1:8790;\n}\n", Some(GOOD_MAPS))]);
        assert!(install(&m, &newer_env(), s.path(), 5).unwrap_err().0.contains("wiki_ui"));
        assert_eq!(std::fs::read_to_string(at(&m, MAPS)).unwrap(), GOOD_MAPS);
        // A restore that would leave a snippet without its upstream puts nothing back.
        let m = fake();
        let s = stage_was(&[(MAPS, GOOD_MAPS, None)]);
        install(&m, &newer_env(), s.path(), 5).unwrap();
        std::fs::write(at(&m, SNIP), GOOD_SNIP).unwrap(); // added by hand since
        let e = restore(&m, &newer_env(), s.path(), 5).unwrap_err();
        assert!(e.0.contains("nothing was put back") && e.0.contains("wiki_ui"), "{e:?}");
        assert!(at(&m, MAPS).exists(), "nothing went back");
        assert_eq!(m.nginx.borrow().iter().filter(|c| *c == "reload").count(), 1, "only the install's reload");
    }

    #[test]
    fn nginx_refusals_change_nothing() {
        let cases: Vec<(&str, String, &str)> = vec![
            (MAPS, "server {\n    listen 443 ssl;\n    server_name wiki.example.com;\n}\n".into(), "server block"),
            (SNIP, GOOD_SNIP.into(), "none of the env's conf.d files defines"),
            (SNIP, "include /etc/nginx/snippets/wiki-other.conf;\n".into(), "isn't one of the env's root paths"),
            (SNIP, "load_module x;\n".into(), "load_module"),
        ];
        for (dest, text, why) in cases {
            let m = fake();
            let s = stage_was(&[(dest, &text, None)]);
            let e = install(&m, &newer_env(), s.path(), 5).unwrap_err();
            assert!(e.0.contains(why), "{why}: {e:?}");
            assert!(!at(&m, dest).exists() && !s.path().join("before.json").exists(), "{why}");
            assert!(!m.nginx.borrow().contains(&"reload".to_string()), "{why}");
        }
        // The upstream may come from the env's live conf.d file instead.
        let m = fake();
        std::fs::write(at(&m, MAPS), GOOD_MAPS).unwrap();
        let s = stage_was(&[(SNIP, GOOD_SNIP, None)]);
        install(&m, &newer_env(), s.path(), 5).unwrap();
        // A live config that already fails: nothing written.
        let mut m = fake();
        m.nginx_broken = true;
        let s = stage_was(&[(MAPS, GOOD_MAPS, None)]);
        assert!(install(&m, &newer_env(), s.path(), 5).unwrap_err().0.contains("already fails"));
        assert!(!at(&m, MAPS).exists());
    }

    #[test]
    fn a_name_in_two_accounts_files_is_refused() {
        let m = fake();
        let two = "/etc/sysusers.d/wiki-more.conf";
        let mut e = newer_env();
        e.root_paths.push(RootPath { path: two.into(), kind: RootKind::Accounts, owner: "root".into(), group: "root".into(), mode: "0644".into() });
        let s = stage_was(&[(ACCOUNTS, "u wiki - \"a\" /nonexistent\n", None), (two, "g wiki -\n", None)]);
        assert!(install(&m, &e, s.path(), 5).unwrap_err().0.contains("two accounts files"));
        assert!(m.accounts.borrow().is_empty());
    }

    #[test]
    fn an_existing_account_of_the_envs_is_checked_again() {
        let mut m = fake();
        m.accounts.borrow_mut().insert("wiki".into(), (Some(900), Some(900)));
        m.bad_accounts = vec!["wiki"];
        let s = stage_was(&[(ACCOUNTS, "u wiki - \"Notes\" /nonexistent\n", None)]);
        let mut c = confirmed(s.path(), 5).unwrap();
        c.accounts_ok = vec![MadeAccount { name: "wiki".into(), id: 900, group_only: false }];
        std::fs::write(s.path().join("confirmed"), serde_json::to_string(&c).unwrap()).unwrap();
        assert!(install(&m, &newer_env(), s.path(), 5).unwrap_err().0.contains("sudo"));
        assert!(!at(&m, ACCOUNTS).exists() && !s.path().join("before.json").exists(), "before anything changed");
        assert!(m.accounts.borrow().contains_key("wiki"), "and it isn't removed: this deploy didn't make it");
    }

    #[test]
    fn an_account_failing_its_check_is_removed_and_the_install_put_back() {
        let mut m = fake();
        m.bad_accounts = vec!["wiki-db"];
        std::fs::write(at(&m, ACCOUNTS), "u wiki - \"old\" /nonexistent\n").unwrap();
        let s = stage_was(&[(ACCOUNTS, "u wiki - \"Notes\" /nonexistent\ng wiki-db -\n", Some("u wiki - \"old\" /nonexistent\n"))]);
        let e = install(&m, &newer_env(), s.path(), 5).unwrap_err();
        assert!(e.0.contains("removed again") && e.0.contains("put back"), "{e:?}");
        assert_eq!(std::fs::read_to_string(at(&m, ACCOUNTS)).unwrap(), "u wiki - \"old\" /nonexistent\n");
        assert!(!m.accounts.borrow().contains_key("wiki-db"));
        assert_eq!(made(s.path()), vec![MadeAccount { name: "wiki".into(), id: 900, group_only: false }], "the one that passed stays, listed");
        // A mail spool setting refuses before any account is made.
        let mut m = fake();
        m.mail_spool = true;
        let s = stage_was(&[(ACCOUNTS, "u wiki - \"Notes\" /nonexistent\n", None)]);
        assert!(install(&m, &newer_env(), s.path(), 5).unwrap_err().0.contains("MAIL_SPOOL"));
        assert!(m.accounts.borrow().is_empty() && !at(&m, ACCOUNTS).exists());
        // A bad file is refused before anything changes.
        let m = fake();
        let s = stage_was(&[(ACCOUNTS, "u root - \"x\" /nonexistent\n", None)]);
        assert!(install(&m, &newer_env(), s.path(), 5).is_err());
        assert!(m.accounts.borrow().is_empty() && !at(&m, ACCOUNTS).exists());
    }

    #[test]
    fn sbin_is_path_checked() {
        let m = fake();
        std::fs::write(at(&m, "/usr/bin/wiki-rotate"), "").unwrap();
        let s = stage_was(&[(SBIN, "x\n", None)]);
        assert!(install(&m, &newer_env(), s.path(), 5).unwrap_err().0.contains("shadow"));
    }

    #[test]
    fn install_then_restore_puts_everything_back_exactly() {
        let m = fake();
        std::fs::write(at(&m, UNIT), "old unit\n").unwrap();
        let s = stage(&[(UNIT, "[Service]\nUser=wiki\n"), (SCRIPT, "#!/bin/sh\necho ok\n")]);
        install(&m, &env(), s.path(), 5).unwrap();
        assert_eq!(std::fs::read_to_string(at(&m, UNIT)).unwrap(), "[Service]\nUser=wiki\n");
        assert_eq!(mode(&at(&m, UNIT)), 0o644);
        assert_eq!(mode(&at(&m, SCRIPT)), 0o755);
        assert_eq!(*m.reloads.borrow(), 1);
        assert!(install(&m, &env(), s.path(), 5).is_err(), "once per seq");
        restore(&m, &env(), s.path(), 5).unwrap();
        assert_eq!(std::fs::read_to_string(at(&m, UNIT)).unwrap(), "old unit\n");
        assert!(!at(&m, SCRIPT).exists(), "a new file is removed");
        assert_eq!(*m.reloads.borrow(), 2);
        assert!(restore(&m, &env(), s.path(), 5).is_err(), "once");
        assert!(!std::fs::read_dir(at(&m, "/etc/systemd/system")).unwrap().any(|e| e.unwrap().file_name().to_string_lossy().contains("gshank-tmp")));
    }

    #[test]
    fn a_unit_that_fails_its_check_is_undone_before_the_error() {
        let mut m = fake();
        m.refuse_units = true;
        std::fs::write(at(&m, UNIT), "old unit\n").unwrap();
        let s = stage(&[(UNIT, "[Service]\nUser=root\n")]);
        let e = install(&m, &env(), s.path(), 5).unwrap_err();
        assert!(e.0.contains("User=root") && e.0.contains("put back"), "{e:?}");
        assert_eq!(std::fs::read_to_string(at(&m, UNIT)).unwrap(), "old unit\n");
        assert_eq!(*m.reloads.borrow(), 2, "reloaded after writing and after putting back");
        assert!(!s.path().join("installed").exists());
        assert!(restore(&m, &env(), s.path(), 5).is_err(), "nothing to restore");
    }

    #[test]
    fn refusals_change_nothing() {
        // A running unit; a dest not in root_paths; wrong seq; tampered bytes; a link at dest;
        // a script name root's PATH already has.
        type Setup = Box<dyn Fn(&mut Fake, &Path)>;
        type Case = (Setup, Vec<(&'static str, &'static str)>, u64, &'static str);
        let cases: Vec<Case> = vec![
            (Box::new(|m: &mut Fake, _: &Path| m.running = vec!["wiki.service"]), vec![(UNIT, "x\n")], 5, "running"),
            (Box::new(|_: &mut Fake, _: &Path| {}), vec![("/etc/systemd/system/sshd.service", "x\n")], 5, "root_paths"),
            (Box::new(|_: &mut Fake, _: &Path| {}), vec![(UNIT, "x\n")], 6, "seq 5, not 6"),
            (Box::new(|_: &mut Fake, s: &Path| std::fs::write(s.join("root/0"), "y\n").unwrap()), vec![(UNIT, "x\n")], 5, "aren't the confirmed"),
            (Box::new(|m: &mut Fake, _: &Path| std::os::unix::fs::symlink("/etc/passwd", at(m, UNIT)).unwrap()), vec![(UNIT, "x\n")], 5, "plain file"),
            (Box::new(|m: &mut Fake, _: &Path| std::fs::write(at(m, "/usr/bin/wiki-check"), "").unwrap()), vec![(SCRIPT, "x\n")], 5, "shadow"),
        ];
        for (setup, files, seq, why) in cases {
            let mut m = fake();
            let s = stage(&files);
            setup(&mut m, s.path());
            let e = install(&m, &env(), s.path(), seq).unwrap_err();
            assert!(e.0.contains(why), "{why}: {e:?}");
            assert!(!at(&m, SCRIPT).exists() || why == "shadow");
            assert!(!s.path().join("before.json").exists() || why == "running", "{why}: refused before recording");
            assert_eq!(*m.reloads.borrow(), 0, "{why}");
        }
    }

    #[test]
    fn an_install_cut_off_half_way_can_still_be_put_back() {
        let m = fake();
        std::fs::write(at(&m, UNIT), "old unit\n").unwrap();
        let s = stage(&[(UNIT, "[Service]\nUser=wiki\n"), (SCRIPT, "#!/bin/sh\n")]);
        install(&m, &env(), s.path(), 5).unwrap();
        // As if killed before recording it was done.
        std::fs::remove_file(s.path().join("installed")).unwrap();
        assert!(install(&m, &env(), s.path(), 5).is_err(), "never twice");
        restore(&m, &env(), s.path(), 5).unwrap();
        assert_eq!(std::fs::read_to_string(at(&m, UNIT)).unwrap(), "old unit\n");
        assert!(!at(&m, SCRIPT).exists());
    }

    #[test]
    fn a_drop_in_folder_is_made_and_removed_again() {
        let m = fake();
        let mut e = env();
        e.root_paths[0].path = "/etc/systemd/system/wiki.service.d/limits.conf".into();
        let s = stage(&[("/etc/systemd/system/wiki.service.d/limits.conf", "[Service]\nMemoryMax=1G\n")]);
        install(&m, &e, s.path(), 5).unwrap();
        assert!(at(&m, "/etc/systemd/system/wiki.service.d/limits.conf").exists());
        restore(&m, &e, s.path(), 5).unwrap();
        assert!(!at(&m, "/etc/systemd/system/wiki.service.d").exists());
    }

    #[test]
    fn restore_refuses_while_the_env_runs() {
        let mut m = fake();
        let s = stage(&[(SCRIPT, "#!/bin/sh\n")]);
        install(&m, &env(), s.path(), 5).unwrap();
        m.running = vec!["wiki.service"];
        assert!(restore(&m, &env(), s.path(), 5).unwrap_err().0.contains("running"));
        assert!(at(&m, SCRIPT).exists());
    }

    #[test]
    fn a_parent_folder_that_is_a_link_is_refused() {
        let m = fake();
        std::fs::remove_dir(at(&m, "/usr/local/bin")).unwrap();
        std::os::unix::fs::symlink(at(&m, "/usr/bin"), at(&m, "/usr/local/bin")).unwrap();
        let s = stage(&[(SCRIPT, "#!/bin/sh\n")]);
        assert!(install(&m, &env(), s.path(), 5).is_err());
        assert!(!at(&m, "/usr/bin/wiki-check").exists());
    }

    #[test]
    fn installed_units_must_run_as_the_app_and_not_take_folders() {
        let base = tempfile::tempdir().unwrap();
        let me = unsafe { libc::getuid() };
        let props = |pairs: &[(&str, &str)]| pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect::<std::collections::HashMap<_, _>>();
        assert_eq!(installed_unit_refusal("wiki.service", &props(&[("User", "wiki")]), "wiki", &[], me, base.path()), None);
        assert_eq!(installed_unit_refusal("wiki.service", &props(&[("User", ""), ("DynamicUser", "yes")]), "wiki", &[], me, base.path()), None);
        assert!(
            installed_unit_refusal("wiki.service", &props(&[("DynamicUser", "yes"), ("StateDirectory", "wiki-data")]), "wiki", &[], me, base.path()).is_none(),
            "doesn't exist yet"
        );
        assert!(installed_unit_refusal("wiki.service", &props(&[("User", "postgres"), ("DynamicUser", "yes")]), "wiki", &[], me, base.path()).is_some());
        std::fs::create_dir_all(base.path().join("var/lib/wiki-data")).unwrap();
        assert_eq!(
            installed_unit_refusal("wiki.service", &props(&[("User", "wiki"), ("StateDirectory", "wiki-data")]), "wiki", &[], me, base.path()),
            None,
            "owned by the app user (here: us)"
        );
        assert!(installed_unit_refusal("wiki.service", &props(&[("User", "wiki"), ("StateDirectory", "wiki-data")]), "wiki", &[], me + 1, base.path()).is_some(), "someone else's");
        assert!(installed_unit_refusal("wiki.service", &props(&[("User", "wiki"), ("StateDirectory", "../etc")]), "wiki", &[], me, base.path()).is_some());
        assert_eq!(
            installed_unit_refusal("wiki.service", &props(&[("User", "wiki"), ("StateDirectory", "wiki-fresh")]), "wiki", &[], me + 1, base.path()),
            None,
            "doesn't exist yet"
        );
        assert!(
            installed_unit_refusal("wiki.service", &props(&[("DynamicUser", "yes"), ("StateDirectory", "wiki-data")]), "wiki", &[], me, base.path()).is_some(),
            "DynamicUser: any existing folder"
        );
        assert!(installed_unit_refusal("wiki.service", &props(&[("User", "wiki"), ("StateDirectorySymlink", "a:b")]), "wiki", &[], me, base.path()).is_some());
        // systemd 259's `name:` for a plain entry is no link; a link or a bare word still is.
        assert!(installed_unit_refusal("wiki.service", &props(&[("User", "wiki"), ("StateDirectorySymlink", "state:")]), "wiki", &[], me, base.path()).is_none());
        assert!(installed_unit_refusal("wiki.service", &props(&[("User", "wiki"), ("StateDirectorySymlink", "a: b:")]), "wiki", &[], me, base.path()).is_none());
        assert!(installed_unit_refusal("wiki.service", &props(&[("User", "wiki"), ("StateDirectorySymlink", "a: b:c")]), "wiki", &[], me, base.path()).is_some());
        assert!(installed_unit_refusal("wiki.service", &props(&[("User", "wiki"), ("RuntimeDirectorySymlink", "a")]), "wiki", &[], me, base.path()).is_some());
        // systemd 259's real output for `StateDirectory=c:l1 d`, one line each, joined by parse_show.
        assert!(installed_unit_refusal("wiki.service", &props(&[("User", "wiki"), ("StateDirectorySymlink", "c:l1\nd:")]), "wiki", &[], me, base.path()).is_some());
        assert!(installed_unit_refusal("wiki.service", &props(&[("User", "wiki"), ("StateDirectorySymlink", "c:\nd:")]), "wiki", &[], me, base.path()).is_none());
        assert!(installed_unit_refusal("wiki.service", &props(&[("User", "wiki"), ("RuntimeDirectory", "systemd/system/x.service.d")]), "wiki", &[], me, base.path()).is_some());
        assert!(
            installed_unit_refusal("wiki.service", &props(&[("User", "wiki"), ("StateDirectory", "wiki wiki/sub")]), "wiki", &[], me, base.path()).is_some(),
            "a longer name: the app could swap a part for a link"
        );
        for (app, n) in [("polkit", "polkit-1"), ("credstore", "credstore"), ("systemd", "systemd-x"), ("ssh", "ssh")] {
            assert!(
                installed_unit_refusal(&format!("{app}.service"), &props(&[("User", app), ("RuntimeDirectory", n)]), app, &[], me, base.path()).is_some(),
                "{n}: root reads it"
            );
        }
        for n in ["polkit-1", "credstore", "sysctl.d", "wikix"] {
            assert!(
                installed_unit_refusal("wiki.service", &props(&[("User", "wiki"), ("RuntimeDirectory", n)]), "wiki", &[], me, base.path()).is_some(),
                "{n}: not the app's own name"
            );
        }
        assert!(installed_unit_refusal("wiki.service", &props(&[("User", "wiki"), ("RuntimeDirectory", "shop")]), "wiki", &["shop".into()], me, base.path()).is_none(), "own_dirs");
        assert!(installed_unit_refusal("wiki.service", &props(&[("User", "wiki"), ("RuntimeDirectory", "shop/x")]), "wiki", &["shop".into()], me, base.path()).is_some());
        assert!(
            installed_unit_refusal("wiki-indexd.service", &props(&[("User", "wiki"), ("StateDirectory", "wiki-indexd wiki wiki-x")]), "wiki", &[], me, base.path()).is_none(),
            "the unit's, the app's and app-…"
        );
        std::fs::create_dir_all(base.path().join("run/systemd/system")).unwrap();
        assert!(
            installed_unit_refusal("wiki.service", &props(&[("User", "wiki"), ("RuntimeDirectory", "systemd systemd/system/x.service.d")]), "wiki", &[], me + 1, base.path())
                .is_some(),
            "the top folder exists and isn't the app's"
        );
    }

    fn ms() -> crate::settings::ModuleSettings {
        crate::settings::ModuleSettings {
            service: "auth".into(),
            modules_dir: "/etc/mon/modules.d".into(),
            program: "/usr/local/bin/mon".into(),
            program_env: None,
            unit: "mon.service".into(),
            release_dir: "mon".into(),
            config: "/etc/mon/mon.toml".into(),
            check_net: vec![],
            health: "http://127.0.0.1:8787/healthz".into(),
            pass_metric: "mon_last_pass_timestamp_seconds".into(),
            env_only: vec![],
        }
    }

    /// A machine with the module folder made, and `copy` holding the module text.
    fn module_rig() -> (Fake, PathBuf, tempfile::NamedTempFile, PathBuf) {
        let m = fake();
        std::fs::create_dir_all(m.base.path().join("etc/mon/modules.d")).unwrap();
        let copy = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(copy.path(), "[service]\ncheck = 1\n").unwrap();
        // Inside the machine's base: `snapshot_folder` makes it as root's own 0700 folder.
        let snap = m.base.path().join("snapshots/auth");
        let dest = m.base.path().join("etc/mon/modules.d/auth.toml");
        (m, snap, copy, dest)
    }

    #[test]
    fn a_module_install_records_what_was_there_and_a_restore_puts_it_back() {
        let (m, snap, copy, dest) = module_rig();
        std::fs::write(&dest, "old module\n").unwrap();
        module_install(&m, &ms(), copy.path(), &snap, 5).unwrap();
        assert_eq!(std::fs::read_to_string(&dest).unwrap(), "[service]\ncheck = 1\n");
        let rec = &snap.join("module.before.5.json");
        let bytes_at = &snap.join("module.before.5");
        assert!(rec.exists() && bytes_at.exists(), "the record and the old bytes are kept durably");
        assert_eq!(std::fs::read_to_string(bytes_at).unwrap(), "old module\n");
        // Once per seq, and a later record blocks an older install (a replay or a reset state).
        assert!(module_install(&m, &ms(), copy.path(), &snap, 5).unwrap_err().0.contains("already installed once"));
        assert!(module_install(&m, &ms(), copy.path(), &snap, 4).unwrap_err().0.contains("seq 5, later than 4"));
        // A module that changed after the install is left alone.
        std::fs::write(&dest, "someone else's\n").unwrap();
        let why = module_restore(&m, &ms(), &snap, 5).unwrap_err().0;
        assert!(why.contains("neither the module seq 5 installed nor the one before it"), "{why}");
        assert_eq!(std::fs::read_to_string(&dest).unwrap(), "someone else's\n", "the refusal changes nothing");
        // Put back what was there.
        std::fs::write(&dest, "[service]\ncheck = 1\n").unwrap();
        module_restore(&m, &ms(), &snap, 5).unwrap();
        assert_eq!(std::fs::read_to_string(&dest).unwrap(), "old module\n");
        assert!(module_restore(&m, &ms(), &snap, 5).unwrap_err().0.contains("already put back"));
        // And a second install of the same seq is refused while the record stands.
        assert!(module_install(&m, &ms(), copy.path(), &snap, 5).unwrap_err().0.contains("already installed once"));
        // A restore of a seq whose install recorded nothing is a no-op that clears a stray copy.
        let (m, snap, copy, dest) = module_rig();
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(&snap).unwrap();
        std::fs::set_permissions(&snap, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(snap.join("module.before.9"), "stray\n").unwrap();
        module_restore(&m, &ms(), &snap, 9).unwrap();
        assert!(!&snap.join("module.before.9").exists(), "the stray old-bytes copy is removed");
        assert!(!dest.exists(), "nothing was written");
        // No old file at all: the install records nothing, the restore removes the module.
        module_install(&m, &ms(), copy.path(), &snap, 10).unwrap();
        assert!(dest.exists());
        module_restore(&m, &ms(), &snap, 10).unwrap();
        assert!(!dest.exists(), "what was never there comes back to being absent");
    }

    #[test]
    fn only_the_latest_module_install_can_be_put_back() {
        let (m, snap, copy, dest) = module_rig();
        std::fs::write(&dest, "one\n").unwrap();
        module_install(&m, &ms(), copy.path(), &snap, 5).unwrap();
        std::fs::write(copy.path(), "two\n").unwrap();
        module_install(&m, &ms(), copy.path(), &snap, 6).unwrap();
        assert!(module_restore(&m, &ms(), &snap, 5).unwrap_err().0.contains("seq 6 installed a module after seq 5"), "the older record must not undo the newer deploy");
        assert_eq!(std::fs::read_to_string(&dest).unwrap(), "two\n", "left exactly as the newer install left it");
        module_restore(&m, &ms(), &snap, 6).unwrap();
        // What seq 6 replaced was seq 5's module, not the file from before seq 5.
        assert_eq!(std::fs::read_to_string(&dest).unwrap(), "[service]\ncheck = 1\n");
    }

    #[test]
    fn a_bad_module_copy_is_refused_before_anything_is_recorded() {
        let (m, snap, copy, dest) = module_rig();
        std::fs::write(&dest, "old\n").unwrap();
        std::fs::write(copy.path(), [0xffu8, 0xfe]).unwrap();
        assert!(module_install(&m, &ms(), copy.path(), &snap, 5).unwrap_err().0.contains("not UTF-8 text"));
        assert_eq!(std::fs::read_to_string(&dest).unwrap(), "old\n", "refusals change nothing");
        assert!(!&snap.join("module.before.5.json").exists(), "no record is written for a refused install");
    }

    #[test]
    fn module_records_are_kept_for_ten_deploys() {
        let (m, snap, copy, _) = module_rig();
        for seq in 1..=13 {
            module_install(&m, &ms(), copy.path(), &snap, seq).unwrap();
        }
        let mut seqs = module_record_seqs(&snap);
        seqs.sort_unstable();
        assert_eq!(seqs, (4..=13).collect::<Vec<_>>(), "the ten newest stay, the oldest three are pruned");
        // Pruning never removes the record of the seq being kept, even when it is old.
        let (m, snap, copy, _) = module_rig();
        for seq in [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 100] {
            module_install(&m, &ms(), copy.path(), &snap, seq).unwrap();
        }
        let mut kept = module_record_seqs(&snap);
        kept.sort_unstable();
        assert_eq!(kept, [2, 3, 4, 5, 6, 7, 8, 9, 10, 100], "the ten newest stay, and the newest seq's own record is never pruned");
    }

    #[test]
    fn a_unit_dest_names_the_unit_it_touches() {
        assert_eq!(affected_unit("/etc/systemd/system/mon.service"), Some("mon.service".into()));
        assert_eq!(affected_unit("/etc/systemd/system/mon.service.d/10-extra.conf"), Some("mon.service".into()));
        assert_eq!(affected_unit("/etc/systemd/system/mon.timer.d/20-x.conf"), Some("mon.timer".into()));
        for other in ["/usr/local/bin/x", "/etc/nginx/conf.d/x.conf", "/etc/tmpfiles.d/x.conf", "/etc/systemd/system"] {
            assert_eq!(affected_unit(other), None, "{other}");
        }
    }
}
