//! Sealed releases (docs/sealed-releases.md): a release folder and everything in it owned by
//! root and writable by no one, with exact modes, no links, no setuid, setgid or sticky bits.
//!
//! [`seal_tree`] makes a tree so, bottom-up, through descriptors only (never a path that could
//! be swapped for a link). [`check_sealed`] checks a tree and its two parents are so; every
//! verb that runs a release's code or points `current` at it calls it first.
//!
//! The owner is a parameter so the tests can run as an ordinary user: the helper always passes
//! root's.

use std::ffi::{CStr, CString};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;

use crate::Refused;

/// Who a sealed tree belongs to: root's in the helper.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Owner {
    pub uid: u32,
    pub gid: u32,
}

pub const ROOT: Owner = Owner { uid: 0, gid: 0 };

/// Sealed modes: folders 0555; files 0555 if they had any execute bit, else 0444.
pub const DIR_MODE: u32 = 0o555;
pub fn file_mode(old: u32) -> u32 {
    if old & 0o111 != 0 { 0o555 } else { 0o444 }
}

/// The most entries a sealed tree may hold (unpack's own cap).
const MAX_ENTRIES: usize = 100_000;

fn err(what: &str, e: std::io::Error) -> Refused {
    Refused(format!("{what}: {e}"))
}

fn open_in(dir: Option<&OwnedFd>, name: &CStr, flags: libc::c_int, what: &str) -> Result<OwnedFd, Refused> {
    // SAFETY: a valid C string and dirfd (or AT_FDCWD); the result is checked.
    let r = unsafe { libc::openat(dir.map_or(libc::AT_FDCWD, |d| d.as_raw_fd()), name.as_ptr(), flags | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
    if r < 0 {
        return Err(err(what, std::io::Error::last_os_error()));
    }
    // SAFETY: a fresh descriptor we own.
    Ok(unsafe { OwnedFd::from_raw_fd(r) })
}

fn fstat(fd: &OwnedFd, what: &str) -> Result<libc::stat, Refused> {
    // SAFETY: a zeroed stat is a valid out-buffer; fd is open.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } < 0 {
        return Err(err(what, std::io::Error::last_os_error()));
    }
    Ok(st)
}

fn lstat_in(dir: &OwnedFd, name: &CStr, what: &str) -> Result<libc::stat, Refused> {
    // SAFETY: as fstat; AT_SYMLINK_NOFOLLOW stats a link itself.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatat(dir.as_raw_fd(), name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } < 0 {
        return Err(err(what, std::io::Error::last_os_error()));
    }
    Ok(st)
}

/// The names in an open folder, without `.` and `..`.
fn names(dir: &OwnedFd, what: &str) -> Result<Vec<CString>, Refused> {
    // fdopendir takes the descriptor it's given, so it gets a duplicate.
    let dup = unsafe { libc::fcntl(dir.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if dup < 0 {
        return Err(err(what, std::io::Error::last_os_error()));
    }
    // SAFETY: dup is ours; on failure we close it.
    let d = unsafe { libc::fdopendir(dup) };
    if d.is_null() {
        let e = std::io::Error::last_os_error();
        unsafe { libc::close(dup) };
        return Err(err(what, e));
    }
    // fdopendir shares the offset with the original; start from the beginning.
    unsafe { libc::rewinddir(d) };
    let mut out = vec![];
    loop {
        // SAFETY: d is a valid DIR*; readdir's entry is valid until the next call.
        let e = unsafe { libc::readdir(d) };
        if e.is_null() {
            break;
        }
        let n = unsafe { CStr::from_ptr((*e).d_name.as_ptr()) };
        if n.to_bytes() != b"." && n.to_bytes() != b".." {
            out.push(n.to_owned());
        }
    }
    unsafe { libc::closedir(d) };
    Ok(out)
}

fn kind(st: &libc::stat) -> u32 {
    st.st_mode & libc::S_IFMT
}

fn shown(path: &str, n: &CStr) -> String {
    format!("{path}/{}", n.to_string_lossy())
}

fn chown_mode(fd: &OwnedFd, o: Owner, mode: u32, what: &str) -> Result<(), Refused> {
    // Owner first: chown clears setuid and setgid, and the mode set after is exact anyway.
    if unsafe { libc::fchown(fd.as_raw_fd(), o.uid, o.gid) } < 0 {
        return Err(err(what, std::io::Error::last_os_error()));
    }
    if unsafe { libc::fchmod(fd.as_raw_fd(), mode as libc::mode_t) } < 0 {
        return Err(err(what, std::io::Error::last_os_error()));
    }
    Ok(())
}

fn seal_dir(dir: &OwnedFd, o: Owner, path: &str, count: &mut usize) -> Result<(), Refused> {
    for n in names(dir, path)? {
        *count += 1;
        if *count > MAX_ENTRIES {
            return Err(Refused(format!("{path}: more than {MAX_ENTRIES} entries")));
        }
        let p = shown(path, &n);
        let st = lstat_in(dir, &n, &p)?;
        match kind(&st) {
            libc::S_IFDIR => {
                let c = open_in(Some(dir), &n, libc::O_RDONLY | libc::O_DIRECTORY, &p)?;
                seal_dir(&c, o, &p, count)?;
                chown_mode(&c, o, DIR_MODE, &p)?;
            }
            libc::S_IFREG => {
                let f = open_in(Some(dir), &n, libc::O_RDONLY | libc::O_NONBLOCK, &p)?;
                let fs = fstat(&f, &p)?;
                if kind(&fs) != libc::S_IFREG {
                    return Err(Refused(format!("{p} changed while being sealed")));
                }
                if fs.st_nlink != 1 {
                    return Err(Refused(format!("{p} has {} hard links", fs.st_nlink)));
                }
                chown_mode(&f, o, file_mode(fs.st_mode & 0o7777), &p)?;
            }
            libc::S_IFLNK => return Err(Refused(format!("{p} is a link"))),
            _ => return Err(Refused(format!("{p} is not a plain file or folder"))),
        }
    }
    Ok(())
}

/// Seal the tree at the open folder `top` (its parent already keeps others out): every entry
/// bottom-up, then `top` itself. Refuses a link, a special file or a file with more than one
/// hard link, leaving what it had sealed so far sealed.
pub fn seal_tree(top: &OwnedFd, o: Owner, path: &str) -> Result<(), Refused> {
    let st = fstat(top, path)?;
    if kind(&st) != libc::S_IFDIR {
        return Err(Refused(format!("{path} is not a folder")));
    }
    let mut count = 0;
    seal_dir(top, o, path, &mut count)?;
    chown_mode(top, o, DIR_MODE, path)
}

fn sealed_entry(st: &libc::stat, o: Owner, p: &str) -> Result<(), Refused> {
    if st.st_uid != o.uid || st.st_gid != o.gid {
        return Err(Refused(format!("{p} is not sealed: owned by {}:{}", st.st_uid, st.st_gid)));
    }
    if st.st_mode & 0o7222 != 0 {
        return Err(Refused(format!("{p} is not sealed: mode {:o}", st.st_mode & 0o7777)));
    }
    Ok(())
}

fn check_dir(dir: &OwnedFd, o: Owner, path: &str, count: &mut usize) -> Result<(), Refused> {
    for n in names(dir, path)? {
        *count += 1;
        if *count > MAX_ENTRIES {
            return Err(Refused(format!("{path}: more than {MAX_ENTRIES} entries")));
        }
        let p = shown(path, &n);
        let st = lstat_in(dir, &n, &p)?;
        match kind(&st) {
            libc::S_IFDIR => {
                sealed_entry(&st, o, &p)?;
                let c = open_in(Some(dir), &n, libc::O_RDONLY | libc::O_DIRECTORY, &p)?;
                check_dir(&c, o, &p, count)?;
            }
            libc::S_IFREG => {
                sealed_entry(&st, o, &p)?;
                if st.st_nlink != 1 {
                    return Err(Refused(format!("{p} is not sealed: {} hard links", st.st_nlink)));
                }
            }
            libc::S_IFLNK => return Err(Refused(format!("{p} is not sealed: a link"))),
            _ => return Err(Refused(format!("{p} is not sealed: not a plain file or folder"))),
        }
    }
    Ok(())
}

/// Check `release` (`<app_dir>/releases/<name>`) is sealed for `o`: itself (not a link) and
/// everything in it, and its parents `releases/` and `app_dir` owned by `o.uid` with no group or
/// other write, so nothing can rename a sealed folder away.
pub fn check_sealed(release: &Path, o: Owner) -> Result<(), Refused> {
    let path = release.display().to_string();
    let releases = release.parent().ok_or_else(|| Refused(format!("{path} has no parent")))?;
    let app = releases.parent().ok_or_else(|| Refused(format!("{path} has no app folder")))?;
    if releases.file_name().is_none_or(|n| n != "releases") {
        return Err(Refused(format!("{path} is not in a releases folder")));
    }
    // Opened from the top, each step without following a link, so the folders checked are the
    // ones the release is reached through.
    let r = releases_dir(app, o)?;
    let name = release.file_name().ok_or_else(|| Refused(format!("{path} has no name")))?;
    let name = CString::new(name.as_encoded_bytes()).map_err(|_| Refused(format!("{path}: bad name")))?;
    let st = lstat_in(&r, &name, &path)?;
    if kind(&st) != libc::S_IFDIR {
        return Err(Refused(format!("{path} is not sealed: not a real folder")));
    }
    sealed_entry(&st, o, &path)?;
    let top = open_in(Some(&r), &name, libc::O_RDONLY | libc::O_DIRECTORY, &path)?;
    let mut count = 0;
    check_dir(&top, o, &path, &mut count)
}

/// Root's own record of the seqs sealed for one env (`sealed/<env>.json`): the ones sealed in
/// the last 25 hours, and the highest ever.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sealed {
    #[serde(default)]
    pub recent: Vec<(u64, u64)>,
    #[serde(default)]
    pub highest: u64,
}

impl Sealed {
    pub fn load(p: &Path) -> Result<Sealed, Refused> {
        match std::fs::read(p) {
            Ok(b) => serde_json::from_slice(&b).map_err(|e| Refused(format!("{}: {e}", p.display()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Sealed::default()),
            Err(e) => Err(err(&p.display().to_string(), e)),
        }
    }

    pub fn save(&self, p: &Path) -> Result<(), Refused> {
        use std::io::Write;
        if let Some(dir) = p.parent() {
            std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).map_err(|e| err("sealed record folder", e))?;
        }
        let tmp = p.with_extension("tmp");
        let mut f = std::fs::File::create(&tmp).map_err(|e| err("sealed record", e))?;
        f.write_all(serde_json::to_string(self).expect("plain").as_bytes()).and_then(|()| f.sync_all()).map_err(|e| err("sealed record", e))?;
        std::fs::rename(&tmp, p).map_err(|e| err("sealed record", e))
    }

    /// Record `seq` sealed at `now`, forgetting entries over 25 hours old.
    pub fn note(&mut self, seq: u64, now: u64) {
        self.recent.retain(|(_, at)| now < at + 25 * 3600);
        self.recent.push((seq, now));
        self.highest = self.highest.max(seq);
    }
}

/// Where sealing reads and writes, all root's except `inputs`.
pub struct Places<'a> {
    /// `/services/greenshank-receive/sealing/<env>`: the receiver's copy of the three inputs.
    pub inputs: &'a Path,
    /// `/services/greenshank-receive/sealed/<env>.json`.
    pub record: &'a Path,
    /// apply-root's record, read only, for its floor.
    pub apply_root_record: &'a Path,
    pub freeze_root: &'a Path,
}

/// Free bytes on the filesystem holding `p`, as root may use them.
fn free_bytes(p: &Path) -> Result<u64, Refused> {
    let c = CString::new(p.as_os_str().as_encoded_bytes()).map_err(|_| Refused(format!("{}: bad name", p.display())))?;
    // SAFETY: a zeroed statvfs is a valid out-buffer.
    let mut v: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut v) } < 0 {
        return Err(err(&p.display().to_string(), std::io::Error::last_os_error()));
    }
    // f_bavail, not f_bfree: leave the blocks reserved for root alone.
    Ok(v.f_bavail as u64 * v.f_frsize as u64)
}

/// Remove a folder of root's that no one else can reach (a `.seal-*` left by a crash).
/// Delete a tree, sealed or half-sealed, making its folders writable first.
pub fn remove_stale(p: &Path) {
    let (Some(parent), Some(name)) = (p.parent(), p.file_name()) else { return };
    let (Ok(pc), Ok(nc)) = (CString::new(parent.as_os_str().as_encoded_bytes()), CString::new(name.as_encoded_bytes())) else { return };
    if let Ok(dir) = open_in(None, &pc, libc::O_RDONLY | libc::O_DIRECTORY, "") {
        remove_in(&dir, &nc);
    }
}

/// Delete `name` in the open folder `dir` and everything under it, by descriptor: each folder
/// is opened without following a link, so a link swapped in mid-walk is only unlinked, never
/// entered. Errors are ignored; whatever is left is found by the next prune.
fn remove_in(dir: &OwnedFd, name: &CStr) {
    let Ok(st) = lstat_in(dir, name, "") else { return };
    if kind(&st) == libc::S_IFDIR {
        if let Ok(sub) = open_in(Some(dir), name, libc::O_RDONLY | libc::O_DIRECTORY, "") {
            // SAFETY: an open folder; a sealed one is 0555 and must be writable to empty it.
            unsafe { libc::fchmod(sub.as_raw_fd(), 0o700) };
            for n in names(&sub, "").unwrap_or_default() {
                remove_in(&sub, &n);
            }
        }
        // SAFETY: a valid dirfd and C string.
        unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), libc::AT_REMOVEDIR) };
    } else {
        unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) };
    }
}

/// Open `<app_dir>/releases` from the top without following a link, and refuse unless both it
/// and `app_dir` are `o`'s with no group or other write: root works inside it by path, so no
/// one else may be able to change what a path there leads to.
pub fn releases_dir(app_dir: &Path, o: Owner) -> Result<OwnedFd, Refused> {
    let c = CString::new(app_dir.as_os_str().as_encoded_bytes()).map_err(|_| Refused(format!("{}: bad name", app_dir.display())))?;
    let releases = app_dir.join("releases");
    let a = open_in(None, &c, libc::O_RDONLY | libc::O_DIRECTORY, &app_dir.display().to_string())?;
    let r = open_in(Some(&a), c"releases", libc::O_RDONLY | libc::O_DIRECTORY, &releases.display().to_string())?;
    for (fd, p) in [(&a, app_dir), (&r, releases.as_path())] {
        let st = fstat(fd, &p.display().to_string())?;
        if st.st_uid != o.uid || st.st_mode & 0o022 != 0 {
            return Err(Refused(format!("{} must be root's with no group or other write (owner {}, mode {:o})", p.display(), st.st_uid, st.st_mode & 0o7777)));
        }
    }
    Ok(r)
}

/// `seal <env>` (docs/sealed-releases.md): copy the receiver's inputs, check them, unpack the
/// copy into `releases/.seal-<name>`, seal it and rename it to `releases/<name>`. Returns the
/// name. The caller holds the env lock.
pub fn seal_release(settings: &crate::Settings, env_name: &str, at: &Places, o: Owner, now: u64) -> Result<String, Refused> {
    let e = settings.env(env_name)?;
    if crate::frozen(at.freeze_root, env_name) {
        return Err(Refused(format!("{env_name} is frozen here (or the freeze folder can't be read)")));
    }
    let releases = e.app_dir.join("releases");
    let top = releases_dir(&e.app_dir, o)?;
    // Room for the artifact copy, its unpacked size and 256 MB, on releases/'s filesystem.
    let limits = crate::unpack::Limits::default();
    let need = (1u64 << 30) + limits.max_total_bytes + (256 << 20);
    let free = free_bytes(&releases)?;
    if free < need {
        return Err(Refused(format!("{} has {} MB free; sealing needs {} MB", releases.display(), free >> 20, need >> 20)));
    }
    // Stale work from a crash, then a fresh copy folder.
    remove_seal_work(&top);
    let copy = releases.join(".seal-inputs");
    std::fs::DirBuilder::new().mode(0o700).create(&copy).map_err(|e| err(&copy.display().to_string(), e))?;
    let r = seal_from_copy(settings, env_name, at, o, now, &releases, &copy);
    remove_stale(&copy);
    r
}

fn seal_from_copy(settings: &crate::Settings, env_name: &str, at: &Places, o: Owner, now: u64, releases: &Path, copy: &Path) -> Result<String, Refused> {
    use crate::applyroot;
    let e = settings.env(env_name)?;
    let inputs = open_in(
        None,
        &CString::new(at.inputs.as_os_str().as_encoded_bytes()).map_err(|_| Refused("bad inputs path".into()))?,
        libc::O_RDONLY | libc::O_DIRECTORY,
        &at.inputs.display().to_string(),
    )
    .map_err(|_| Refused(format!("{env_name} has no release waiting to be sealed")))?;
    let (statement, approval, hash) = applyroot::copy_inputs(&inputs, copy)?;
    let d = applyroot::deploy_for(settings, env_name, &statement, &hash)?;
    let mut record = Sealed::load(at.record)?;
    if e.gated {
        let approval = approval.ok_or_else(|| Refused(format!("{env_name} is gated and no passkey approval came with the release")))?;
        let origin = e.origin.as_deref().ok_or_else(|| Refused("the env has no origin".into()))?;
        crate::passkey::verify(&statement, &approval, origin, &settings.approvers(e, now))?;
        if now >= d.not_before + applyroot::APPROVAL_SECS {
            return Err(Refused("the approval is more than 24 hours old; approve it again on your phone".into()));
        }
        if record.recent.iter().any(|(s, _)| *s == d.target_seq) || d.target_seq <= record.highest {
            return Err(Refused(format!("seq {} was already sealed for {env_name} (highest {})", d.target_seq, record.highest)));
        }
        let ar = applyroot::Record::load(at.apply_root_record)?;
        if ar.floor.get(env_name).is_some_and(|f| d.target_seq <= *f) {
            return Err(Refused(format!("seq {} is older than one already applied to {env_name}", d.target_seq)));
        }
    }
    let name = format!("{}-{}", d.release, d.target_seq);
    if !crate::helper::plain_folder(&name) {
        return Err(Refused(format!("{name:?} is not a release folder name")));
    }
    let dest = releases.join(&name);
    if std::fs::symlink_metadata(&dest).is_ok() {
        return Err(Refused(format!("{} already exists", dest.display())));
    }
    let work = releases.join(format!(".seal-{name}"));
    let artifact = std::fs::File::open(copy.join("artifact")).map_err(|e| err("artifact copy", e))?;
    crate::unpack::unpack(artifact, &work, crate::unpack::Limits::default())?;
    let r = (|| {
        let m = serde_json::json!({ "release": d.release, "commit": d.commit, "migrates": crate::serve::declared_migrates(&work)?, "hotfix": d.hotfix });
        std::fs::write(work.join(crate::helper::MANIFEST), m.to_string()).map_err(|e| err("the release manifest", e))?;
        let c = CString::new(work.as_os_str().as_encoded_bytes()).map_err(|_| Refused("bad name".into()))?;
        let top = open_in(None, &c, libc::O_RDONLY | libc::O_DIRECTORY, &work.display().to_string())?;
        seal_tree(&top, o, &dest.display().to_string())?;
        rename_noreplace(&work, &dest)
    })();
    if let Err(e) = r {
        remove_stale(&work);
        return Err(e);
    }
    record.note(d.target_seq, now);
    record.save(at.record)?;
    Ok(name)
}

/// How many sealed releases besides the live one, the previous one and one being applied
/// `prune` keeps (the newest by seq).
pub const KEEP_OTHER_RELEASES: usize = 3;

/// The seq a release folder's name ends in (`<release>-<seq>`), if any.
pub fn seq_of(name: &str) -> Option<u64> {
    name.rsplit_once('-').and_then(|(_, s)| s.parse().ok())
}

/// The folder `<app_dir>/current` points to, if it is `releases/<one name>`.
pub fn live_name(app_dir: &Path) -> Option<String> {
    let to = std::fs::read_link(app_dir.join("current")).ok()?;
    let name = to.strip_prefix("releases").ok()?.to_str()?.to_string();
    crate::helper::plain_folder(&name).then_some(name)
}

/// The live release's name; refuses when `current` is there but isn't `releases/<name>`, so
/// nothing is deleted on a guess about what is live.
fn live_checked(app_dir: &Path) -> Result<Option<String>, Refused> {
    match std::fs::symlink_metadata(app_dir.join("current")) {
        Err(_) => Ok(None),
        Ok(_) => live_name(app_dir).map(Some).ok_or_else(|| Refused(format!("{}/current isn't a link to releases/<name>; fix it by hand", app_dir.display()))),
    }
}

/// Delete stale `.seal-*` work in the open `releases/`.
fn remove_seal_work(top: &OwnedFd) {
    for n in names(top, "").unwrap_or_default() {
        if n.to_bytes().starts_with(b".seal-") {
            remove_in(top, &n);
        }
    }
}

/// Root's record of each env's previous release (`previous/<env>`), written at `switch`.
pub struct Previous<'a> {
    pub dir: &'a Path,
}

impl Previous<'_> {
    fn file(&self, env: &str) -> std::path::PathBuf {
        self.dir.join(env)
    }

    /// Before `switch <env> <to>`: the live release becomes the previous one, unless it is `to`.
    pub fn record_switch(&self, app_dir: &Path, env: &str, to: &str) -> Result<(), Refused> {
        let Some(live) = live_name(app_dir) else { return Ok(()) };
        if live == to {
            return Ok(());
        }
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(self.dir).map_err(|e| err(&self.dir.display().to_string(), e))?;
        let tmp = self.dir.join(format!(".{env}.tmp"));
        std::fs::write(&tmp, &live).and_then(|()| std::fs::rename(&tmp, self.file(env))).map_err(|e| err("the previous-release record", e))
    }

    /// The env's previous release: root's record if it names a folder that is there, else
    /// (before the first record) the release with the highest seq below the live one's.
    pub fn of(&self, app_dir: &Path, env: &str) -> Option<String> {
        let releases = app_dir.join("releases");
        if let Ok(name) = std::fs::read_to_string(self.file(env)) {
            let name = name.trim().to_string();
            if crate::helper::plain_folder(&name) && std::fs::symlink_metadata(releases.join(&name)).is_ok_and(|m| m.is_dir()) {
                return Some(name);
            }
        }
        let live = seq_of(&live_name(app_dir)?)?;
        release_names(&releases).into_iter().filter_map(|n| seq_of(&n).filter(|s| *s < live).map(|s| (s, n))).max().map(|(_, n)| n)
    }
}

/// The plain release folders in `releases` (not `.seal-*` work, not links).
fn release_names(releases: &Path) -> Vec<String> {
    let Ok(rd) = std::fs::read_dir(releases) else { return vec![] };
    rd.flatten().filter(|d| d.file_type().is_ok_and(|t| t.is_dir())).filter_map(|d| d.file_name().to_str().map(str::to_string)).filter(|n| crate::helper::plain_folder(n)).collect()
}

/// The folder an apply in flight for `env` names (`<run_dir>/<env>.json`), if any.
fn applying_folder(run_dir: &Path, env: &str) -> Option<String> {
    let t = std::fs::read_to_string(run_dir.join(format!("{env}.json"))).ok()?;
    serde_json::from_str::<serde_json::Value>(&t).ok()?.get("folder")?.as_str().map(str::to_string)
}

/// Releases `unseal` and `prune` never delete: live, previous, and the one being applied.
fn kept(app_dir: &Path, env: &str, prev: &Previous, run_dir: &Path) -> Result<Vec<String>, Refused> {
    Ok([live_checked(app_dir)?, prev.of(app_dir, env), applying_folder(run_dir, env)].into_iter().flatten().collect())
}

/// `unseal <env> <name>`: delete a sealed release after a refusal that came after `seal`,
/// unless it is live, previous or being applied. The caller holds the env lock.
pub fn unseal(settings: &crate::Settings, env_name: &str, name: &str, prev: &Previous, run_dir: &Path, o: Owner) -> Result<(), Refused> {
    let e = settings.env(env_name)?;
    if !crate::helper::plain_folder(name) {
        return Err(Refused(format!("{name:?} is not a release folder name")));
    }
    let top = releases_dir(&e.app_dir, o)?;
    if kept(&e.app_dir, env_name, prev, run_dir)?.iter().any(|k| k == name) {
        return Err(Refused(format!("{name} is live, previous or being applied; it stays")));
    }
    let c = CString::new(name).map_err(|_| Refused("bad name".into()))?;
    match lstat_in(&top, &c, name) {
        Ok(st) if kind(&st) == libc::S_IFDIR => {
            remove_in(&top, &c);
            Ok(())
        }
        Ok(_) => Err(Refused(format!("{name} is not a real folder"))),
        Err(_) => Ok(()),
    }
}

/// `prune <env>`: keep live, previous, the one being applied and the newest few others (by
/// seq); delete the rest and any stale `.seal-*`. Returns the names deleted. The caller holds
/// the env lock.
pub fn prune(settings: &crate::Settings, env_name: &str, prev: &Previous, run_dir: &Path, o: Owner) -> Result<Vec<String>, Refused> {
    let e = settings.env(env_name)?;
    let releases = e.app_dir.join("releases");
    let top = releases_dir(&e.app_dir, o)?;
    let keep = kept(&e.app_dir, env_name, prev, run_dir)?;
    remove_seal_work(&top);
    let mut others: Vec<(u64, String)> = release_names(&releases).into_iter().filter(|n| !keep.contains(n)).map(|n| (seq_of(&n).unwrap_or(0), n)).collect();
    others.sort();
    others.reverse();
    let mut gone = vec![];
    for (_, name) in others.into_iter().skip(KEEP_OTHER_RELEASES) {
        let c = CString::new(name.as_str()).map_err(|_| Refused("bad name".into()))?;
        remove_in(&top, &c);
        if lstat_in(&top, &c, &name).is_err() {
            gone.push(name);
        }
    }
    Ok(gone)
}

/// `seal-existing <env>` (the move, docs/sealed-releases.md): keep live and previous, delete
/// the rest, and seal what is kept; `releases/` ends root's 0755. A folder already sealed is
/// accepted, so a second run works. The caller holds the env lock and has stopped the receiver.
/// The first process owned by `uid`, if any.
pub fn process_of(uid: u32) -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    std::fs::read_dir("/proc").ok()?.flatten().find_map(|d| {
        let pid: u32 = d.file_name().to_str()?.parse().ok()?;
        (d.metadata().ok()?.uid() == uid).then_some(pid)
    })
}

/// `record` is root's `sealed/<env>.json`: each kept seq goes in it, so an older approval
/// can't be sealed afterwards (a downgrade below what is live).
pub fn seal_existing(settings: &crate::Settings, env_name: &str, prev: &Previous, run_dir: &Path, record: &Path, now: u64, o: Owner) -> Result<Vec<String>, Refused> {
    let e = settings.env(env_name)?;
    let releases = e.app_dir.join("releases");
    let shown_r = releases.display().to_string();
    // app_dir must already be root's; releases/ is taken over through its descriptor.
    let c = CString::new(e.app_dir.as_os_str().as_encoded_bytes()).map_err(|_| Refused("bad name".into()))?;
    let a = open_in(None, &c, libc::O_RDONLY | libc::O_DIRECTORY, &e.app_dir.display().to_string())?;
    let st = fstat(&a, &e.app_dir.display().to_string())?;
    if st.st_uid != o.uid || st.st_mode & 0o022 != 0 {
        return Err(Refused(format!("{} must be root's with no group or other write first", e.app_dir.display())));
    }
    let top = open_in(Some(&a), c"releases", libc::O_RDONLY | libc::O_DIRECTORY, &shown_r)?;
    let keep = kept(&e.app_dir, env_name, prev, run_dir)?;
    // Closed to everyone else while it changes hands; opened again however this ends.
    chown_mode(&top, o, 0o700, &shown_r)?;
    let r = (|| -> Result<(), Refused> {
        for n in names(&top, &shown_r)? {
            if !keep.iter().any(|k| k.as_bytes() == n.to_bytes()) {
                remove_in(&top, &n);
            }
        }
        for n in &keep {
            let name = CString::new(n.as_str()).map_err(|_| Refused("bad name".into()))?;
            let rel = open_in(Some(&top), &name, libc::O_RDONLY | libc::O_DIRECTORY, n)?;
            seal_tree(&rel, o, &releases.join(n).display().to_string())?;
        }
        Ok(())
    })();
    chown_mode(&top, o, 0o755, &shown_r)?;
    r?;
    for n in &keep {
        check_sealed(&releases.join(n), o)?;
    }
    let mut sealed = Sealed::load(record)?;
    for n in &keep {
        if let Some(seq) = seq_of(n) {
            sealed.note(seq, now);
        }
    }
    sealed.save(record)?;
    Ok(keep)
}

/// `renameat2(RENAME_NOREPLACE)`: refuses if `to` exists, even as an empty folder.
fn rename_noreplace(from: &Path, to: &Path) -> Result<(), Refused> {
    let f = CString::new(from.as_os_str().as_encoded_bytes()).map_err(|_| Refused("bad name".into()))?;
    let t = CString::new(to.as_os_str().as_encoded_bytes()).map_err(|_| Refused("bad name".into()))?;
    // SAFETY: two valid C strings; AT_FDCWD for both.
    let r = unsafe { libc::renameat2(libc::AT_FDCWD, f.as_ptr(), libc::AT_FDCWD, t.as_ptr(), libc::RENAME_NOREPLACE) };
    if r < 0 {
        return Err(err(&format!("{} -> {}", from.display(), to.display()), std::io::Error::last_os_error()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    /// A temp folder that opens up sealed (read-only) folders before it goes, so none is left in /tmp.
    struct Tmp(tempfile::TempDir);
    impl std::ops::Deref for Tmp {
        type Target = tempfile::TempDir;
        fn deref(&self) -> &tempfile::TempDir {
            &self.0
        }
    }
    impl Drop for Tmp {
        fn drop(&mut self) {
            remove_stale(self.0.path());
        }
    }
    fn tmp() -> Tmp {
        Tmp(tempfile::tempdir().unwrap())
    }

    fn me() -> Owner {
        Owner { uid: unsafe { libc::getuid() }, gid: unsafe { libc::getgid() } }
    }

    /// `<tmp>/app/releases/v1` with a few files, an executable and a subfolder.
    fn tree() -> (Tmp, std::path::PathBuf) {
        let t = tmp();
        let rel = t.path().join("app/releases/v1");
        std::fs::create_dir_all(rel.join("bin")).unwrap();
        std::fs::write(rel.join("bin/wiki"), "x").unwrap();
        std::fs::set_permissions(rel.join("bin/wiki"), std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(rel.join("README"), "r").unwrap();
        std::fs::set_permissions(rel.join("README"), std::fs::Permissions::from_mode(0o664)).unwrap();
        for d in [t.path().join("app"), t.path().join("app/releases")] {
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        (t, rel)
    }

    fn seal(rel: &Path) -> Result<(), Refused> {
        let fd = open_in(None, &CString::new(rel.as_os_str().as_encoded_bytes()).unwrap(), libc::O_RDONLY | libc::O_DIRECTORY, "t").unwrap();
        seal_tree(&fd, me(), &rel.display().to_string())
    }

    fn mode(p: &Path) -> u32 {
        std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o7777
    }

    /// Put write bits back so the temp folder can be removed.
    fn unseal(p: &Path) {
        for e in walkdir(p) {
            let m = mode(&e);
            let _ = std::fs::set_permissions(&e, std::fs::Permissions::from_mode(m | 0o200));
        }
    }

    fn walkdir(p: &Path) -> Vec<std::path::PathBuf> {
        let mut out = vec![p.to_path_buf()];
        if std::fs::symlink_metadata(p).unwrap().is_dir() {
            for e in std::fs::read_dir(p).unwrap() {
                out.extend(walkdir(&e.unwrap().path()));
            }
        }
        out
    }

    #[test]
    fn a_sealed_tree_has_exact_modes_and_passes_the_check() {
        let (_t, rel) = tree();
        assert!(check_sealed(&rel, me()).unwrap_err().0.contains("not sealed"), "unsealed refused");
        seal(&rel).unwrap();
        assert_eq!(mode(&rel), 0o555);
        assert_eq!(mode(&rel.join("bin")), 0o555);
        assert_eq!(mode(&rel.join("bin/wiki")), 0o555, "executable stays executable");
        assert_eq!(mode(&rel.join("README")), 0o444, "group write gone, exact mode");
        check_sealed(&rel, me()).unwrap();
        seal(&rel).unwrap(); // a second seal is fine
        check_sealed(&rel, me()).unwrap();
        unseal(&rel);
    }

    #[test]
    fn links_specials_and_hard_links_are_refused() {
        let (_t, rel) = tree();
        symlink("/etc/passwd", rel.join("bin/evil")).unwrap();
        assert!(seal(&rel).unwrap_err().0.contains("is a link"));
        std::fs::remove_file(rel.join("bin/evil")).unwrap();
        std::fs::hard_link(rel.join("README"), rel.join("again")).unwrap();
        assert!(seal(&rel).unwrap_err().0.contains("hard links"));
        std::fs::remove_file(rel.join("again")).unwrap();
        let fifo = CString::new(rel.join("pipe").as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o644) }, 0);
        assert!(seal(&rel).unwrap_err().0.contains("not a plain file or folder"));
        std::fs::remove_file(rel.join("pipe")).unwrap();
        seal(&rel).unwrap();
        unseal(&rel);
    }

    #[test]
    fn setuid_setgid_and_sticky_bits_never_survive_or_pass() {
        let (_t, rel) = tree();
        std::fs::set_permissions(rel.join("bin/wiki"), std::fs::Permissions::from_mode(0o4755)).unwrap();
        std::fs::set_permissions(rel.join("bin"), std::fs::Permissions::from_mode(0o3755)).unwrap();
        seal(&rel).unwrap();
        assert_eq!(mode(&rel.join("bin/wiki")), 0o555);
        assert_eq!(mode(&rel.join("bin")), 0o555);
        check_sealed(&rel, me()).unwrap();
        // A bit set after the seal fails the check.
        std::fs::set_permissions(rel.join("bin/wiki"), std::fs::Permissions::from_mode(0o4555)).unwrap();
        assert!(check_sealed(&rel, me()).unwrap_err().0.contains("mode 4555"));
        unseal(&rel);
    }

    #[test]
    fn the_check_refuses_a_writable_entry_a_link_or_writable_parents() {
        let (t, rel) = tree();
        seal(&rel).unwrap();
        std::fs::set_permissions(rel.join("README"), std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(check_sealed(&rel, me()).unwrap_err().0.contains("README is not sealed"));
        std::fs::set_permissions(rel.join("README"), std::fs::Permissions::from_mode(0o444)).unwrap();
        check_sealed(&rel, me()).unwrap();
        // releases/ writable by its group: a rename swap would pass, so refused.
        let releases = t.path().join("app/releases");
        std::fs::set_permissions(&releases, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(check_sealed(&rel, me()).unwrap_err().0.contains("no group or other write"));
        std::fs::set_permissions(&releases, std::fs::Permissions::from_mode(0o755)).unwrap();
        // A release that is a link to a sealed folder.
        symlink("v1", releases.join("v2")).unwrap();
        assert!(check_sealed(&releases.join("v2"), me()).unwrap_err().0.contains("not a real folder"));
        // Another owner.
        assert!(check_sealed(&rel, Owner { uid: me().uid + 1, gid: me().gid }).is_err());
        // Not under releases/.
        assert!(check_sealed(&t.path().join("app"), me()).unwrap_err().0.contains("not in a releases folder"));
        unseal(&rel);
    }
    /// A one-file tar.zst holding `bin/app` (0755) and `README` (0644).
    fn artifact(at: &Path) -> String {
        let mut raw = Vec::new();
        {
            let mut b = tar::Builder::new(&mut raw);
            for (p, d, m) in [("bin/app", &b"#!/bin/sh\n"[..], 0o755), ("README", &b"r"[..], 0o644)] {
                let mut h = tar::Header::new_gnu();
                h.set_path(p).unwrap();
                h.set_mode(m);
                h.set_size(d.len() as u64);
                h.set_entry_type(tar::EntryType::Regular);
                h.set_cksum();
                b.append(&h, d).unwrap();
            }
            b.finish().unwrap();
        }
        let z = zstd::encode_all(&raw[..], 3).unwrap();
        std::fs::write(at, &z).unwrap();
        format!("blake3:{}", blake3::hash(&z).to_hex())
    }

    /// An env `wiki` whose app folder has sealed releases `v1-1` … `v<n>-<n>` and `current`
    /// pointing at `live`.
    fn releases(n: u64, live: &str) -> (Tmp, crate::Settings) {
        let t = tmp();
        let app = t.path().join("app");
        for i in 1..=n {
            let r = app.join(format!("releases/v{i}-{i}"));
            std::fs::create_dir_all(&r).unwrap();
            std::fs::write(r.join("f"), "x").unwrap();
            seal(&r).unwrap();
        }
        std::fs::create_dir_all(app.join("releases")).unwrap();
        for d in [&app, &app.join("releases")] {
            std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        symlink(format!("releases/{live}"), app.join("current")).unwrap();
        let mut s =
            crate::settings::Settings::parse("host = \"build1\"\n[env.wiki]\napp = \"notes\"\napp_dir = \"/services/notes\"\napp_user = \"wiki\"\ngated = false\n").unwrap();
        s.env.get_mut("wiki").unwrap().app_dir = app;
        (t, s)
    }

    fn names(app: &Path) -> Vec<String> {
        let mut v = release_names(&app.join("releases"));
        v.sort_by_key(|n| seq_of(n));
        v
    }

    #[test]
    fn previous_is_roots_record_or_else_the_next_lower_seq() {
        let (t, s) = releases(4, "v3-3");
        let app = &s.env["wiki"].app_dir;
        let prev = Previous { dir: &t.path().join("previous") };
        assert_eq!(prev.of(app, "wiki").as_deref(), Some("v2-2"), "no record yet: the next lower seq");
        prev.record_switch(app, "wiki", "v4-4").unwrap();
        std::fs::remove_file(app.join("current")).unwrap();
        symlink("releases/v4-4", app.join("current")).unwrap();
        assert_eq!(prev.of(app, "wiki").as_deref(), Some("v3-3"));
        // A rollback to the previous release: v4 becomes the previous one.
        prev.record_switch(app, "wiki", "v3-3").unwrap();
        assert_eq!(prev.of(app, "wiki").as_deref(), Some("v4-4"));
        // Switching to what is already live leaves the record alone.
        prev.record_switch(app, "wiki", "v4-4").unwrap();
        assert_eq!(prev.of(app, "wiki").as_deref(), Some("v4-4"));
        // A record naming a folder that's gone, or a path, is ignored.
        std::fs::write(t.path().join("previous/wiki"), "../../etc").unwrap();
        assert_eq!(prev.of(app, "wiki").as_deref(), Some("v3-3"));
    }

    #[test]
    fn unseal_never_deletes_live_previous_or_the_one_being_applied() {
        let (t, s) = releases(5, "v4-4");
        let app = s.env["wiki"].app_dir.clone();
        let prev = Previous { dir: &t.path().join("previous") };
        let run = t.path().join("run");
        std::fs::create_dir(&run).unwrap();
        std::fs::write(run.join("wiki.json"), r#"{"env":"wiki","folder":"v5-5"}"#).unwrap();
        for kept in ["v4-4", "v3-3", "v5-5"] {
            assert!(super::unseal(&s, "wiki", kept, &prev, &run, me()).unwrap_err().0.contains("stays"), "{kept}");
        }
        assert!(super::unseal(&s, "wiki", "../v1-1", &prev, &run, me()).is_err());
        assert!(super::unseal(&s, "wiki", ".seal-v1-1", &prev, &run, me()).is_err());
        super::unseal(&s, "wiki", "v1-1", &prev, &run, me()).unwrap();
        super::unseal(&s, "wiki", "v1-1", &prev, &run, me()).unwrap();
        assert_eq!(names(&app), ["v2-2", "v3-3", "v4-4", "v5-5"]);
    }

    #[test]
    fn prune_keeps_live_previous_applying_and_the_newest_three() {
        let (t, s) = releases(9, "v2-2");
        let app = s.env["wiki"].app_dir.clone();
        let prev = Previous { dir: &t.path().join("previous") };
        std::fs::create_dir_all(prev.dir).unwrap();
        std::fs::write(prev.dir.join("wiki"), "v8-8").unwrap();
        let run = t.path().join("run");
        std::fs::create_dir(&run).unwrap();
        std::fs::write(run.join("wiki.json"), r#"{"env":"wiki","folder":"v1-1"}"#).unwrap();
        std::fs::create_dir(app.join("releases/.seal-v10-10")).unwrap();
        let mut gone = prune(&s, "wiki", &prev, &run, me()).unwrap();
        gone.sort_by_key(|n| seq_of(n));
        assert_eq!(gone, ["v3-3", "v4-4", "v5-5"]);
        assert_eq!(names(&app), ["v1-1", "v2-2", "v6-6", "v7-7", "v8-8", "v9-9"]);
        assert!(!app.join("releases/.seal-v10-10").exists(), "a stale seal goes too");
        assert!(prune(&s, "wiki", &prev, &run, me()).unwrap().is_empty(), "nothing more to delete");
    }

    // If this failed, a receiver that owns releases/ could swap a link in and steer root's
    // writes or deletions anywhere on the machine (challenger, 10 Nov).
    #[test]
    fn root_refuses_a_releases_folder_others_can_write_and_never_follows_links() {
        let (t, s) = releases(5, "v4-4");
        let app = s.env["wiki"].app_dir.clone();
        let prev = Previous { dir: &t.path().join("previous") };
        let run = t.path().join("run");
        std::fs::set_permissions(app.join("releases"), std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(super::unseal(&s, "wiki", "v1-1", &prev, &run, me()).unwrap_err().0.contains("no group or other write"));
        assert!(prune(&s, "wiki", &prev, &run, me()).unwrap_err().0.contains("no group or other write"));
        std::fs::set_permissions(app.join("releases"), std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(super::unseal(&s, "wiki", "v1-1", &prev, &run, Owner { uid: me().uid + 1, gid: 0 }).is_err(), "another owner");
        // A link inside a release to a folder outside: deleting the release leaves the outside alone.
        let outside = t.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("keep"), "x").unwrap();
        std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o751)).unwrap();
        let before = std::fs::metadata(&outside).unwrap().permissions().mode();
        let r1 = app.join("releases/v1-1");
        std::fs::set_permissions(&r1, std::fs::Permissions::from_mode(0o755)).unwrap();
        symlink(&outside, r1.join("lib")).unwrap();
        super::unseal(&s, "wiki", "v1-1", &prev, &run, me()).unwrap();
        assert!(!r1.exists());
        assert!(outside.join("keep").exists());
        assert_eq!(std::fs::metadata(&outside).unwrap().permissions().mode(), before, "the outside folder's mode is untouched");
        // A `current` root can't read as releases/<name>: nothing is deleted on a guess.
        std::fs::remove_file(app.join("current")).unwrap();
        symlink(app.join("releases/v4-4"), app.join("current")).unwrap();
        assert!(prune(&s, "wiki", &prev, &run, me()).unwrap_err().0.contains("fix it by hand"));
        assert!(seal_existing(&s, "wiki", &prev, &t.path().join("run"), &t.path().join("sealed/wiki.json"), 1_794_477_730, me()).unwrap_err().0.contains("fix it by hand"));
        assert_eq!(names(&app).len(), 4);
    }

    #[test]
    fn seal_existing_keeps_live_and_previous_and_seals_them() {
        let (t, s) = releases(0, "v3-3");
        let app = s.env["wiki"].app_dir.clone();
        // The receiver's unsealed releases, as on a machine before the move.
        for i in 1..=4 {
            let r = app.join(format!("releases/v{i}-{i}"));
            std::fs::create_dir_all(r.join("bin")).unwrap();
            std::fs::write(r.join("bin/x"), "x").unwrap();
            std::fs::set_permissions(r.join("bin/x"), std::fs::Permissions::from_mode(0o775)).unwrap();
        }
        std::fs::create_dir(app.join("releases/.seal-v9-9")).unwrap();
        let prev = Previous { dir: &t.path().join("previous") };
        let mut kept = seal_existing(&s, "wiki", &prev, &t.path().join("run"), &t.path().join("sealed/wiki.json"), 1_794_477_730, me()).unwrap();
        kept.sort();
        assert_eq!(kept, ["v2-2", "v3-3"]);
        // Root's record now holds them: an older approval can't be sealed afterwards.
        assert_eq!(Sealed::load(&t.path().join("sealed/wiki.json")).unwrap().highest, 3);
        assert_eq!(names(&app), ["v2-2", "v3-3"]);
        assert!(!app.join("releases/.seal-v9-9").exists());
        for k in &kept {
            check_sealed(&app.join("releases").join(k), me()).unwrap();
        }
        let mode = std::fs::metadata(app.join("releases")).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o755);
        // A second run accepts what is already sealed.
        assert_eq!(seal_existing(&s, "wiki", &prev, &t.path().join("run"), &t.path().join("sealed/wiki.json"), 1_794_477_730, me()).unwrap().len(), 2);
        remove_stale(&app.join("releases"));
    }

    #[test]
    fn seal_release_checks_unpacks_seals_and_records() {
        use gshank_statement::{Deploy, Statement};
        let t = tmp();
        let app = t.path().join("app");
        std::fs::create_dir_all(app.join("releases")).unwrap();
        for d in [&app, &app.join("releases")] {
            std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let inputs = t.path().join("sealing/wiki");
        std::fs::create_dir_all(&inputs).unwrap();
        let freeze = t.path().join("freeze");
        std::fs::create_dir(&freeze).unwrap();
        let hash = artifact(&inputs.join("artifact"));
        let k = crate::passkey::testkit::key(7);
        let settings = |gated: bool| {
            let mut s = crate::settings::Settings::parse(&format!(
                "host = \"build1\"\n[env.wiki]\napp = \"shelf-agents\"\napp_dir = \"/services/shelf-agents\"\napp_user = \"wiki\"\ngated = {gated}\npasskeys = [\"{}\"]\norigin = \"{}\"\n",
                crate::passkey::testkit::pinned(&k),
                crate::passkey::testkit::ORIGIN
            ))
            .unwrap();
            s.env.get_mut("wiki").unwrap().app_dir = app.clone();
            s
        };
        let now = 1_794_477_730;
        let statement = |seq: u64, artifact: &str| {
            Statement::Deploy(Deploy {
                target_seq: seq,
                deployment: 41,
                project: "notes".into(),
                env: "wiki".into(),
                host: "build1".into(),
                app: "shelf-agents".into(),
                release: "v0.11.19".into(),
                commit: "667f265a821f5fbd2ededd4e3a4ef1a2dfffb75a".into(),
                artifact: artifact.into(),
                from: None,
                not_before: now - 10,
                not_after: now + 3600,
                hotfix: false,
                nonce: "33e80f836e5904ba28c5676d6f48d894".into(),
            })
            .to_text()
        };
        let put = |seq: u64, signed: bool| {
            let st = statement(seq, &hash);
            std::fs::write(inputs.join("statement"), &st).unwrap();
            let a = if signed { serde_json::to_string(&crate::passkey::testkit::assertion(&k, &st, crate::passkey::testkit::Knobs::default())).unwrap() } else { "null".into() };
            std::fs::write(inputs.join("approval.json"), a).unwrap();
        };
        let at = Places { inputs: &inputs, record: &t.path().join("sealed-wiki.json"), apply_root_record: &t.path().join("apply-root.json"), freeze_root: &freeze };
        let g = settings(true);

        // Gated, with no approval: refused, nothing left behind.
        put(10, false);
        assert!(seal_release(&g, "wiki", &at, me(), now).unwrap_err().0.contains("no passkey approval"));
        assert_eq!(std::fs::read_dir(app.join("releases")).unwrap().count(), 0, "no .seal-* left");

        // Approved: sealed, named from the statement, with a manifest, and recorded.
        put(10, true);
        let name = seal_release(&g, "wiki", &at, me(), now).unwrap();
        assert_eq!(name, "v0.11.19-10");
        let rel = app.join("releases").join(&name);
        check_sealed(&rel, me()).unwrap();
        assert_eq!(mode(&rel.join("bin/app")), 0o555);
        assert_eq!(mode(&rel.join("README")), 0o444);
        let m: serde_json::Value = serde_json::from_slice(&std::fs::read(rel.join(crate::helper::MANIFEST)).unwrap()).unwrap();
        assert_eq!(m["commit"], "667f265a821f5fbd2ededd4e3a4ef1a2dfffb75a");
        assert_eq!(Sealed::load(at.record).unwrap().highest, 10);
        assert_eq!(std::fs::read_dir(app.join("releases")).unwrap().count(), 1, "only the release; the copy is gone");

        // The same approval again (a replay), or an older seq: refused.
        assert!(seal_release(&g, "wiki", &at, me(), now).unwrap_err().0.contains("already sealed"));
        put(9, true);
        assert!(seal_release(&g, "wiki", &at, me(), now).unwrap_err().0.contains("already sealed"));
        // Another artifact than the one approved.
        put(11, true);
        std::fs::write(inputs.join("artifact"), b"other").unwrap();
        assert!(seal_release(&g, "wiki", &at, me(), now).unwrap_err().0.contains("isn't the one"));
        let _ = artifact(&inputs.join("artifact"));
        // Frozen.
        std::fs::write(freeze.join("all"), "").unwrap();
        assert!(seal_release(&g, "wiki", &at, me(), now).unwrap_err().0.contains("frozen"));
        std::fs::remove_file(freeze.join("all")).unwrap();
        // Over 24 hours old.
        assert!(seal_release(&g, "wiki", &at, me(), now + crate::applyroot::APPROVAL_SECS).unwrap_err().0.contains("24 hours"));

        // Ungated: no approval needed, still sealed; a folder that exists is never replaced.
        let u = settings(false);
        put(12, false);
        assert_eq!(seal_release(&u, "wiki", &at, me(), now).unwrap(), "v0.11.19-12");
        check_sealed(&app.join("releases/v0.11.19-12"), me()).unwrap();
        put(13, false);
        std::fs::create_dir(app.join("releases/v0.11.19-13")).unwrap();
        assert!(seal_release(&u, "wiki", &at, me(), now).unwrap_err().0.contains("already exists"));
        std::fs::remove_dir(app.join("releases/v0.11.19-13")).unwrap();

        unseal(&app.join("releases"));
    }
}
