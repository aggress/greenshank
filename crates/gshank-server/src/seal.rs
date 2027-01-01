//! Root's seal on each job step (docs/cedar-signer-receiver.md §7 part 1, 1a).
//!
//! Every job unit runs `gshank-server seal start <who> <tag>` as its first `ExecStartPre=+` and
//! `gshank-server seal stop <who> <tag>` as its last `ExecStopPost=+`, both as root. Between
//! them the server (user gshank) can change nothing that runs or that root keeps:
//!
//! - **What ran is the copy.** `start` takes the step's `job/` (root, group of the job's user,
//!   1770), reads the server's `job.json`, removes it, and writes the same bytes into a fresh
//!   root-owned `job.json`, the one the runner reads. A handle the server kept open on its own
//!   file reaches only the removed file. The bytes are kept as `sealed/<tag>/<n>/job.json`.
//! - **What a step left is root's copy.** `stop` copies every plain file in `job/` into
//!   `sealed/<tag>/<n>/` (never through a link; a link or special file fails the step), before
//!   it writes the step's verdict line. A failed copy writes `seal failed`, so the step fails.
//! - **The build's folders are the ones root saw.** `start` makes `work/` (root, group
//!   gshank-work, 1770, and an ACL giving the server read and traverse, never write) on the first
//!   step and refuses one it didn't make. `stop` records the
//!   inode and owner of `builds/<tag>`, `work/`, `work/export` and `work/out`, and `start`
//!   checks them, so a folder swapped between steps fails the next step.
//! - **The server can't rename root's folders.** `start` takes the server's `builds/<tag>` on the
//!   first step (root, group gshank, 1775: the server makes each `job/` in it, and renames only
//!   its own entries). `start` takes `job/` and checks the name still leads to it; `stop` gives
//!   back only that inode. Only the stop of the unit run whose start took step `n` ends it; any
//!   seal failure closes the operation (`sealed/<tag>/closed`).
//! - **gshank can write nothing under `export/` and `out/`.** It is in none of the job users'
//!   groups (part 1b), `work/` is root's, and `stop` takes group and other write, set-id bits
//!   and every ACL off everything in them.
//!
//! `<n>` is the step's place in the operation: the number of verdict lines already in
//! `results/<tag>`, which only root writes. `sealed/` is root's (group gshank, 0750): a job's
//! user can't enter it, the server can read it.
//!
//! Tests run the same two functions in-process as the current user ([`Ids::test`]): no
//! owner changes, and "root's" means the current user's.

use std::ffi::{CStr, CString};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::build::{Job, Who};

/// The verdict line root's `stop` writes when the seal itself failed: a failed step (two
/// fields, so never read as a start that never ran).
pub const SEAL_FAILED: &str = "seal failed";

/// The build host's folders, fixed here: root takes none of them from a file gshank can write.
pub const HOST_BUILDS: &str = "/services/greenshank/disk/builds";
pub const HOST_SEALED: &str = "/services/greenshank/disk/sealed";
pub const HOST_RESULTS: &str = "/services/greenshank/results";

/// The largest `job.json` root takes.
const MAX_JOB_JSON: u64 = 1 << 20;
/// The largest file root copies out of a step (an artifact is at most `build::MAX_ARTIFACT`).
const MAX_COPY: u64 = crate::build::MAX_ARTIFACT + (1 << 20);
/// The most root copies out of one step, in all.
const MAX_COPY_TOTAL: u64 = 2 << 30;
/// The most files root copies out of one step (the bases step leaves up to 3 per env, 32 envs).
const MAX_FILES: usize = 128;
/// The most entries root walks in `export/` and `out/` together.
const MAX_ENTRIES: usize = 2_000_000;

/// Where root works: an operation's `builds/<tag>`, root's `sealed/<tag>` and `results/<tag>`.
#[derive(Debug, Clone)]
pub struct Layout {
    pub builds: PathBuf,
    pub sealed: PathBuf,
    pub results: PathBuf,
}

impl Layout {
    pub fn host() -> Self {
        Layout { builds: HOST_BUILDS.into(), sealed: HOST_SEALED.into(), results: HOST_RESULTS.into() }
    }
    /// The layout beside a server's own folders: `sealed/` next to `builds/`.
    pub fn of(d: &crate::build::Dirs) -> Self {
        Layout { builds: d.builds.clone(), sealed: sealed_dir(&d.builds), results: d.results.clone() }
    }
    /// `sealed/<tag>/<n>`, where root keeps what step `n` of `tag` ran and left.
    pub fn step(&self, tag: &str, n: usize) -> PathBuf {
        self.sealed.join(tag).join(n.to_string())
    }
}

/// `sealed/`, beside `builds/`.
pub fn sealed_dir(builds: &Path) -> PathBuf {
    builds.with_file_name("sealed")
}

/// Who owns what. Under root: the users and groups from `/etc/passwd` and `/etc/group`. In
/// tests: no owner changes, and the current user is "root".
#[derive(Debug, Clone)]
pub struct Ids {
    /// The uid root-made things must have (0 under root; the current user in tests).
    pub me: u32,
    pub chown: Option<Owners>,
}

#[derive(Debug, Clone, Copy)]
pub struct Owners {
    pub gshank: (u32, u32),
    pub fetch: (u32, u32),
    pub build: (u32, u32),
    pub work_gid: u32,
}

impl Ids {
    pub fn test() -> Self {
        // SAFETY: geteuid has no preconditions.
        Ids { me: unsafe { libc::geteuid() }, chown: None }
    }
    /// The build host's, read as root from its own files.
    pub fn system() -> Result<Self> {
        let passwd = std::fs::read_to_string("/etc/passwd").context("/etc/passwd")?;
        let group = std::fs::read_to_string("/etc/group").context("/etc/group")?;
        let user = |n: &str| -> Result<(u32, u32)> {
            passwd
                .lines()
                .find_map(|l| {
                    let f: Vec<&str> = l.split(':').collect();
                    (f.len() >= 4 && f[0] == n).then(|| Some((f[2].parse().ok()?, f[3].parse().ok()?))).flatten()
                })
                .with_context(|| format!("no user {n}"))
        };
        let gid = |n: &str| -> Result<u32> {
            group
                .lines()
                .find_map(|l| {
                    let f: Vec<&str> = l.split(':').collect();
                    (f.len() >= 3 && f[0] == n).then(|| f[2].parse().ok()).flatten()
                })
                .with_context(|| format!("no group {n}"))
        };
        Ok(Ids { me: 0, chown: Some(Owners { gshank: user("gshank")?, fetch: user("gshank-fetch")?, build: user("gshank-build")?, work_gid: gid("gshank-work")? }) })
    }
    fn job_user(&self, who: Who) -> Option<(u32, u32)> {
        self.chown.map(|o| if who == Who::Fetch { o.fetch } else { o.build })
    }
}

/// What root saw of an operation's folders at the end of its last step.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Seen {
    pub builds: Option<Node>,
    pub work: Option<Node>,
    pub export: Option<Node>,
    pub out: Option<Node>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Node {
    pub dev: u64,
    pub ino: u64,
    pub uid: u32,
}

impl Node {
    fn of(st: &libc::stat) -> Self {
        Node { dev: st.st_dev, ino: st.st_ino, uid: st.st_uid }
    }
}

// --- Small wrappers over the *at calls: every path is one plain name, opened without links.

fn cstr(name: &str) -> Result<CString> {
    if name.is_empty() || name.contains('/') || name == "." || name == ".." {
        bail!("{name:?} is not one plain name");
    }
    Ok(CString::new(name)?)
}

fn last_err(what: &str) -> anyhow::Error {
    anyhow::Error::new(std::io::Error::last_os_error()).context(what.to_string())
}

pub(crate) fn open_path(p: &Path, flags: i32) -> Result<OwnedFd> {
    use std::os::unix::ffi::OsStrExt;
    let c = CString::new(p.as_os_str().as_bytes())?;
    // SAFETY: a NUL-terminated path; the fd is owned from here.
    let fd = unsafe { libc::open(c.as_ptr(), flags | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(last_err(&format!("cannot open {}", p.display())));
    }
    // SAFETY: fd is a fresh, open descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn openat(dir: RawFd, name: &str, flags: i32, mode: u32) -> std::io::Result<OwnedFd> {
    let c = CString::new(name).map_err(std::io::Error::other)?;
    // SAFETY: dir is open, name NUL-terminated; the fd is owned from here.
    let fd = unsafe { libc::openat(dir, c.as_ptr(), flags | libc::O_NOFOLLOW | libc::O_CLOEXEC, mode as libc::c_uint) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: fd is a fresh, open descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

pub(crate) fn open_dir_at(dir: RawFd, name: &str) -> Result<OwnedFd> {
    cstr(name)?;
    openat(dir, name, libc::O_RDONLY | libc::O_DIRECTORY, 0).with_context(|| format!("cannot open folder {name}"))
}

pub(crate) fn fstat(fd: RawFd) -> Result<libc::stat> {
    // SAFETY: an all-zero stat is valid; fstat fills it.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: fd is open; st is valid memory.
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return Err(last_err("fstat"));
    }
    Ok(st)
}

/// The entry `name` in `dir`, not following a link; `None` if there is none.
pub(crate) fn lstat_at(dir: RawFd, name: &str) -> Result<Option<libc::stat>> {
    let c = cstr(name)?;
    // SAFETY: as fstat.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: dir is open, c is NUL-terminated.
    if unsafe { libc::fstatat(dir, c.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
        let e = std::io::Error::last_os_error();
        if e.kind() == std::io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(anyhow::Error::new(e).context(format!("cannot look at {name}")));
    }
    Ok(Some(st))
}

fn is_dir(st: &libc::stat) -> bool {
    st.st_mode & libc::S_IFMT == libc::S_IFDIR
}
pub(crate) fn is_file(st: &libc::stat) -> bool {
    st.st_mode & libc::S_IFMT == libc::S_IFREG
}

fn fchown(fd: RawFd, owner: Option<(u32, u32)>) -> Result<()> {
    if let Some((u, g)) = owner {
        // SAFETY: fd is open.
        if unsafe { libc::fchown(fd, u, g) } != 0 {
            return Err(last_err("fchown"));
        }
    }
    Ok(())
}

fn fchmod(fd: RawFd, mode: u32) -> Result<()> {
    // SAFETY: fd is open.
    if unsafe { libc::fchmod(fd, mode as libc::mode_t) } != 0 {
        return Err(last_err("fchmod"));
    }
    Ok(())
}

/// The names in the folder `dir` (not `.` or `..`), at most `max`.
pub(crate) fn names(dir: RawFd, max: usize) -> Result<Vec<String>> {
    // A second descriptor for readdir, which closedir closes.
    // SAFETY: dup of an open fd.
    let dup = unsafe { libc::fcntl(dir, libc::F_DUPFD_CLOEXEC, 0) };
    if dup < 0 {
        return Err(last_err("dup"));
    }
    // SAFETY: dup is an open folder descriptor, owned by the DIR from here.
    let d = unsafe { libc::fdopendir(dup) };
    if d.is_null() {
        // SAFETY: dup is still ours on failure.
        unsafe { libc::close(dup) };
        return Err(last_err("fdopendir"));
    }
    // From the start, whatever the shared offset was.
    // SAFETY: d is a valid DIR.
    unsafe { libc::rewinddir(d) };
    let mut out = Vec::new();
    let r = loop {
        // SAFETY: d is valid; errno is cleared to tell the end from an error.
        unsafe { *libc::__errno_location() = 0 };
        // SAFETY: d is valid.
        let e = unsafe { libc::readdir(d) };
        if e.is_null() {
            let errno = std::io::Error::last_os_error();
            break if errno.raw_os_error() == Some(0) { Ok(()) } else { Err(anyhow::Error::new(errno).context("readdir")) };
        }
        // SAFETY: readdir's entry has a NUL-terminated name.
        let n = unsafe { CStr::from_ptr((*e).d_name.as_ptr()) };
        let b = n.to_bytes();
        if b == b"." || b == b".." {
            continue;
        }
        match std::str::from_utf8(b) {
            Ok(s) => out.push(s.to_string()),
            Err(_) => break Err(anyhow::anyhow!("a name that isn't UTF-8: {}", String::from_utf8_lossy(b))),
        }
        if out.len() > max {
            break Err(anyhow::anyhow!("more than {max} entries"));
        }
    };
    // SAFETY: d is valid and closed once.
    unsafe { libc::closedir(d) };
    r.map(|()| out)
}

pub(crate) fn read_capped(fd: &OwnedFd, max: u64) -> Result<Vec<u8>> {
    let mut f = std::fs::File::from(fd.try_clone()?);
    let mut b = Vec::new();
    (&mut f).take(max + 1).read_to_end(&mut b)?;
    if b.len() as u64 > max {
        bail!("over {max} bytes");
    }
    Ok(b)
}

/// A new file `name` in `dir` (refused if it exists), with `bytes`, mode `mode`, owned `owner`.
pub(crate) fn write_new(dir: RawFd, name: &str, bytes: &[u8], mode: u32, owner: Option<(u32, u32)>) -> Result<()> {
    cstr(name)?;
    let fd = openat(dir, name, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL, 0o600).with_context(|| format!("cannot make {name}"))?;
    fchown(fd.as_raw_fd(), owner)?;
    fchmod(fd.as_raw_fd(), mode)?;
    let mut f = std::fs::File::from(fd);
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

fn mkdir_at(dir: RawFd, name: &str, mode: u32) -> std::io::Result<()> {
    let c = CString::new(name).map_err(std::io::Error::other)?;
    // SAFETY: dir is open, c NUL-terminated.
    if unsafe { libc::mkdirat(dir, c.as_ptr(), mode as libc::mode_t) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

pub(crate) fn unlink_at(dir: RawFd, name: &str, flags: i32) -> std::io::Result<()> {
    let c = CString::new(name).map_err(std::io::Error::other)?;
    // SAFETY: dir is open, c NUL-terminated.
    if unsafe { libc::unlinkat(dir, c.as_ptr(), flags) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

// --- The two commands.

pub(crate) fn plain_tag(tag: &str) -> Result<()> {
    if tag.is_empty() || tag.len() > 128 || !tag.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        bail!("tag {tag:?} is not a plain name");
    }
    Ok(())
}

/// How many verdict lines `results/<tag>` holds: the place of the step starting or stopping now.
fn place(l: &Layout, tag: &str) -> Result<usize> {
    let p = l.results.join(tag);
    match open_path(&p, libc::O_RDONLY | libc::O_NONBLOCK) {
        Ok(fd) => {
            let st = fstat(fd.as_raw_fd())?;
            if !is_file(&st) {
                bail!("{} is not a plain file", p.display());
            }
            Ok(read_capped(&fd, 64 << 20)?.iter().filter(|&&b| b == b'\n').count())
        }
        Err(e) if e.downcast_ref::<std::io::Error>().is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) => Ok(0),
        Err(e) => Err(e),
    }
}

/// `sealed/` itself: root's, made if missing.
fn sealed_root(l: &Layout, ids: &Ids) -> Result<OwnedFd> {
    match std::fs::create_dir(&l.sealed) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(anyhow::Error::new(e).context(format!("cannot make {}", l.sealed.display()))),
    }
    let fd = open_path(&l.sealed, libc::O_RDONLY | libc::O_DIRECTORY)?;
    let st = fstat(fd.as_raw_fd())?;
    if st.st_uid != ids.me {
        bail!("{} isn't root's", l.sealed.display());
    }
    fchown(fd.as_raw_fd(), ids.chown.map(|o| (ids.me, o.gshank.1)))?;
    fchmod(fd.as_raw_fd(), 0o750)?;
    Ok(fd)
}

/// `sealed/<tag>`: made on the operation's first step, root's on every later one.
fn sealed_tag(l: &Layout, ids: &Ids, tag: &str, first: bool) -> Result<OwnedFd> {
    let top = sealed_root(l, ids)?;
    if first {
        match mkdir_at(top.as_raw_fd(), tag, 0o700) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => bail!("sealed/{tag} is there before the operation's first step"),
            Err(e) => return Err(anyhow::Error::new(e).context(format!("cannot make sealed/{tag}"))),
        }
    }
    let fd = open_dir_at(top.as_raw_fd(), tag)?;
    let st = fstat(fd.as_raw_fd())?;
    if st.st_uid != ids.me {
        bail!("sealed/{tag} isn't root's");
    }
    if first {
        fchown(fd.as_raw_fd(), ids.chown.map(|o| (ids.me, o.gshank.1)))?;
        fchmod(fd.as_raw_fd(), 0o750)?;
    }
    Ok(fd)
}

fn read_seen(tag_dir: RawFd) -> Result<Seen> {
    match openat(tag_dir, "seen.json", libc::O_RDONLY | libc::O_NONBLOCK, 0) {
        Ok(fd) => Ok(serde_json::from_slice(&read_capped(&fd, 64 * 1024)?).context("seen.json")?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Seen::default()),
        Err(e) => Err(anyhow::Error::new(e).context("seen.json")),
    }
}

fn write_seen(tag_dir: RawFd, seen: &Seen, ids: &Ids) -> Result<()> {
    let _ = unlink_at(tag_dir, "seen.json.new", 0);
    write_new(tag_dir, "seen.json.new", &serde_json::to_vec(seen)?, 0o640, ids.chown.map(|o| (ids.me, o.gshank.1)))?;
    let (a, b) = (CString::new("seen.json.new")?, CString::new("seen.json")?);
    // SAFETY: both NUL-terminated, in the open folder tag_dir.
    if unsafe { libc::renameat(tag_dir, a.as_ptr(), tag_dir, b.as_ptr()) } != 0 {
        return Err(last_err("renaming seen.json"));
    }
    Ok(())
}

/// The entry `name` in `dir` is what root saw (`Some`), or still absent (`None`).
fn check_node(dir: RawFd, name: &str, want: Option<Node>, what: &str) -> Result<()> {
    let got = lstat_at(dir, name)?;
    match (want, got) {
        (None, None) => Ok(()),
        (Some(w), Some(st)) if is_dir(&st) && Node::of(&st) == w => Ok(()),
        (None, Some(_)) => bail!("{what} appeared between steps"),
        (Some(_), None) => bail!("{what} went away between steps"),
        (Some(_), Some(_)) => bail!("{what} is not the folder root saw at the end of the last step"),
    }
}

/// The operation's folder, opened and checked against what root saw.
fn open_builds(l: &Layout, tag: &str, seen: &Seen) -> Result<OwnedFd> {
    let fd = open_path(&l.builds.join(tag), libc::O_RDONLY | libc::O_DIRECTORY)?;
    let st = fstat(fd.as_raw_fd())?;
    if let Some(w) = seen.builds
        && Node::of(&st) != w
    {
        bail!("builds/{tag} is not the folder root saw at the end of the last step");
    }
    Ok(fd)
}

/// `sealed/<tag>/closed`: a step's seal failed, or two units of the tag overlapped; no later
/// step of the operation starts.
const CLOSED: &str = "closed";
/// `sealed/<tag>/<n>/ended`: root ended step `n` and made its folders safe; step `n+1` needs it.
const ENDED: &str = "ended";

/// Root's lock on `sealed/`, held for a whole start or stop.
pub(crate) fn lock(l: &Layout, ids: &Ids) -> Result<OwnedFd> {
    let fd = sealed_root(l, ids)?;
    // SAFETY: fd is open.
    if unsafe { libc::flock(fd.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(last_err("locking sealed/"));
    }
    Ok(fd)
}

/// The runner's check (`gshank-server job <dir>`, as the job's user): `dir` is the `job/` root
/// took for this run (root's, 1770, this user's group), and its `job.json` is root's. The unit
/// sets up its paths again for each command, so this is checked where the job runs.
pub fn check_job_dir(dir: &Path) -> Result<()> {
    let d = open_path(dir, libc::O_RDONLY | libc::O_DIRECTORY)?;
    let st = fstat(d.as_raw_fd())?;
    // SAFETY: getegid has no preconditions.
    let gid = unsafe { libc::getegid() };
    if st.st_uid != 0 || st.st_gid != gid || st.st_mode & 0o7777 != 0o1770 {
        bail!("{} isn't the job folder root took for this step", dir.display());
    }
    let j = lstat_at(d.as_raw_fd(), "job.json")?.context("no job.json")?;
    if !is_file(&j) || j.st_uid != 0 || j.st_nlink != 1 {
        bail!("{}/job.json isn't root's", dir.display());
    }
    Ok(())
}

/// Root's start of a step (`ExecStartPre=+`). An error fails the start: the job doesn't run.
/// `invocation` is the unit's `$INVOCATION_ID`: only the stop of the same run ends this step.
pub fn start(l: &Layout, ids: &Ids, tag: &str, who: Who, invocation: &str) -> Result<()> {
    plain_tag(tag)?;
    plain_invocation(invocation)?;
    // One seal at a time: a step's place and its line can't interleave with another unit's.
    let _lock = lock(l, ids)?;
    let n = place(l, tag)?;
    let first = n == 0;
    let tag_dir = sealed_tag(l, ids, tag, first)?;
    let t = tag_dir.as_raw_fd();
    if lstat_at(t, CLOSED)?.is_some() {
        bail!("{tag} is closed: an earlier step's seal failed");
    }
    let seen = read_seen(t)?;
    if !first && seen.builds.is_none() {
        bail!("step {n} of {tag}, but root saw no earlier one end");
    }
    if !first {
        let prev = open_dir_at(t, &(n - 1).to_string()).with_context(|| format!("step {} of {tag} has no folder", n - 1))?;
        if lstat_at(prev.as_raw_fd(), ENDED)?.is_none() {
            bail!("step {} of {tag} didn't end cleanly", n - 1);
        }
    }
    // Root's folder for this step first, with the run it belongs to: from here only the stop of
    // the same run ends it (two units of one tag at once close the operation).
    mkdir_at(t, &n.to_string(), 0o700).with_context(|| format!("cannot make sealed/{tag}/{n}"))?;
    let step = open_dir_at(t, &n.to_string())?;
    let st = step.as_raw_fd();
    write_new(st, "invocation", invocation.as_bytes(), 0o640, ids.chown.map(|o| (ids.me, o.gshank.1)))?;
    fchown(st, ids.chown.map(|o| (ids.me, o.gshank.1)))?;
    fchmod(st, 0o750)?;
    let builds = open_builds(l, tag, &seen)?;
    let b = builds.as_raw_fd();
    // builds/<tag>: the server makes it, root takes it on the first step (root, group gshank,
    // 1775): the server still makes each step's job/ in it, but no longer renames what root
    // owns there (job/ while it runs, work/), as it could in a folder of its own.
    if first {
        let bst = fstat(b)?;
        if let Some(o) = ids.chown
            && bst.st_uid != o.gshank.0
        {
            bail!("builds/{tag} isn't the server's fresh folder");
        }
        fchown(b, ids.chown.map(|o| (ids.me, o.gshank.1)))?;
        // No ACL of the server's (a default one would reach work/ and all made in it).
        strip(b, true)?;
        fchmod(b, 0o1775)?;
        // builds/ is root's and sticky: from here the name can't move. Until the take it could.
        let now = std::fs::symlink_metadata(l.builds.join(tag)).context("builds/<tag>")?;
        {
            use std::os::unix::fs::MetadataExt;
            if (now.dev(), now.ino()) != (fstat(b)?.st_dev, fstat(b)?.st_ino) || !now.is_dir() {
                bail!("builds/{tag} was swapped while root took it");
            }
        }
    } else if fstat(b)?.st_uid != ids.me {
        bail!("builds/{tag} isn't root's");
    }
    // work/: root's, made here on the first step, and again after a step left it empty.
    if seen.work.is_none() {
        if lstat_at(b, "work")?.is_some() {
            bail!("builds/{tag}/work is there before root made it");
        }
        mkdir_at(b, "work", 0o700).context("cannot make work")?;
        let w = open_dir_at(b, "work")?;
        fchown(w.as_raw_fd(), ids.chown.map(|o| (ids.me, o.work_gid)))?;
        strip(w.as_raw_fd(), true)?;
        fchmod(w.as_raw_fd(), 0o1770)?;
        // The server reads what the steps left (the exported source, the build's output) but
        // is in none of the job users' groups: an ACL lets it in, never to write.
        if let Some(o) = ids.chown {
            read_only_for(w.as_raw_fd(), o.gshank.0).context("work/'s ACL for the server")?;
        }
    } else {
        check_node(b, "work", seen.work, "work/")?;
    }
    let work = open_dir_at(b, "work")?;
    if fstat(work.as_raw_fd())?.st_uid != ids.me {
        bail!("work/ isn't root's");
    }
    check_node(work.as_raw_fd(), "export", seen.export, "work/export")?;
    check_node(work.as_raw_fd(), "out", seen.out, "work/out")?;
    // job/: the server's fresh folder. Root takes it (root alone, 0700) before anything else,
    // then checks the name still leads to it: the server could rename its own folder until then.
    let job = open_dir_at(b, "job")?;
    let jst = fstat(job.as_raw_fd())?;
    if let Some(o) = ids.chown
        && jst.st_uid != o.gshank.0
    {
        bail!("job/ isn't the server's fresh folder");
    }
    fchown(job.as_raw_fd(), ids.chown.map(|_| (ids.me, 0)))?;
    // No ACL of the server's: one would come alive again with the job's 1770.
    strip(job.as_raw_fd(), true)?;
    fchmod(job.as_raw_fd(), 0o700)?;
    let taken = Node::of(&fstat(job.as_raw_fd())?);
    match lstat_at(b, "job")? {
        Some(now) if Node::of(&now) == taken => {}
        _ => bail!("job/ was swapped while root took it"),
    }
    // What stop gives back: this folder, by inode, never another root folder.
    write_new(st, "job-folder.json", &serde_json::to_vec(&taken)?, 0o640, ids.chown.map(|o| (ids.me, o.gshank.1)))?;
    let inside = names(job.as_raw_fd(), 8)?;
    if inside != ["job.json"] {
        bail!("job/ holds {inside:?}, not only job.json");
    }
    let spec = openat(job.as_raw_fd(), "job.json", libc::O_RDONLY | libc::O_NONBLOCK, 0).context("job.json")?;
    if !is_file(&fstat(spec.as_raw_fd())?) {
        bail!("job.json is not a plain file");
    }
    let bytes = read_capped(&spec, MAX_JOB_JSON).context("job.json")?;
    drop(spec);
    let parsed: Job = serde_json::from_slice(&bytes).context("job.json")?;
    if parsed.who != who {
        bail!("job.json is a {:?} job, and this unit runs {who:?} jobs", parsed.who);
    }
    // The server's file goes; root's takes its name. A handle on the old one changes nothing.
    unlink_at(job.as_raw_fd(), "job.json", 0).context("removing the server's job.json")?;
    write_new(job.as_raw_fd(), "job.json", &bytes, 0o644, ids.chown.map(|_| (ids.me, 0)))?;
    // Only now the job's user may write in it.
    fchown(job.as_raw_fd(), ids.job_user(who).map(|(_, g)| (ids.me, g)))?;
    fchmod(job.as_raw_fd(), 0o1770)?;
    // The copy root keeps, last: its being there says this start finished.
    write_new(st, "job.json", &bytes, 0o640, ids.chown.map(|o| (ids.me, o.gshank.1)))?;
    if first {
        let w = Node::of(&fstat(work.as_raw_fd())?);
        write_seen(t, &Seen { builds: Some(Node::of(&fstat(b)?)), work: Some(w), export: None, out: None }, ids)?;
    } else if seen.work.is_none() {
        write_seen(t, &Seen { work: Some(Node::of(&fstat(work.as_raw_fd())?)), ..seen }, ids)?;
    }
    Ok(())
}

/// `$INVOCATION_ID`: 32 hex digits.
fn plain_invocation(s: &str) -> Result<()> {
    if s.len() != 32 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("invocation {s:?} is not 32 hex digits");
    }
    Ok(())
}

/// Root's end of a step (the last `ExecStopPost=+`): the copies, the folders made safe and
/// recorded, `job/` given back to the server, and the verdict line, written last and always.
/// `status` and `result` are systemd's `$EXIT_STATUS` and `$SERVICE_RESULT`. Returns the line.
pub fn stop(l: &Layout, ids: &Ids, tag: &str, who: Who, invocation: &str, status: &str, result: &str) -> Result<String> {
    plain_tag(tag)?;
    let _lock = lock(l, ids)?;
    let sealed = plain_invocation(invocation).and_then(|()| stop_inner(l, ids, tag, who, invocation));
    let line = match &sealed {
        Ok(()) => format!("{status} {result}"),
        Err(_) => {
            // No later step of the operation starts: what this one left wasn't made safe.
            if let Ok(t) = sealed_tag(l, ids, tag, false) {
                let _ = write_new(t.as_raw_fd(), CLOSED, b"", 0o640, ids.chown.map(|o| (ids.me, o.gshank.1)));
            }
            SEAL_FAILED.to_string()
        }
    };
    append_line(l, ids, tag, &line)?;
    sealed.map(|()| line)
}

fn stop_inner(l: &Layout, ids: &Ids, tag: &str, who: Who, invocation: &str) -> Result<()> {
    let _ = who;
    let n = place(l, tag)?;
    let tag_dir = sealed_tag(l, ids, tag, false)?;
    let t = tag_dir.as_raw_fd();
    // Step n is this run's, or nothing is touched: another unit of the tag ending while this
    // one runs (or one whose start was refused) ends no step but its own.
    let step = open_dir_at(t, &n.to_string()).with_context(|| format!("step {n}'s start didn't get far"))?;
    let ran = openat(step.as_raw_fd(), "invocation", libc::O_RDONLY | libc::O_NONBLOCK, 0).context("step's invocation")?;
    if read_capped(&ran, 64)? != invocation.as_bytes() {
        bail!("step {n} of {tag} is another run's");
    }
    let seen = read_seen(t)?;
    // Not the folder root saw: nothing in it is touched, and the step fails.
    let builds = open_builds(l, tag, &seen)?;
    let b = builds.as_raw_fd();
    let job = open_dir_at(b, "job")?;
    // Only the folder root took at the start is copied from and given back: by inode, so no
    // other root folder is ever given to the server.
    let taken: Node = match openat(step.as_raw_fd(), "job-folder.json", libc::O_RDONLY | libc::O_NONBLOCK, 0) {
        Ok(fd) => serde_json::from_slice(&read_capped(&fd, 4096)?).context("job-folder.json")?,
        Err(e) => return Err(anyhow::Error::new(e).context(format!("step {n}'s start didn't take job/"))),
    };
    if Node::of(&fstat(job.as_raw_fd())?) != taken {
        bail!("job/ isn't the folder root took at the start");
    }
    let sealed = (|| -> Result<()> {
        if lstat_at(step.as_raw_fd(), "job.json")?.is_none() {
            bail!("step {n}'s start didn't finish");
        }
        check_node(b, "work", seen.work, "work/")?;
        let work = open_dir_at(b, "work")?;
        let copied = copy_out(job.as_raw_fd(), step.as_raw_fd(), ids);
        // export/ and out/: made safe and recorded, whatever the copy did.
        let w = work.as_raw_fd();
        let mut export = None;
        let mut out = None;
        let mut walked = 0usize;
        for (name, owner, slot) in [("export", Who::Fetch, &mut export), ("out", Who::Build, &mut out)] {
            if let Some(st) = lstat_at(w, name)? {
                if !is_dir(&st) {
                    bail!("work/{name} is not a folder");
                }
                if let Some((u, _)) = ids.job_user(owner)
                    && st.st_uid != u
                {
                    bail!("work/{name} isn't {owner:?}'s");
                }
                let fd = open_dir_at(w, name)?;
                let owner_uid = ids.job_user(owner).map(|(u, _)| u);
                close_writes(fd.as_raw_fd(), owner_uid, &mut walked, 0).with_context(|| format!("work/{name}"))?;
                *slot = Some(Node::of(&fstat(fd.as_raw_fd())?));
            }
        }
        // Empty TMPDIRs go, and then an empty work/ (root makes a new one if a step follows), so
        // a done operation leaves the server an empty builds/<tag> to remove.
        for t in ["tmp-fetch", "tmp-build"] {
            let _ = unlink_at(w, t, libc::AT_REMOVEDIR);
        }
        let work_now = if export.is_none() && out.is_none() && unlink_at(b, "work", libc::AT_REMOVEDIR).is_ok() { None } else { Some(Node::of(&fstat(w)?)) };
        write_seen(t, &Seen { builds: Some(Node::of(&fstat(b)?)), work: work_now, export, out }, ids)?;
        copied
    })();
    // job/ back to the server, so it moves it to steps/ as before, whatever the seal said.
    let back = give_back(job.as_raw_fd(), ids);
    sealed.and(back)?;
    write_new(step.as_raw_fd(), ENDED, b"", 0o640, ids.chown.map(|o| (ids.me, o.gshank.1)))
}

/// Every plain file in `job/` into root's `step/`; a link, special file or folder fails it.
fn copy_out(job: RawFd, step: RawFd, ids: &Ids) -> Result<()> {
    let mut total = 0u64;
    let list = names(job, MAX_FILES)?;
    for name in &list {
        if name == "job.json" {
            continue;
        }
        if !name.bytes().all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c)) || name.len() > 128 || name.starts_with('.') {
            bail!("job/ has an entry with a name root doesn't copy: {name:?}");
        }
        let st = lstat_at(job, name)?.with_context(|| format!("{name} went away"))?;
        if !is_file(&st) {
            bail!("job/{name} is not a plain file");
        }
        let fd = openat(job, name, libc::O_RDONLY | libc::O_NONBLOCK, 0).with_context(|| format!("job/{name}"))?;
        let fst = fstat(fd.as_raw_fd())?;
        if !is_file(&fst) {
            bail!("job/{name} is not a plain file");
        }
        // A second name elsewhere (work/out, say): root copies only what is the job folder's own.
        if fst.st_nlink != 1 {
            bail!("job/{name} has another name too");
        }
        let into = openat(step, name, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL, 0o600).with_context(|| format!("sealed copy of {name}"))?;
        fchown(into.as_raw_fd(), ids.chown.map(|o| (ids.me, o.gshank.1)))?;
        fchmod(into.as_raw_fd(), 0o640)?;
        let mut src = std::fs::File::from(fd).take(MAX_COPY + 1);
        let mut dst = std::fs::File::from(into);
        let n = std::io::copy(&mut src, &mut dst).with_context(|| format!("copying job/{name}"))?;
        if n > MAX_COPY {
            bail!("job/{name} is over {MAX_COPY} bytes");
        }
        total += n;
        if total > MAX_COPY_TOTAL {
            bail!("the step left over {MAX_COPY_TOTAL} bytes");
        }
        dst.sync_all()?;
    }
    Ok(())
}

/// Group and other write, set-id bits and ACLs off everything in the folder `dir`, itself
/// included, never following a link. Only root and the job's users act here, and none of the
/// job's processes is left, so nothing changes under the walk.
fn close_writes(dir: RawFd, owner: Option<u32>, walked: &mut usize, depth: usize) -> Result<()> {
    if depth > 256 {
        bail!("folders too deep");
    }
    strip(dir, true)?;
    for name in names(dir, MAX_ENTRIES)? {
        *walked += 1;
        if *walked > MAX_ENTRIES {
            bail!("more than {MAX_ENTRIES} entries");
        }
        let Some(st) = lstat_at(dir, &name)? else { continue };
        // Only the job's user makes anything here: anything else's fails the step.
        if let Some(u) = owner
            && st.st_uid != u
        {
            bail!("{name} isn't the job user's");
        }
        if is_dir(&st) {
            let fd = open_dir_at(dir, &name)?;
            close_writes(fd.as_raw_fd(), owner, walked, depth + 1).with_context(|| name.clone())?;
        } else if is_file(&st) {
            let fd = openat(dir, &name, libc::O_RDONLY | libc::O_NONBLOCK, 0).with_context(|| name.clone())?;
            if is_file(&fstat(fd.as_raw_fd())?) {
                strip(fd.as_raw_fd(), false)?;
            }
        } else if st.st_mode & libc::S_IFMT != libc::S_IFLNK {
            // A FIFO or socket: root doesn't vouch for one.
            bail!("{name} is neither a file, a folder nor a link");
        }
    }
    Ok(())
}

/// The folder's access ACL: its owner and group as they are (rwx), `uid` read and traverse, no
/// one else. The kernel's xattr form: version 2, then (tag, perm, id) by tag, then id.
fn read_only_for(fd: RawFd, uid: u32) -> Result<()> {
    const UNDEFINED: u32 = u32::MAX;
    let entries: [(u16, u16, u32); 5] = [(0x01, 7, UNDEFINED), (0x02, 5, uid), (0x04, 7, UNDEFINED), (0x10, 7, UNDEFINED), (0x20, 0, UNDEFINED)];
    let mut v = 2u32.to_le_bytes().to_vec();
    for (tag, perm, id) in entries {
        v.extend_from_slice(&tag.to_le_bytes());
        v.extend_from_slice(&perm.to_le_bytes());
        v.extend_from_slice(&id.to_le_bytes());
    }
    // SAFETY: fd is open; the name is NUL-terminated; v is v.len() bytes.
    if unsafe { libc::fsetxattr(fd, c"system.posix_acl_access".as_ptr(), v.as_ptr().cast(), v.len(), 0) } != 0 {
        return Err(last_err("fsetxattr"));
    }
    if fstat(fd)?.st_mode & 0o7777 != 0o1770 {
        bail!("the mode changed with the ACL");
    }
    Ok(())
}

fn strip(fd: RawFd, dir: bool) -> Result<()> {
    let st = fstat(fd)?;
    let mode = st.st_mode & 0o7777;
    let keep = mode & !(0o022 | 0o6000);
    if keep != mode {
        fchmod(fd, keep)?;
    }
    for a in [c"system.posix_acl_access", c"system.posix_acl_default"] {
        if !dir && a == c"system.posix_acl_default" {
            continue;
        }
        // SAFETY: fd is open, a is NUL-terminated.
        if unsafe { libc::fremovexattr(fd, a.as_ptr()) } != 0 {
            let e = std::io::Error::last_os_error();
            if !matches!(e.raw_os_error(), Some(libc::ENODATA) | Some(libc::EOPNOTSUPP)) {
                return Err(anyhow::Error::new(e).context("removing an ACL"));
            }
        }
    }
    Ok(())
}

/// `job/` and everything in it to the server (gshank), never following a link. A file with a
/// second name (one elsewhere, as in work/out) loses its name here instead: giving it back
/// would give the server that file.
fn give_back(job: RawFd, ids: &Ids) -> Result<()> {
    fn walk(dir: RawFd, to: Option<(u32, u32)>, depth: usize) -> Result<()> {
        if depth > 64 {
            bail!("folders too deep");
        }
        for name in names(dir, 100_000)? {
            let c = cstr(&name)?;
            let Some(st) = lstat_at(dir, &name)? else { continue };
            if is_dir(&st) {
                let fd = open_dir_at(dir, &name)?;
                walk(fd.as_raw_fd(), to, depth + 1)?;
            } else if st.st_nlink != 1 {
                unlink_at(dir, &name, 0).with_context(|| format!("removing {name}, a second name"))?;
                continue;
            }
            let Some((u, g)) = to else { continue };
            // SAFETY: dir is open, c NUL-terminated; a link is changed itself, never its target.
            if unsafe { libc::fchownat(dir, c.as_ptr(), u, g, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
                return Err(last_err(&format!("giving {name} back")));
            }
        }
        Ok(())
    }
    let to = ids.chown.map(|o| o.gshank);
    walk(job, to, 0)?;
    fchown(job, to)?;
    fchmod(job, 0o700)
}

fn append_line(l: &Layout, ids: &Ids, tag: &str, line: &str) -> Result<()> {
    let p = l.results.join(tag);
    let fd = open_path(&p, libc::O_WRONLY | libc::O_APPEND | libc::O_CREAT | libc::O_NONBLOCK).with_context(|| format!("{}", p.display()))?;
    let st = fstat(fd.as_raw_fd())?;
    if !is_file(&st) || st.st_uid != ids.me {
        bail!("{} isn't root's plain file", p.display());
    }
    fchown(fd.as_raw_fd(), ids.chown.map(|o| (ids.me, o.gshank.1)))?;
    fchmod(fd.as_raw_fd(), 0o640)?;
    let mut f = std::fs::File::from(fd);
    f.write_all(format!("{line}\n").as_bytes())?;
    Ok(())
}

/// `gshank-server seal start|stop fetch|build <tag>`, as root from a job unit.
pub fn main(args: &[String]) -> Result<std::process::ExitCode> {
    let usage = "usage: gshank-server seal start|stop fetch|build <tag> | seal sign <tag> | seal keygen|keyid <path>";
    if matches!(args.first().map(String::as_str), Some("sign" | "keygen" | "keyid")) {
        return crate::line::main(args);
    }
    let [verb, who, tag] = args else { bail!("{usage}") };
    let who = match who.as_str() {
        "fetch" => Who::Fetch,
        "build" => Who::Build,
        _ => bail!("{usage}"),
    };
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        bail!("seal runs as root, from a job unit");
    }
    let (l, ids) = (Layout::host(), Ids::system()?);
    match verb.as_str() {
        "start" => {
            start(&l, &ids, tag, who, &std::env::var("INVOCATION_ID").unwrap_or_default())?;
            Ok(std::process::ExitCode::SUCCESS)
        }
        "stop" => {
            let env = |k: &str| std::env::var(k).unwrap_or_default();
            match stop(&l, &ids, tag, who, &env("INVOCATION_ID"), &env("EXIT_STATUS"), &env("SERVICE_RESULT")) {
                Ok(_) => Ok(std::process::ExitCode::SUCCESS),
                Err(e) => {
                    eprintln!("gshank seal: {e:#}");
                    Ok(std::process::ExitCode::FAILURE)
                }
            }
        }
        _ => bail!("{usage}"),
    }
}

#[cfg(test)]
mod tests;
