//! Snapshot and restore of an env's state files (deploy-model §3, step 5 and rollback).
//!
//! Runs as root in the helper while the env's units are stopped. The state paths come from
//! the root-owned `envs.toml`, but the folders holding them belong to the app, whose code
//! has run since the last deploy. So nothing here follows a path the app could have
//! changed:
//! - every folder is opened one step at a time without following links, and all work
//!   happens relative to the opened folder, which must be the app's own and writable by
//!   no one else;
//! - a state file must be a plain file owned by the app's uid with exactly one link, so a
//!   planted symlink or hard link to `/etc/shadow` is refused, never copied;
//! - snapshots live in a root-owned folder on the same filesystem, so restore is a rename;
//! - restore checks each copy's hash, gives it its recorded owner and mode, and only then
//!   renames it into place. The files it replaces are set aside as `<name>.failed`.
//!
//! Each state file travels with its sidecars: SQLite's and DuckDB's write-ahead files.
//!
//! **The caller must:** hold the env's lock; make sure no process has the state files open
//! (units stopped is not enough: stragglers, cron jobs and unlisted timers count), both
//! before a snapshot and before a restore; and lock the env when restore fails part way
//! ([`Refused`] says so), because a half-restored database must be looked at by a person.
//! A state path must not be opened as a device or socket: the app can't create those, and
//! this module refuses anything but a plain file after opening it without blocking.

use std::ffi::CString;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::Refused;

/// Files that belong with a state file `x`: `x` itself, then its write-ahead files.
pub const SIDECARS: &[&str] = &["", "-wal", "-shm", "-journal", ".wal"];

/// Whose state this is: every state file and its folder must be owned by `uid`. `gid` is
/// the app's primary group, given back to a restored file unless its recorded group is the
/// same one, or the group of the file it replaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Owner {
    pub uid: u32,
    pub gid: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileRecord {
    /// The state path (from `envs.toml`) this file belongs to.
    pub state: PathBuf,
    /// The file's name in that path's folder: the state file's own name plus a sidecar suffix.
    pub name: String,
    /// The copy's name in the snapshot folder.
    pub copy: String,
    pub size: u64,
    /// Permission bits only (no setuid, setgid or sticky).
    pub mode: u32,
    pub gid: u32,
    pub blake3: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub taken: i64,
    pub owner_uid: u32,
    /// The state paths the snapshot covered, in `envs.toml`'s order then.
    pub state: Vec<PathBuf>,
    pub files: Vec<FileRecord>,
}

const CURRENT: &str = "current";
const OLD: &str = "old";
const RECORD: &str = "record.json";
/// Left in the snapshot folder while a restore is changing the app's files. If it is still
/// there, a restore was interrupted: nothing more happens until a person has looked.
const RESTORING: &str = "restoring";
/// Room kept free beyond the copies themselves.
const SPARE_BYTES: u64 = 256 << 20;

fn errno(what: &str) -> Refused {
    Refused(format!("{what}: {}", std::io::Error::last_os_error()))
}

fn c(name: &str) -> Result<CString, Refused> {
    CString::new(name).map_err(|_| Refused(format!("{name:?} has a NUL byte")))
}

/// The parts of an absolute, plain path: no `.`, `..`, empty or repeated separators.
fn parts(p: &Path) -> Result<Vec<String>, Refused> {
    let s = p.to_str().ok_or_else(|| Refused(format!("{} is not UTF-8", p.display())))?;
    if !s.starts_with('/') || s.len() < 2 || s.ends_with('/') || s.contains("//") {
        return Err(Refused(format!("{s:?} is not a plain absolute path")));
    }
    let mut out = vec![];
    for comp in p.components().skip(1) {
        match comp {
            Component::Normal(n) => out.push(n.to_str().unwrap_or_default().to_string()),
            _ => return Err(Refused(format!("{s:?} is not a plain absolute path"))),
        }
    }
    if out.join("/") != s[1..] {
        return Err(Refused(format!("{s:?} is not a plain absolute path")));
    }
    Ok(out)
}

fn openat(dir: libc::c_int, name: &str, flags: libc::c_int, mode: libc::mode_t) -> Result<OwnedFd, std::io::Error> {
    let n = CString::new(name).map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    // SAFETY: n is NUL-terminated and outlives the call; the result is a new fd we own.
    let fd = unsafe { libc::openat(dir, n.as_ptr(), flags | libc::O_CLOEXEC | libc::O_NOFOLLOW, mode as libc::c_uint) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: fd is a fresh, valid descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn fstat(fd: &OwnedFd) -> Result<libc::stat, Refused> {
    // SAFETY: an all-zero stat is a valid value to be overwritten.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: fd is open and st is writable.
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
        return Err(errno("fstat"));
    }
    Ok(st)
}

/// Open the folder at `p`, one component at a time from `/`, never following a link.
pub fn open_dir(p: &Path) -> Result<OwnedFd, Refused> {
    let mut fd = openat(libc::AT_FDCWD, "/", libc::O_RDONLY | libc::O_DIRECTORY, 0).map_err(|e| Refused(format!("/: {e}")))?;
    for part in parts(p)? {
        fd = openat(fd.as_raw_fd(), &part, libc::O_RDONLY | libc::O_DIRECTORY, 0).map_err(|e| Refused(format!("{}: {part}: {e} (a link, or not a folder?)", p.display())))?;
    }
    Ok(fd)
}

/// Open the folder holding the app's state: it must be the app's own, writable by no one else.
fn open_app_dir(p: &Path, uid: u32) -> Result<OwnedFd, Refused> {
    let fd = open_dir(p)?;
    let st = fstat(&fd)?;
    if st.st_uid != uid || st.st_mode & 0o022 != 0 {
        return Err(Refused(format!("{} must be owned by the app's uid {uid} and writable by no one else", p.display())));
    }
    Ok(fd)
}

/// The folder and file name of a state path.
fn split(p: &Path) -> Result<(PathBuf, String), Refused> {
    let ps = parts(p)?;
    let (name, dir) = ps.split_last().ok_or_else(|| Refused(format!("{} has no file name", p.display())))?;
    Ok((PathBuf::from(format!("/{}", dir.join("/"))), name.clone()))
}

/// The state paths, checked: plain, distinct, and no one another's sidecar.
fn check_state(state: &[PathBuf]) -> Result<Vec<(PathBuf, String)>, Refused> {
    let mut out: Vec<(PathBuf, String)> = vec![];
    for p in state {
        let (d, base) = split(p)?;
        // Room for the longest name this module makes from it: `<i>-<base>-journal.failed`.
        if base.len() > 200 {
            return Err(Refused(format!("{}: the file name is too long", p.display())));
        }
        let names = |b: &str| -> Vec<String> { SIDECARS.iter().flat_map(|s| [format!("{b}{s}"), format!("{b}{s}.failed")]).collect() };
        for (od, ob) in &out {
            if od == &d && names(ob).iter().any(|n| names(&base).contains(n)) {
                return Err(Refused(format!("state paths {}/{ob} and {} overlap", od.display(), p.display())));
            }
        }
        out.push((d, base));
    }
    Ok(out)
}

/// Open `name` in `dir` for reading if it is a plain file owned by `uid` with one link.
/// `Ok(None)` if it doesn't exist.
fn open_state_file(dir: &OwnedFd, name: &str, uid: u32, shown: &str) -> Result<Option<(OwnedFd, libc::stat)>, Refused> {
    let fd = match openat(dir.as_raw_fd(), name, libc::O_RDONLY | libc::O_NONBLOCK, 0) {
        Ok(fd) => fd,
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => return Ok(None),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => return Err(Refused(format!("{shown} is a symlink"))),
        Err(e) => return Err(Refused(format!("{shown}: {e}"))),
    };
    let st = fstat(&fd)?;
    if st.st_mode & libc::S_IFMT != libc::S_IFREG {
        return Err(Refused(format!("{shown} is not a plain file")));
    }
    if st.st_uid != uid {
        return Err(Refused(format!("{shown} is owned by uid {}, not the app's uid {uid}", st.st_uid)));
    }
    if st.st_nlink != 1 {
        return Err(Refused(format!("{shown} has {} hard links", st.st_nlink)));
    }
    Ok(Some((fd, st)))
}

fn create_in(dir: &OwnedFd, name: &str) -> Result<std::fs::File, Refused> {
    let fd = openat(dir.as_raw_fd(), name, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL, 0o600).map_err(|e| Refused(format!("cannot create {name}: {e}")))?;
    Ok(std::fs::File::from(fd))
}

fn exists_in(dir: &OwnedFd, name: &str) -> bool {
    let Ok(n) = c(name) else { return false };
    // SAFETY: an all-zero stat is a valid value to be overwritten; n is NUL-terminated.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: dir is open, st writable.
    unsafe { libc::fstatat(dir.as_raw_fd(), n.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) == 0 }
}

/// `(mode, inode, gid)` of `name` in `dir`, not following a link; `None` if it doesn't exist.
fn stat_in(dir: &OwnedFd, name: &str) -> Option<(u32, u64, u32)> {
    let n = c(name).ok()?;
    // SAFETY: an all-zero stat is a valid value to be overwritten; n is NUL-terminated.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: dir is open, st writable.
    (unsafe { libc::fstatat(dir.as_raw_fd(), n.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } == 0).then_some((st.st_mode, st.st_ino, st.st_gid))
}

fn ino_in(dir: &OwnedFd, name: &str) -> Option<u64> {
    stat_in(dir, name).map(|s| s.1)
}

fn mkdir_in(dir: &OwnedFd, name: &str) -> Result<OwnedFd, Refused> {
    let n = c(name)?;
    // SAFETY: n is NUL-terminated; dir is an open folder.
    if unsafe { libc::mkdirat(dir.as_raw_fd(), n.as_ptr(), 0o700) } != 0 {
        return Err(errno(&format!("mkdir {name}")));
    }
    openat(dir.as_raw_fd(), name, libc::O_RDONLY | libc::O_DIRECTORY, 0).map_err(|e| Refused(format!("{name}: {e}")))
}

fn rename_in(from_dir: &OwnedFd, from: &str, to_dir: &OwnedFd, to: &str) -> Result<(), Refused> {
    let (f, t) = (c(from)?, c(to)?);
    // SAFETY: both names are NUL-terminated and both fds are open folders.
    if unsafe { libc::renameat(from_dir.as_raw_fd(), f.as_ptr(), to_dir.as_raw_fd(), t.as_ptr()) } != 0 {
        return Err(errno(&format!("rename {from} to {to}")));
    }
    Ok(())
}

fn fsync(fd: &OwnedFd, what: &str) -> Result<(), Refused> {
    // SAFETY: fd is open.
    if unsafe { libc::fsync(fd.as_raw_fd()) } != 0 {
        return Err(errno(&format!("fsync {what}")));
    }
    Ok(())
}

/// Remove `snap_dir/name`, a folder this module made in root's own snapshot folder, which
/// no one else can write, so its contents can be listed by path.
fn remove_snapshot_folder(snap_dir: &Path, name: &str) -> Result<(), Refused> {
    let p = snap_dir.join(name);
    match std::fs::symlink_metadata(&p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(Refused(format!("{}: {e}", p.display()))),
        Ok(m) if !m.is_dir() => Err(Refused(format!("{} is not a folder", p.display()))),
        Ok(_) => std::fs::remove_dir_all(&p).map_err(|e| Refused(format!("remove {}: {e}", p.display()))),
    }
}

/// Open the snapshot folder, checking it and every folder above it is root's own: owned
/// by uid 0 and writable by no one else. Only then is it safe to list and remove things
/// in it by path, since no one else can swap any part of that path.
fn open_root_dir(p: &Path) -> Result<OwnedFd, Refused> {
    let root_only = |fd: &OwnedFd, shown: &str| -> Result<(), Refused> {
        let st = fstat(fd)?;
        if st.st_uid != 0 || st.st_mode & 0o022 != 0 {
            return Err(Refused(format!("{shown} must be owned by root and writable only by root (it holds {}'s snapshots)", p.display())));
        }
        Ok(())
    };
    let mut fd = openat(libc::AT_FDCWD, "/", libc::O_RDONLY | libc::O_DIRECTORY, 0).map_err(|e| Refused(format!("/: {e}")))?;
    root_only(&fd, "/")?;
    let mut shown = String::new();
    for part in parts(p)? {
        shown = format!("{shown}/{part}");
        fd = openat(fd.as_raw_fd(), &part, libc::O_RDONLY | libc::O_DIRECTORY, 0).map_err(|e| Refused(format!("{shown}: {e} (a link, or not a folder?)")))?;
        root_only(&fd, &shown)?;
    }
    Ok(fd)
}

/// Refuse if a restore was interrupted, and tidy what an interrupted snapshot left.
fn recover(snap: &OwnedFd, snap_dir: &Path) -> Result<(), Refused> {
    if let Ok(cur) = openat(snap.as_raw_fd(), CURRENT, libc::O_RDONLY | libc::O_DIRECTORY, 0)
        && exists_in(&cur, RESTORING)
    {
        return Err(Refused(format!(
            "a restore into this env was interrupted ({}/{CURRENT}/{RESTORING} is still there): the state may be half restored; look before deploying again",
            snap_dir.display()
        )));
    }
    // A snapshot interrupted between its two renames leaves `old` and no `current`.
    if !exists_in(snap, CURRENT) && exists_in(snap, OLD) {
        rename_in(snap, OLD, snap, CURRENT)?;
    }
    for e in std::fs::read_dir(snap_dir).map_err(|e| Refused(format!("{}: {e}", snap_dir.display())))? {
        let n = e.map_err(|e| Refused(format!("{}: {e}", snap_dir.display())))?.file_name().to_string_lossy().into_owned();
        if n.starts_with("new-") || n == OLD {
            remove_snapshot_folder(snap_dir, &n)?;
        }
    }
    Ok(())
}

fn free_bytes(fd: &OwnedFd) -> Result<u64, Refused> {
    // SAFETY: an all-zero statvfs is a valid value to be overwritten.
    let mut v: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: fd is open, v writable.
    if unsafe { libc::fstatvfs(fd.as_raw_fd(), &mut v) } != 0 {
        return Err(errno("statvfs"));
    }
    Ok(v.f_bavail as u64 * v.f_frsize as u64)
}

/// Copy every state file and its sidecars into `snap_dir/current`, replacing the previous
/// snapshot only once the new one is complete. A state file that doesn't exist yet is
/// simply not in the snapshot (a first deploy), and restore then leaves that path empty.
pub fn snapshot(snap_dir: &Path, state: &[PathBuf], owner: Owner, now: i64) -> Result<Record, Refused> {
    snapshot_in(snap_dir, state, owner, now, true)
}

fn snapshot_in(snap_dir: &Path, state: &[PathBuf], owner: Owner, now: i64, root_only: bool) -> Result<Record, Refused> {
    if owner.uid == 0 {
        return Err(Refused("state owned by root is never snapshotted".into()));
    }
    let paths = check_state(state)?;
    let snap = if root_only { open_root_dir(snap_dir)? } else { open_dir(snap_dir)? };
    recover(&snap, snap_dir)?;
    let snap_dev = fstat(&snap)?.st_dev;

    // Open everything first: the sizes decide whether there is room.
    let mut sources = vec![];
    let mut dirs = vec![];
    for (i, (dir_path, base)) in paths.iter().enumerate() {
        let dir = open_app_dir(dir_path, owner.uid)?;
        if fstat(&dir)?.st_dev != snap_dev {
            return Err(Refused(format!("{} is not on the same filesystem as {}", state[i].display(), snap_dir.display())));
        }
        let mut found = vec![];
        for suffix in SIDECARS {
            let name = format!("{base}{suffix}");
            let shown = format!("{}/{name}", dir_path.display());
            if let Some((fd, st)) = open_state_file(&dir, &name, owner.uid, &shown)? {
                found.push((name, shown, fd, st));
            }
        }
        if !found.is_empty() && found[0].0 != *base {
            return Err(Refused(format!("{} has sidecar files but no {base}", dir_path.display())));
        }
        sources.extend(found.into_iter().map(|(n, s, fd, st)| (i, n, s, fd, st)));
        dirs.push(dir);
    }
    let need: u64 = sources.iter().map(|s| s.4.st_size as u64).sum::<u64>() + SPARE_BYTES;
    let free = free_bytes(&snap)?;
    if free < need {
        return Err(Refused(format!("not enough room for the snapshot: it needs {} MB and {} MB are free", need >> 20, free >> 20)));
    }

    let tmp_name = format!("new-{now}-{}", std::process::id());
    let tmp = mkdir_in(&snap, &tmp_name)?;
    let result = (|| {
        let mut files = vec![];
        for (i, name, shown, fd, st) in &sources {
            let mut out = create_in(&tmp, &format!("{i}-{name}"))?;
            let mut hasher = blake3::Hasher::new();
            // Exactly the size seen at open: a file that keeps growing can't fill the disk.
            let mut r = std::fs::File::from(fd.try_clone().map_err(|e| Refused(format!("{shown}: {e}")))?).take(st.st_size as u64);
            let mut buf = vec![0u8; 1 << 20];
            let mut size = 0u64;
            loop {
                let n = r.read(&mut buf).map_err(|e| Refused(format!("read {shown}: {e}")))?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                out.write_all(&buf[..n]).map_err(|e| Refused(format!("write the copy of {shown}: {e}")))?;
                size += n as u64;
            }
            if size != st.st_size as u64 {
                return Err(Refused(format!("{shown} shrank while it was copied (is something still using it?)")));
            }
            out.sync_all().map_err(|e| Refused(format!("sync the copy of {shown}: {e}")))?;
            files.push(FileRecord {
                state: state[*i].clone(),
                name: name.clone(),
                copy: format!("{i}-{name}"),
                size,
                mode: st.st_mode & 0o777,
                gid: st.st_gid,
                blake3: hasher.finalize().to_hex().to_string(),
            });
        }
        // Nothing may have written to any file while the set was copied, or the copies don't
        // belong together (a database and its WAL from different moments).
        for (_, _, shown, fd, st) in &sources {
            let now_st = fstat(fd)?;
            if (now_st.st_size, now_st.st_mtime, now_st.st_mtime_nsec, now_st.st_ctime, now_st.st_ctime_nsec)
                != (st.st_size, st.st_mtime, st.st_mtime_nsec, st.st_ctime, st.st_ctime_nsec)
            {
                return Err(Refused(format!("{shown} changed while the snapshot was taken (is something still using it?)")));
            }
        }
        // Nor may a sidecar have appeared or been replaced since the scan.
        for (i, (dir_path, base)) in paths.iter().enumerate() {
            for suffix in SIDECARS {
                let name = format!("{base}{suffix}");
                let had = sources.iter().find(|s| s.0 == i && s.1 == name).map(|s| s.4.st_ino);
                if ino_in(&dirs[i], &name) != had {
                    return Err(Refused(format!("{}/{name} appeared or was replaced while the snapshot was taken (is something still using it?)", dir_path.display())));
                }
            }
        }
        let rec = Record { taken: now, owner_uid: owner.uid, state: state.to_vec(), files };
        let mut f = create_in(&tmp, RECORD)?;
        f.write_all(&serde_json::to_vec_pretty(&rec).expect("a record serializes")).and_then(|()| f.sync_all()).map_err(|e| Refused(format!("write {RECORD}: {e}")))?;
        fsync(&tmp, &tmp_name)?;
        // Swap it in: the old snapshot goes only once the new one is whole.
        if exists_in(&snap, CURRENT) {
            rename_in(&snap, CURRENT, &snap, OLD)?;
        }
        rename_in(&snap, &tmp_name, &snap, CURRENT)?;
        fsync(&snap, &snap_dir.display().to_string())?;
        // The new snapshot is in place; a leftover `old` is tidied by the next call.
        let _ = remove_snapshot_folder(snap_dir, OLD);
        Ok(rec)
    })();
    if result.is_err() {
        let _ = remove_snapshot_folder(snap_dir, &tmp_name);
    }
    result
}

/// Put the snapshot back: for each state path, set its current file and sidecars aside as
/// `<name>.failed` (replacing an earlier set-aside), then rename the snapshot's copies into
/// place with their recorded group and mode, owned by the app. Every copy is checked
/// before anything changes. A restore that fails part way stops where it is and leaves the
/// `restoring` marker: the caller must lock the env for a person to look. A restore uses
/// the snapshot up (its copies are moved into place), so there is no second attempt.
///
/// `taken` is the snapshot this deploy took ([`Record::taken`]): restoring any other one is
/// refused, so a deploy never rolls back to an older generation without knowing.
pub fn restore(snap_dir: &Path, state: &[PathBuf], owner: Owner, taken: i64) -> Result<(), Refused> {
    restore_in(snap_dir, state, owner, taken, true)
}

fn restore_in(snap_dir: &Path, state: &[PathBuf], owner: Owner, taken: i64, root_only: bool) -> Result<(), Refused> {
    if owner.uid == 0 {
        return Err(Refused("state is never restored to root".into()));
    }
    let paths = check_state(state)?;
    let snap = if root_only { open_root_dir(snap_dir)? } else { open_dir(snap_dir)? };
    recover(&snap, snap_dir)?;
    let cur = openat(snap.as_raw_fd(), CURRENT, libc::O_RDONLY | libc::O_DIRECTORY, 0).map_err(|e| Refused(format!("no snapshot in {}: {e}", snap_dir.display())))?;
    let mut text = String::new();
    std::fs::File::from(openat(cur.as_raw_fd(), RECORD, libc::O_RDONLY, 0).map_err(|e| Refused(format!("{RECORD}: {e}")))?)
        .take(1 << 20)
        .read_to_string(&mut text)
        .map_err(|e| Refused(format!("{RECORD}: {e}")))?;
    let rec: Record = serde_json::from_str(&text).map_err(|e| Refused(format!("{RECORD}: {e}")))?;
    if rec.owner_uid != owner.uid {
        return Err(Refused(format!("the snapshot was taken for uid {}, not {} (did a dynamic user's uid change?)", rec.owner_uid, owner.uid)));
    }
    if rec.taken != taken {
        return Err(Refused(format!("the snapshot in {} was taken at {}, not by this deploy ({taken})", snap_dir.display(), rec.taken)));
    }
    if rec.state != state {
        return Err(Refused("the snapshot covered a different list of state paths than envs.toml has now".into()));
    }

    // Check everything before changing anything.
    let mut dirs = vec![];
    for (d, _) in &paths {
        dirs.push(open_app_dir(d, owner.uid)?);
    }
    let cur_dev = fstat(&cur)?.st_dev;
    let mut seen = std::collections::HashSet::new();
    let mut copies = vec![];
    for f in &rec.files {
        let i = state.iter().position(|p| *p == f.state).ok_or_else(|| Refused(format!("the snapshot holds a file for {}, which envs.toml no longer lists", f.state.display())))?;
        let base = &paths[i].1;
        if !SIDECARS.iter().any(|s| f.name == format!("{base}{s}")) {
            return Err(Refused(format!("the snapshot holds {:?}, which isn't {base} or one of its sidecars", f.name)));
        }
        if !seen.insert((i, f.name.clone())) {
            return Err(Refused(format!("the snapshot lists {:?} twice", f.name)));
        }
        if f.mode & !0o777 != 0 {
            return Err(Refused(format!("the snapshot's {:?} has a mode beyond permission bits", f.name)));
        }
        if !rec.files.iter().any(|g| g.state == f.state && g.name == *base) {
            return Err(Refused(format!("the snapshot has {:?} without {base}", f.name)));
        }
        if fstat(&dirs[i])?.st_dev != cur_dev {
            return Err(Refused(format!("{} is not on the same filesystem as the snapshot", f.state.display())));
        }
        let copy_name = f.copy.clone();
        if copy_name.contains('/') || copy_name.starts_with('.') || copy_name == RECORD || copy_name == RESTORING {
            return Err(Refused(format!("the snapshot names an odd copy {copy_name:?}")));
        }
        let fd = openat(cur.as_raw_fd(), &copy_name, libc::O_RDONLY, 0).map_err(|e| Refused(format!("snapshot copy {copy_name}: {e}")))?;
        let st = fstat(&fd)?;
        if st.st_mode & libc::S_IFMT != libc::S_IFREG || st.st_size as u64 != f.size {
            return Err(Refused(format!("snapshot copy {copy_name} is not the file that was recorded")));
        }
        let mut h = blake3::Hasher::new();
        h.update_reader(std::fs::File::from(fd.try_clone().map_err(|e| Refused(format!("{copy_name}: {e}")))?)).map_err(|e| Refused(format!("read {copy_name}: {e}")))?;
        if h.finalize().to_hex().as_str() != f.blake3 {
            return Err(Refused(format!("snapshot copy {copy_name} doesn't match its recorded hash")));
        }
        copies.push((i, f, copy_name, fd));
    }
    // Nothing in the way of the renames: a folder where a file is set aside, or at its
    // `.failed` name, would stop the restore half way.
    for (i, (d, base)) in paths.iter().enumerate() {
        for suffix in SIDECARS {
            for name in [format!("{base}{suffix}"), format!("{base}{suffix}.failed")] {
                if stat_in(&dirs[i], &name).is_some_and(|s| s.0 & libc::S_IFMT == libc::S_IFDIR) {
                    return Err(Refused(format!("{}/{name} is a folder; move it away before rolling back", d.display())));
                }
            }
        }
    }
    // Owner, group and mode while the copies are still in root's own folder. The recorded
    // group comes back only if it is the app's own or the replaced file's; a group the app
    // has since left gets the app's primary group instead.
    for (i, f, copy_name, fd) in &copies {
        let live_gid = stat_in(&dirs[*i], &f.name).map(|s| s.2);
        let gid = if f.gid == owner.gid || Some(f.gid) == live_gid { f.gid } else { owner.gid };
        // SAFETY: fd is open; fchown/fchmod act on that inode only.
        if unsafe { libc::fchown(fd.as_raw_fd(), owner.uid, gid) } != 0 {
            return Err(errno(&format!("chown {copy_name}")));
        }
        // SAFETY: as above.
        if unsafe { libc::fchmod(fd.as_raw_fd(), f.mode as libc::mode_t) } != 0 {
            return Err(errno(&format!("chmod {copy_name}")));
        }
    }

    // From here on the app's files change. Mark it, so an interruption is never retried
    // blindly.
    create_in(&cur, RESTORING)?.sync_all().map_err(|e| Refused(format!("{RESTORING}: {e}")))?;
    fsync(&cur, CURRENT)?;
    let half = |e: Refused| Refused(format!("restore stopped part way: {}; lock the env and look at the state before deploying again", e.0));

    // Set aside what's there now. Renaming a name within the app's own folder can't touch
    // anything outside it, whatever the app has put there; the rename replaces an earlier
    // set-aside file.
    for (i, (d, base)) in paths.iter().enumerate() {
        for suffix in SIDECARS {
            let name = format!("{base}{suffix}");
            if !exists_in(&dirs[i], &name) {
                continue;
            }
            rename_in(&dirs[i], &name, &dirs[i], &format!("{name}.failed")).map_err(|e| half(Refused(format!("{}: {}", d.display(), e.0))))?;
        }
    }
    for (i, f, copy_name, _) in &copies {
        rename_in(&cur, copy_name, &dirs[*i], &f.name).map_err(half)?;
    }
    for d in &dirs {
        fsync(d, "state folder").map_err(half)?;
    }
    let n = c(RESTORING)?;
    // SAFETY: n is NUL-terminated; cur is open.
    if unsafe { libc::unlinkat(cur.as_raw_fd(), n.as_ptr(), 0) } != 0 {
        return Err(errno("the restore finished, but its marker could not be removed"));
    }
    let _ = fsync(&cur, CURRENT);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    // These tests run as an ordinary user, so "root's snapshot folder" and "the app's uid"
    // are both the test user here. `open_root_dir`'s owner check is tested on its own.

    fn me() -> Owner {
        // SAFETY: getuid/getgid can't fail.
        unsafe { Owner { uid: libc::getuid(), gid: libc::getgid() } }
    }

    struct World {
        _t: tempfile::TempDir,
        snap: PathBuf,
        data: PathBuf,
    }

    fn world() -> World {
        let t = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let snap = base.join("snap");
        let data = base.join("data");
        std::fs::create_dir(&snap).unwrap();
        std::fs::create_dir(&data).unwrap();
        std::fs::set_permissions(&snap, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o755)).unwrap();
        World { _t: t, snap, data }
    }

    /// snapshot/restore without the root-owner check on the snapshot folder.
    fn snap(w: &World, state: &[PathBuf]) -> Result<Record, Refused> {
        snapshot_in(&w.snap, state, me(), 1000, false)
    }
    fn rest(w: &World, state: &[PathBuf]) -> Result<(), Refused> {
        restore_in(&w.snap, state, me(), 1000, false)
    }

    #[test]
    fn a_database_and_its_sidecars_come_back() {
        let w = world();
        let db = w.data.join("shop.duckdb");
        std::fs::write(&db, b"v38 data").unwrap();
        std::fs::write(w.data.join("shop.duckdb.wal"), b"v38 wal").unwrap();
        std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o640)).unwrap();
        let r = snap(&w, std::slice::from_ref(&db)).unwrap();
        assert_eq!(r.files.len(), 2);
        // The new release migrates, writes a new WAL and a journal, then fails health.
        std::fs::write(&db, b"v39 data").unwrap();
        std::fs::write(w.data.join("shop.duckdb.wal"), b"v39 wal").unwrap();
        std::fs::write(w.data.join("shop.duckdb-journal"), b"v39 journal").unwrap();
        rest(&w, std::slice::from_ref(&db)).unwrap();
        assert_eq!(std::fs::read(&db).unwrap(), b"v38 data");
        assert_eq!(std::fs::read(w.data.join("shop.duckdb.wal")).unwrap(), b"v38 wal");
        assert!(!w.data.join("shop.duckdb-journal").exists(), "a sidecar the old release didn't have is set aside");
        assert_eq!(std::fs::read(w.data.join("shop.duckdb.failed")).unwrap(), b"v39 data");
        assert_eq!(std::fs::read(w.data.join("shop.duckdb-journal.failed")).unwrap(), b"v39 journal");
        assert_eq!(std::fs::metadata(&db).unwrap().mode() & 0o777, 0o640);
    }

    #[test]
    fn a_new_snapshot_replaces_the_old_only_when_whole() {
        let w = world();
        let db = w.data.join("x.db");
        std::fs::write(&db, b"one").unwrap();
        snap(&w, std::slice::from_ref(&db)).unwrap();
        // A second state path that is a link makes the next snapshot fail: the first stays.
        let link = w.data.join("y.db");
        std::os::unix::fs::symlink("/etc/hostname", &link).unwrap();
        std::fs::write(&db, b"two").unwrap();
        assert!(snap(&w, &[db.clone(), link]).is_err());
        assert_eq!(std::fs::read_dir(&w.snap).unwrap().count(), 1, "no half-made snapshot left");
        std::fs::write(&db, b"three").unwrap();
        rest(&w, std::slice::from_ref(&db)).unwrap();
        assert_eq!(std::fs::read(&db).unwrap(), b"one");
    }

    #[test]
    fn links_and_odd_files_are_never_copied() {
        let w = world();
        let db = w.data.join("x.db");
        // A symlink to a secret.
        std::os::unix::fs::symlink("/etc/hostname", &db).unwrap();
        assert!(snap(&w, std::slice::from_ref(&db)).unwrap_err().0.contains("symlink"));
        std::fs::remove_file(&db).unwrap();
        // A sidecar that is a link.
        std::fs::write(&db, b"x").unwrap();
        std::os::unix::fs::symlink("/etc/hostname", w.data.join("x.db-wal")).unwrap();
        assert!(snap(&w, std::slice::from_ref(&db)).unwrap_err().0.contains("symlink"));
        std::fs::remove_file(w.data.join("x.db-wal")).unwrap();
        // A hard link (protected_hardlinks stops this for other users' files, but not for root).
        std::fs::hard_link(&db, w.data.join("other")).unwrap();
        assert!(snap(&w, std::slice::from_ref(&db)).unwrap_err().0.contains("hard links"));
        std::fs::remove_file(w.data.join("other")).unwrap();
        // A FIFO never blocks the copy.
        std::fs::remove_file(&db).unwrap();
        let p = CString::new(db.to_str().unwrap()).unwrap();
        // SAFETY: p is NUL-terminated.
        assert_eq!(unsafe { libc::mkfifo(p.as_ptr(), 0o600) }, 0);
        assert!(snap(&w, std::slice::from_ref(&db)).unwrap_err().0.contains("not a plain file"));
        // A folder in the path that is a link.
        let real = w.data.join("real");
        std::fs::create_dir(&real).unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(real.join("x.db"), b"x").unwrap();
        std::os::unix::fs::symlink(&real, w.data.join("lnk")).unwrap();
        assert!(snap(&w, &[w.data.join("lnk/x.db")]).is_err());
    }

    #[test]
    fn the_copy_refuses_special_files_odd_names_and_lone_sidecars() {
        let w = world();
        // A socket never blocks the copy (it is opened without blocking) and is not a plain file.
        let sock = w.data.join("s.db");
        let _l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        // Opening a socket without blocking does not succeed as a plain read, so the
        // refusal comes from the open itself (or, where the open does work, the type check).
        let e = snap(&w, std::slice::from_ref(&sock)).unwrap_err().0;
        assert!(e.contains("s.db"), "the socket is refused, naming it: {e}");
        std::fs::remove_file(&sock).unwrap();
        // Sidecars without their base file don't snapshot.
        std::fs::write(w.data.join("x.db-wal"), b"wal").unwrap();
        assert!(snap(&w, std::slice::from_ref(&w.data.join("x.db"))).unwrap_err().0.contains("no x.db"));
        std::fs::remove_file(w.data.join("x.db-wal")).unwrap();
        // A name too long for the sidecar and set-aside names this module builds is refused.
        let long = w.data.join(format!("y{}.db", "a".repeat(200)));
        assert!(snap(&w, std::slice::from_ref(&long)).unwrap_err().0.contains("too long"));
    }

    #[test]
    fn every_sidecar_suffix_travels_and_restore_replaces_the_set_aside() {
        let w = world();
        let db = w.data.join("x.db");
        std::fs::write(&db, b"one").unwrap();
        std::fs::write(w.data.join("x.db-wal"), b"w1").unwrap();
        std::fs::write(w.data.join("x.db-shm"), b"s1").unwrap();
        std::fs::write(w.data.join("x.db-journal"), b"j1").unwrap();
        std::fs::write(w.data.join("x.db.wal"), b"q1").unwrap();
        let r = snap(&w, std::slice::from_ref(&db)).unwrap();
        assert_eq!(
            r.files.iter().map(|f| f.name.clone()).collect::<Vec<_>>(),
            vec!["x.db", "x.db-wal", "x.db-shm", "x.db-journal", "x.db.wal"].into_iter().map(String::from).collect::<Vec<_>>()
        );
        // The new release rewrites the base and one WAL, and an earlier set-aside is still there.
        std::fs::write(&db, b"two").unwrap();
        std::fs::write(w.data.join("x.db-wal"), b"w2").unwrap();
        std::fs::write(w.data.join("x.db-wal.failed"), b"earlier set-aside").unwrap();
        rest(&w, std::slice::from_ref(&db)).unwrap();
        for (n, v) in [("x.db", &b"one"[..]), ("x.db-wal", &b"w1"[..]), ("x.db-shm", &b"s1"[..]), ("x.db-journal", &b"j1"[..]), ("x.db.wal", &b"q1"[..])] {
            assert_eq!(std::fs::read(w.data.join(n)).unwrap(), v, "{n} came back");
        }
        assert_eq!(std::fs::read(w.data.join("x.db-wal.failed")).unwrap(), b"w2", "the earlier set-aside is replaced by what this restore replaced");
        assert_eq!(std::fs::read(w.data.join("x.db.failed")).unwrap(), b"two");
        assert_eq!(std::fs::read(w.data.join("x.db-shm.failed")).unwrap(), b"s1", "every file that was there is set aside, even one the snapshot replaced unchanged");
    }

    #[test]
    fn a_missing_state_folder_stops_the_restore_before_it_changes_anything() {
        let w = world();
        let db = w.data.join("x.db");
        std::fs::write(&db, b"old").unwrap();
        snap(&w, std::slice::from_ref(&db)).unwrap();
        std::fs::write(&db, b"new").unwrap();
        let dir = w.data.clone();
        std::fs::remove_dir_all(&dir).unwrap();
        let e = rest(&w, std::slice::from_ref(&db)).unwrap_err();
        assert!(e.0.contains("No such file or directory"), "{e:?}");
        assert!(!w.snap.join("current/restoring").exists(), "no marker: nothing changed");
        // The snapshot survives; once the folder is back, the same restore works.
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        rest(&w, std::slice::from_ref(&db)).unwrap();
        assert_eq!(std::fs::read(&db).unwrap(), b"old");
    }

    #[test]
    fn a_file_owned_by_someone_else_is_refused() {
        let w = world();
        let db = w.data.join("x.db");
        std::fs::write(&db, b"x").unwrap();
        let other = Owner { uid: me().uid + 1, gid: me().gid };
        assert!(snapshot_in(&w.snap, std::slice::from_ref(&db), other, 1, false).unwrap_err().0.contains("owned by"));
        assert!(snapshot_in(&w.snap, std::slice::from_ref(&db), Owner { uid: 0, gid: 0 }, 1, false).is_err(), "never root's state");
    }

    #[test]
    fn a_tampered_or_odd_snapshot_changes_nothing() {
        let w = world();
        let db = w.data.join("x.db");
        std::fs::write(&db, b"old").unwrap();
        std::fs::write(w.data.join("x.db-wal"), b"oldwal").unwrap();
        snap(&w, std::slice::from_ref(&db)).unwrap();
        std::fs::write(&db, b"new").unwrap();
        let rec_path = w.snap.join("current/record.json");
        let good: Record = serde_json::from_slice(&std::fs::read(&rec_path).unwrap()).unwrap();
        type Edit = fn(&mut Record);
        let cases: Vec<(&str, Edit)> = vec![
            ("hash", |r| r.files[0].blake3 = "0".repeat(64)),
            ("other file", |r| r.files[0].name = "passwd".into()),
            ("traversal", |r| r.files[0].name = "../x.db".into()),
            ("duplicate", |r| r.files.push(r.files[0].clone())),
            ("setuid", |r| r.files[0].mode = 0o4755),
            ("owner", |r| r.owner_uid += 1),
            ("no base", |r| r.files.retain(|f| f.name != "x.db")),
            ("unknown path", |r| r.files[0].state = PathBuf::from("/elsewhere/x.db")),
        ];
        for (what, edit) in cases {
            let mut r = good.clone();
            edit(&mut r);
            std::fs::write(&rec_path, serde_json::to_vec(&r).unwrap()).unwrap();
            assert!(rest(&w, std::slice::from_ref(&db)).is_err(), "{what}");
            assert_eq!(std::fs::read(&db).unwrap(), b"new", "{what}: nothing changed");
            assert!(!w.data.join("x.db.failed").exists(), "{what}: nothing set aside");
        }
        std::fs::write(&rec_path, serde_json::to_vec(&good).unwrap()).unwrap();
        rest(&w, std::slice::from_ref(&db)).unwrap();
        assert_eq!(std::fs::read(&db).unwrap(), b"old");
    }

    #[test]
    fn a_link_planted_where_restore_writes_is_set_aside_not_followed() {
        let w = world();
        let db = w.data.join("x.db");
        std::fs::write(&db, b"old").unwrap();
        snap(&w, std::slice::from_ref(&db)).unwrap();
        std::fs::remove_file(&db).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", &db).unwrap();
        let before = std::fs::read("/etc/passwd").unwrap();
        rest(&w, std::slice::from_ref(&db)).unwrap();
        assert_eq!(std::fs::read(&db).unwrap(), b"old");
        assert_eq!(std::fs::read_link(w.data.join("x.db.failed")).unwrap(), Path::new("/etc/passwd"), "the link was moved aside, not followed");
        assert_eq!(std::fs::read("/etc/passwd").unwrap(), before);
    }

    #[test]
    fn an_interrupted_restore_stops_everything_until_someone_looks() {
        let w = world();
        let db = w.data.join("x.db");
        std::fs::write(&db, b"old").unwrap();
        snap(&w, std::slice::from_ref(&db)).unwrap();
        std::fs::write(w.snap.join("current/restoring"), b"").unwrap();
        assert!(rest(&w, std::slice::from_ref(&db)).unwrap_err().0.contains("interrupted"));
        assert!(snap(&w, std::slice::from_ref(&db)).unwrap_err().0.contains("interrupted"));
    }

    #[test]
    fn a_crashed_snapshot_is_tidied_and_the_last_good_one_kept() {
        let w = world();
        let db = w.data.join("x.db");
        std::fs::write(&db, b"one").unwrap();
        snap(&w, std::slice::from_ref(&db)).unwrap();
        // A crash between the two renames: `old` but no `current`, and a half-made copy.
        std::fs::rename(w.snap.join("current"), w.snap.join("old")).unwrap();
        std::fs::create_dir(w.snap.join("new-5-1")).unwrap();
        std::fs::write(w.snap.join("new-5-1/0-x.db"), b"half").unwrap();
        std::fs::write(&db, b"two").unwrap();
        rest(&w, std::slice::from_ref(&db)).unwrap();
        assert_eq!(std::fs::read(&db).unwrap(), b"one");
        assert!(!w.snap.join("new-5-1").exists());
    }

    #[test]
    fn overlapping_state_paths_are_refused() {
        let w = world();
        for state in [vec![w.data.join("x.db"), w.data.join("x.db")], vec![w.data.join("x.db"), w.data.join("x.db-wal")]] {
            assert!(snap(&w, &state).unwrap_err().0.contains("overlap"), "{state:?}");
        }
    }

    #[test]
    fn group_and_mode_come_back_but_never_setuid() {
        let w = world();
        let db = w.data.join("x.db");
        std::fs::write(&db, b"x").unwrap();
        if crate::testenv::setuid_refused(&db, 0o4750) {
            return;
        }
        let r = snap(&w, std::slice::from_ref(&db)).unwrap();
        assert_eq!(r.files[0].mode, 0o750);
        rest(&w, std::slice::from_ref(&db)).unwrap();
        let m = std::fs::metadata(&db).unwrap();
        assert_eq!(m.mode() & 0o7777, 0o750);
        assert_eq!(m.gid(), r.files[0].gid);
    }

    #[test]
    fn a_first_deploy_has_nothing_to_restore() {
        let w = world();
        let db = w.data.join("x.db");
        let r = snap(&w, std::slice::from_ref(&db)).unwrap();
        assert!(r.files.is_empty());
        std::fs::write(&db, b"made by the failed release").unwrap();
        rest(&w, std::slice::from_ref(&db)).unwrap();
        assert!(!db.exists());
        assert!(w.data.join("x.db.failed").exists());
    }

    #[test]
    fn paths_must_be_plain() {
        for p in ["relative", "/a//b", "/a/./b", "/a/../b", "/a/b/", "/"] {
            assert!(parts(Path::new(p)).is_err(), "{p}");
        }
        assert_eq!(parts(Path::new("/a/b")).unwrap(), vec!["a", "b"]);
    }

    #[test]
    fn the_snapshot_folder_must_be_roots() {
        let w = world();
        // The test user isn't root, so this folder is refused, as any non-root one is.
        assert!(open_root_dir(&w.snap).unwrap_err().0.contains("owned by root"));
    }

    #[test]
    fn a_folder_in_the_way_is_refused_before_anything_changes() {
        let w = world();
        let db = w.data.join("x.db");
        std::fs::write(&db, b"old").unwrap();
        snap(&w, std::slice::from_ref(&db)).unwrap();
        std::fs::write(&db, b"new").unwrap();
        std::fs::create_dir(w.data.join("x.db-journal.failed")).unwrap();
        assert!(rest(&w, std::slice::from_ref(&db)).unwrap_err().0.contains("is a folder"));
        assert_eq!(std::fs::read(&db).unwrap(), b"new");
        assert!(!w.snap.join("current/restoring").exists(), "no marker: nothing changed");
    }

    #[test]
    fn only_this_deploys_snapshot_of_these_paths_is_restored() {
        let w = world();
        let db = w.data.join("x.db");
        let other = w.data.join("y.db");
        std::fs::write(&db, b"old").unwrap();
        snap(&w, std::slice::from_ref(&db)).unwrap();
        assert!(restore_in(&w.snap, std::slice::from_ref(&db), me(), 999, false).unwrap_err().0.contains("not by this deploy"));
        assert!(rest(&w, &[db.clone(), other]).unwrap_err().0.contains("different list"));
    }
}
