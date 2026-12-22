//! Small filesystem helpers: atomic JSON writes and Greenshank's local home.

use std::io::Write;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Serialize;
use serde::de::DeserializeOwned;

/// Where v0 keeps run records, worktrees and target dirs.
/// `GSHANK_HOME` overrides it (tests use a temp dir).
pub fn local_home() -> PathBuf {
    let p = std::env::var_os("GSHANK_HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/services/greenshank/local"));
    // Relative paths would resolve differently in git and in the background unit.
    if p.is_absolute() { p } else { std::env::current_dir().map(|d| d.join(&p)).unwrap_or(p) }
}

/// Write `value` as pretty JSON to `path` atomically: a temp file in the same
/// directory, flushed, then renamed over the target.
pub fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let dir = path.parent().context("path has no parent directory")?;
    let mut tmp = tempfile_in(dir)?;
    serde_json::to_writer_pretty(&mut tmp.1, value)?;
    tmp.1.write_all(b"\n")?;
    tmp.1.sync_all()?;
    std::fs::rename(&tmp.0, path).with_context(|| format!("cannot replace {}", path.display()))?;
    Ok(())
}

pub fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let text = std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    serde_json::from_str(&text).with_context(|| format!("{} is not valid JSON for this type", path.display()))
}

/// The openat2 resolve flags: the result must stay beneath the given folder, and no
/// symlink along the way may be followed. A step's folders belong to the step, so a name
/// there is untrusted input.
const RESOLVE_FLAGS: u64 = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_MAGICLINKS;

fn to_c(p: &std::ffi::OsStr) -> Result<std::ffi::CString> {
    std::ffi::CString::new(p.as_bytes()).with_context(|| format!("{} has a NUL byte", p.to_string_lossy()))
}

/// Open a folder by path for `read_beneath`/`remove_beneath`: it must be a directory, and
/// the last name is not a symlink.
pub fn open_base_dir(p: &Path) -> Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW).open(p).with_context(|| format!("cannot open the folder {}", p.display()))
}

/// Read `rel` from the open folder `dir`, without following any symlink or `..` out of it
/// (openat2 with RESOLVE_BENEATH). It must be a regular file at most `max` bytes: the
/// folder holds what a step that ran untrusted commands left behind, so a link or a pipe
/// under it must neither be read nor hang the check.
pub fn read_beneath(dir: &std::fs::File, rel: &Path, max: u64) -> Result<Vec<u8>> {
    use std::io::Read;
    let f = std::fs::File::from(openat2_beneath(dir, rel, libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOCTTY, false)?);
    let mut out = Vec::new();
    f.take(max + 1).read_to_end(&mut out).with_context(|| format!("cannot read {}", rel.display()))?;
    if out.len() as u64 > max {
        anyhow::bail!("{} is larger than {max} bytes", rel.display());
    }
    Ok(out)
}

/// Remove `rel` from the open folder `dir` without following any symlink or `..` out of
/// it: the parent is opened with openat2's RESOLVE_BENEATH, then `unlinkat` drops the last
/// name (a link itself, never what it points at). A path ending in `/`, `.` or `..` is
/// refused, as the kernel's unlink would: `Path` drops a trailing `.`, so `a/.` would
/// otherwise remove `a`.
pub fn remove_beneath(dir: &std::fs::File, rel: &Path) -> Result<()> {
    let raw = rel.as_os_str().as_bytes();
    if raw.ends_with(b"/") || raw == b"." || raw.ends_with(b"/.") {
        anyhow::bail!("{} does not end in a name", rel.display());
    }
    let name = to_c(rel.file_name().with_context(|| format!("{} has no final name", rel.display()))?)?;
    let parent = rel.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let fd = openat2_beneath(dir, parent, libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOCTTY, true)?;
    // SAFETY: `fd` is an open folder for the whole call and `name` is NUL-terminated.
    if unsafe { libc::unlinkat(fd.as_raw_fd(), name.as_ptr(), 0) } != 0 {
        return Err(std::io::Error::last_os_error()).with_context(|| format!("cannot remove {}", rel.display()));
    }
    Ok(())
}

/// `openat2` beneath `dir` with the fixed resolve flags. `want_dir` says what kind the
/// result must be (checked with fstat, since opening a pipe or directory succeeds).
fn openat2_beneath(dir: &std::fs::File, rel: &Path, flags: libc::c_int, want_dir: bool) -> Result<OwnedFd> {
    open_beneath_with(dir, rel, flags, want_dir, true)
}

/// `use_openat2` is false only in tests, to exercise the walk.
fn open_beneath_with(dir: &std::fs::File, rel: &Path, flags: libc::c_int, want_dir: bool, use_openat2: bool) -> Result<OwnedFd> {
    let p = to_c(rel.as_os_str())?;
    // SAFETY: open_how is plain data; all-zero is its documented empty value.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = flags as u64;
    how.resolve = RESOLVE_FLAGS;
    let fd = if use_openat2 {
        // SAFETY: the pointers are valid for the call and `size` is open_how's own size.
        unsafe { libc::syscall(libc::SYS_openat2, dir.as_fd().as_raw_fd(), p.as_ptr(), &how as *const libc::open_how, std::mem::size_of::<libc::open_how>()) }
    } else {
        -1
    };
    let fd = if fd >= 0 {
        // SAFETY: the kernel just returned this descriptor to us, and nothing else owns it.
        unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) }
    } else if !use_openat2 || std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOSYS) {
        // systemd's RestrictSUIDSGID= refuses openat2 outright (it can't see the flags), so
        // a hardened unit gets ENOSYS: walk one name at a time instead, following no link.
        walk_beneath(dir, rel, flags).with_context(|| format!("cannot open {} beneath the folder", rel.display()))?
    } else {
        return Err(std::io::Error::last_os_error()).with_context(|| format!("cannot open {} beneath the folder", rel.display()));
    };
    let f = std::fs::File::from(fd);
    let kind = f.metadata().context("cannot stat the opened file")?.file_type();
    if if want_dir { !kind.is_dir() } else { !kind.is_file() } {
        anyhow::bail!("{} is not {}", rel.display(), if want_dir { "a folder" } else { "a plain file" });
    }
    Ok(f.into())
}

/// openat2's RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS by hand. Each name is opened with
/// O_NOFOLLOW from the folder before it, every folder on the way with O_DIRECTORY (a link
/// there is ENOTDIR). `..` steps back to a folder already opened, never opening `..` itself,
/// and above the base is EXDEV, as openat2's; an absolute path is EXDEV too. A link on the
/// way fails with ENOTDIR where openat2 says ELOOP: callers must not match on the number.
fn walk_beneath(dir: &std::fs::File, rel: &Path, flags: libc::c_int) -> std::io::Result<OwnedFd> {
    use std::path::Component;
    let raw = rel.as_os_str().as_bytes();
    if raw.is_empty() {
        return Err(std::io::Error::from_raw_os_error(libc::ENOENT));
    }
    let open = |at: BorrowedFd, name: &std::ffi::OsStr, f: libc::c_int| -> std::io::Result<OwnedFd> {
        let c = std::ffi::CString::new(name.as_bytes()).map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
        // SAFETY: `at` is an open descriptor and `c` a valid C string for the call.
        let fd = unsafe { libc::openat(at.as_raw_fd(), c.as_ptr(), f | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: the kernel just returned this descriptor to us, and nothing else owns it.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    };
    let parts: Vec<Component> = rel.components().filter(|c| *c != Component::CurDir).collect();
    // `Path` drops a trailing `/` or `.`; openat2 would want a folder there.
    let want_dir = if raw.ends_with(b"/") || raw.ends_with(b"/.") { libc::O_DIRECTORY } else { 0 };
    // The last part is opened with the caller's flags, unless it is `..` (or there is none):
    // then the folder reached is opened as `.`.
    let (last, folders) = match parts.split_last() {
        Some((Component::Normal(n), rest)) => (Some(*n), rest),
        _ => (None, &parts[..]),
    };
    let mut stack: Vec<OwnedFd> = vec![];
    for part in folders {
        match part {
            Component::Normal(n) => {
                let at = stack.last().map_or(dir.as_fd(), |f| f.as_fd());
                let next = open(at, n, libc::O_PATH | libc::O_DIRECTORY)?;
                stack.push(next);
            }
            Component::ParentDir => {
                stack.pop().ok_or_else(|| std::io::Error::from_raw_os_error(libc::EXDEV))?;
            }
            _ => return Err(std::io::Error::from_raw_os_error(libc::EXDEV)),
        }
    }
    let at = stack.last().map_or(dir.as_fd(), |f| f.as_fd());
    open(at, last.unwrap_or(std::ffi::OsStr::new(".")), flags | want_dir)
}

fn tempfile_in(dir: &Path) -> Result<(PathBuf, std::fs::File)> {
    for attempt in 0..100u32 {
        let name = format!(".tmp-{}-{}-{attempt}", std::process::id(), crate::time::now_ms());
        let p = dir.join(name);
        match std::fs::OpenOptions::new().write(true).create_new(true).open(&p) {
            Ok(f) => return Ok((p, f)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e).with_context(|| format!("cannot create a temp file in {}", dir.display())),
        }
    }
    anyhow::bail!("cannot create a temp file in {}", dir.display())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn base(p: &Path) -> std::fs::File {
        open_base_dir(p).unwrap()
    }

    // In a unit that refuses openat2 both columns are the walk; the walk-only cases still hold.
    #[test]
    fn the_walk_without_openat2_refuses_what_openat2_refuses() {
        let t = tempfile::tempdir().unwrap();
        std::fs::write(t.path().join("secret"), "token").unwrap();
        let wt = t.path().join("wt");
        std::fs::create_dir_all(wt.join("a/b")).unwrap();
        std::fs::write(wt.join("a/b/f"), "ok").unwrap();
        symlink(t.path(), wt.join("up")).unwrap();
        symlink(t.path().join("secret"), wt.join("a/s")).unwrap();
        std::fs::create_dir(wt.join("d")).unwrap();
        let d = base(&wt);
        let rd = libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOCTTY;
        let both = |rel: &str, flags, dir| (open_beneath_with(&d, Path::new(rel), flags, dir, true).is_ok(), open_beneath_with(&d, Path::new(rel), flags, dir, false).is_ok());
        assert_eq!(both("a/b/f", rd, false), (true, true), "a plain file, two folders down");
        assert_eq!(both("./a/./b/f", rd, false), (true, true), "`.` steps");
        assert_eq!(both("a/s", rd, false), (false, false), "the last name a link");
        assert_eq!(both("up/secret", rd, false), (false, false), "a folder on the way a link");
        assert_eq!(both("../wt/a/b/f", rd, false), (false, false), "`..` out");
        assert_eq!(both("a/../a/b/f", rd, false), (true, true), "`..` that stays inside");
        assert_eq!(both("a/../..", libc::O_DIRECTORY | libc::O_CLOEXEC, true), (false, false), "`..` above the base");
        assert_eq!(both("a/s/..", libc::O_DIRECTORY | libc::O_CLOEXEC, true), (false, false), "`..` after a link");
        assert_eq!(both("a/b/f/", rd, false), (false, false), "a file with a trailing slash");
        assert_eq!(both("/etc/hostname", rd, false), (false, false), "absolute");
        assert_eq!(both("missing", rd, false), (false, false), "missing");
        assert_eq!(both("", rd, false), (false, false), "empty");
        assert_eq!(both("a/b", rd, false), (false, false), "a folder where a file is wanted");
        let dirf = libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOCTTY;
        assert_eq!(both(".", dirf, true), (true, true), "the folder itself");
        assert_eq!(both("a/b", dirf, true), (true, true), "a folder");
        let mut got = String::new();
        std::io::Read::read_to_string(&mut std::fs::File::from(open_beneath_with(&d, Path::new("a/b/f"), rd, false, false).unwrap()), &mut got).unwrap();
        assert_eq!(got, "ok");
    }

    #[test]
    fn atomic_write_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("x.json");
        write_json_atomic(&p, &vec![1, 2, 3]).unwrap();
        write_json_atomic(&p, &vec![4]).unwrap();
        let v: Vec<u32> = read_json(&p).unwrap();
        assert_eq!(v, vec![4]);
        let leftovers: Vec<_> = std::fs::read_dir(dir.path()).unwrap().filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().starts_with(".tmp-")).collect();
        assert!(leftovers.is_empty());
    }

    #[test]
    fn a_plain_file_reads_beneath() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("a")).unwrap();
        std::fs::write(d.path().join("a/b.txt"), b"hello").unwrap();
        let got = read_beneath(&base(d.path()), Path::new("a/b.txt"), 100).unwrap();
        assert_eq!(got, b"hello");
    }

    #[test]
    fn a_link_as_the_last_name_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let out = d.path().join("outside.txt");
        std::fs::write(&out, b"secret").unwrap();
        std::fs::create_dir_all(d.path().join("in")).unwrap();
        symlink(&out, d.path().join("in/link.txt")).unwrap();
        assert!(read_beneath(&base(d.path()), Path::new("in/link.txt"), 100).is_err());
        assert!(out.exists(), "the target of a link is untouched");
    }

    #[test]
    fn a_link_in_the_middle_is_refused() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("real")).unwrap();
        std::fs::write(d.path().join("real/f.txt"), b"data").unwrap();
        symlink(d.path().join("real"), d.path().join("mid")).unwrap();
        assert!(read_beneath(&base(d.path()), Path::new("mid/f.txt"), 100).is_err());
    }

    #[test]
    fn dotdot_cannot_climb_out() {
        let d = tempfile::tempdir().unwrap();
        let sib = d.path().join("sibling.txt");
        std::fs::write(&sib, b"up there").unwrap();
        std::fs::create_dir_all(d.path().join("in/deep")).unwrap();
        assert!(read_beneath(&base(&d.path().join("in")), Path::new("deep/../../sibling.txt"), 100).is_err());
        assert!(sib.exists());
    }

    #[test]
    fn an_absolute_path_is_refused() {
        let d = tempfile::tempdir().unwrap();
        assert!(read_beneath(&base(d.path()), Path::new("/etc/hostname"), 100).is_err());
    }

    #[test]
    fn a_folder_is_not_a_readable_file() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("sub")).unwrap();
        assert!(read_beneath(&base(d.path()), Path::new("sub"), 100).is_err());
    }

    #[test]
    fn a_named_pipe_is_refused_at_once() {
        let d = tempfile::tempdir().unwrap();
        let fifo = d.path().join("pipe");
        let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o644) }, 0, "mkfifo");
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(read_beneath(&base(d.path()), Path::new("pipe"), 100).is_err());
        });
        // Must answer within 2 s: an O_RDONLY open of a fifo without O_NONBLOCK would block.
        assert!(rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap_or(false), "the fifo must be refused, not block");
    }

    #[test]
    fn a_file_over_max_is_refused() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("big.bin"), vec![0u8; 1024]).unwrap();
        assert!(read_beneath(&base(d.path()), Path::new("big.bin"), 10).is_err());
        // exactly max is fine
        assert_eq!(read_beneath(&base(d.path()), Path::new("big.bin"), 1024).unwrap().len(), 1024);
    }

    #[test]
    fn remove_beneath_drops_a_plain_file() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a/b/gone.txt");
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, b"x").unwrap();
        remove_beneath(&base(d.path()), p.strip_prefix(d.path()).unwrap()).unwrap();
        assert!(!p.exists());
    }

    #[test]
    fn remove_beneath_drops_a_link_not_its_target() {
        let d = tempfile::tempdir().unwrap();
        let out = d.path().join("target.txt");
        std::fs::write(&out, b"keep").unwrap();
        symlink(&out, d.path().join("link.txt")).unwrap();
        remove_beneath(&base(d.path()), Path::new("link.txt")).unwrap();
        assert!(!d.path().join("link.txt").exists());
        assert!(out.exists());
    }

    #[test]
    fn remove_beneath_cannot_climb_out() {
        let d = tempfile::tempdir().unwrap();
        let sib = d.path().join("sibling.txt");
        std::fs::write(&sib, b"keep").unwrap();
        std::fs::create_dir_all(d.path().join("in")).unwrap();
        assert!(remove_beneath(&base(&d.path().join("in")), Path::new("../sibling.txt")).is_err());
        std::fs::write(d.path().join("in/f"), b"x").unwrap();
        for p in ["in/f/", "in/.", "in/f/.", ".", "in/.."] {
            assert!(remove_beneath(&base(d.path()), Path::new(p)).is_err(), "{p}");
        }
        assert!(d.path().join("in/f").exists());
        assert!(sib.exists());
    }

    #[test]
    fn json_and_remove_errors_name_the_file_and_missing_names_fail() {
        let d = tempfile::tempdir().unwrap();
        let missing = d.path().join("nope.json");
        let e = read_json::<Vec<u32>>(&missing).unwrap_err();
        assert!(e.to_string().contains("cannot read") && e.to_string().contains("nope.json"), "{e}");
        let bad = d.path().join("bad.json");
        std::fs::write(&bad, b"not json").unwrap();
        let e = read_json::<Vec<u32>>(&bad).unwrap_err();
        assert!(e.to_string().contains("not valid JSON") && e.to_string().contains("bad.json"), "{e}");
        let big = d.path().join("big.bin");
        std::fs::write(&big, vec![0u8; 12]).unwrap();
        let e = read_beneath(&base(d.path()), Path::new("big.bin"), 4).unwrap_err();
        assert!(e.to_string().contains("larger than 4 bytes") && e.to_string().contains("big.bin"), "{e}");
        assert!(remove_beneath(&base(d.path()), Path::new("never-was.txt")).is_err());
    }
}
