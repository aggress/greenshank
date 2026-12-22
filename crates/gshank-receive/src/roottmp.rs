//! The `tmpfiles` root kind's record and put-back (docs/root-kinds.md, "tmpfiles").
//!
//! Before `systemd-tmpfiles --create` runs on a new file, the helper records the owner,
//! group and mode of every path the file's lines reach, and every folder or file that
//! isn't there yet (missing parents included), in `<dir>/tmpfiles-before.json`. A put-back
//! restores the owners and modes through an opened parent folder, never through a link, and
//! removes what was missing if it is still empty. Globs (`*`, `?` in the last part only) are
//! expanded here the same way, without following links; a link reached is refused.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::Refused;
use crate::rootinstall::{Machine, Meta};
use crate::rootkinds::{TmpKind, TmpLine};
use crate::settings::EnvSettings;

/// Where an install records what its tmpfiles lines reach.
pub const TMPFILES_BEFORE: &str = "tmpfiles-before.json";

/// One path a tmpfiles line reaches: what it was, or `None` if it wasn't there.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TmpEntry {
    pub path: String,
    pub was: Option<Meta>,
    /// A folder (or, when it wasn't there, one the line would make a folder).
    pub dir: bool,
    /// The device, inode and birth time it was, so a put-back changes only that same file
    /// (review round 1: the app may have swapped or hard-linked something in since; round 2:
    /// ext4 hands a freed inode number straight to the next new file, so the birth time
    /// tells them apart). No birth time means no put-back for it.
    pub dev: u64,
    pub ino: u64,
    pub btime: Option<(i64, u32)>,
}

/// The owners a tmpfiles line may name for env `e`: root, the app user, the env's accounts;
/// and the folders that are also secret paths.
pub fn rules_for(e: &EnvSettings) -> (Vec<String>, Vec<String>, Vec<PathBuf>) {
    let mut names = vec!["root".to_string()];
    if !e.app_user.is_empty() {
        names.push(e.app_user.clone());
    }
    names.extend(e.accounts.iter().cloned());
    let secret: Vec<PathBuf> = e.tmpfiles_dirs.iter().filter(|d| e.secret_paths.iter().any(|s| Path::new(s.trim_end_matches('/')) == d.as_path())).cloned().collect();
    (names.clone(), names, secret)
}

/// Check a tmpfiles file against env `e`'s settings.
pub fn check(e: &EnvSettings, dest: &str, bytes: &[u8]) -> Result<Vec<TmpLine>, Refused> {
    let text = std::str::from_utf8(bytes).map_err(|_| Refused(format!("{dest}: not UTF-8")))?;
    let (users, groups, secret) = rules_for(e);
    crate::rootkinds::check_tmpfiles(text, crate::rootkinds::TmpRules { dirs: &e.tmpfiles_dirs, users: &users, groups: &groups, secret_dirs: &secret })
        .map_err(|r| Refused(format!("{dest}: {}", r.0)))
}

fn io(what: &str, e: std::io::Error) -> Refused {
    Refused(format!("{what}: {e}"))
}

/// `fstatat` without following a link: `None` if absent.
fn stat_at(dir: &OwnedFd, name: &std::ffi::CStr, path: &str) -> Result<Option<libc::stat>, Refused> {
    // SAFETY: zeroed is a valid stat; valid dirfd and C string; the result is checked.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let r = unsafe { libc::fstatat(dir.as_raw_fd(), name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
    if r < 0 {
        let e = std::io::Error::last_os_error();
        return if e.raw_os_error() == Some(libc::ENOENT) { Ok(None) } else { Err(io(path, e)) };
    }
    Ok(Some(st))
}

fn kind_of(st: &libc::stat, path: &str) -> Result<bool, Refused> {
    match st.st_mode & libc::S_IFMT {
        libc::S_IFDIR => Ok(true),
        libc::S_IFREG => Ok(false),
        libc::S_IFLNK => Err(Refused(format!("{path} is a link; tmpfiles lines may not reach one"))),
        _ => Err(Refused(format!("{path} is neither a folder nor a plain file"))),
    }
}

fn meta(st: &libc::stat) -> Meta {
    Meta { uid: st.st_uid, gid: st.st_gid, mode: st.st_mode & 0o7777 }
}

/// The birth time of `name` in `dir` (or of `dir` itself when `name` is empty), not
/// following a link; `None` if the filesystem doesn't keep one.
fn btime(dir: libc::c_int, name: &std::ffi::CStr) -> Option<(i64, u32)> {
    let flags = libc::AT_SYMLINK_NOFOLLOW | if name.is_empty() { libc::AT_EMPTY_PATH } else { 0 };
    // SAFETY: zeroed is a valid statx; valid fd and C string; the result is checked.
    let mut stx: libc::statx = unsafe { std::mem::zeroed() };
    let r = unsafe { libc::statx(dir, name.as_ptr(), flags, libc::STATX_BTIME, &mut stx) };
    (r == 0 && stx.stx_mask & libc::STATX_BTIME != 0).then_some((stx.stx_btime.tv_sec, stx.stx_btime.tv_nsec))
}

/// An entry for something that is there now. A file with a second name is refused: the
/// run, and a put-back, would change the other name's file too. So is a setuid or setgid
/// file: a put-back must never be able to give those bits back to something else (round 2).
fn present(path: String, st: &libc::stat, born: Option<(i64, u32)>) -> Result<TmpEntry, Refused> {
    let dir = kind_of(st, &path)?;
    if !dir && st.st_nlink > 1 {
        return Err(Refused(format!("{path} has another name (a hard link); tmpfiles lines may not reach one: narrow the glob or remove the second name")));
    }
    if !dir && st.st_mode & 0o6000 != 0 {
        return Err(Refused(format!("{path} is setuid or setgid; tmpfiles lines may not reach one")));
    }
    // Without a birth time a put-back couldn't tell it is the same file, and would leave it
    // undone while reporting success: refused before anything is recorded (round 3).
    let born = born.ok_or_else(|| Refused(format!("{path}: its filesystem keeps no birth time, so a put-back couldn't tell it is the same file")))?;
    Ok(TmpEntry { was: Some(meta(st)), dir, dev: st.st_dev, ino: st.st_ino, btime: Some(born), path })
}

fn absent(path: String, dir: bool) -> TmpEntry {
    TmpEntry { path, was: None, dir, dev: 0, ino: 0, btime: None }
}

/// overlayfs copies a file up when tmpfiles changes its owner, which gives it a new birth
/// time, so no put-back there could ever match (round 3): refused.
fn refuse_overlay(m: &dyn Machine, top: &Path) -> Result<(), Refused> {
    const OVERLAYFS_SUPER_MAGIC: i64 = 0x794c_7630;
    let mut probe = top.to_path_buf();
    // The tmpfiles_dir may not exist yet: its parent decides then.
    loop {
        let full = m.base().join(probe.strip_prefix("/").unwrap_or(&probe));
        if let Ok(c) = std::ffi::CString::new(full.as_os_str().as_bytes()) {
            // SAFETY: zeroed is a valid statfs; a valid C string; the result is checked.
            let mut sfs: libc::statfs = unsafe { std::mem::zeroed() };
            if unsafe { libc::statfs(c.as_ptr(), &mut sfs) } == 0 {
                if sfs.f_type as i64 == OVERLAYFS_SUPER_MAGIC {
                    return Err(Refused(format!("{} is on overlayfs, where a tmpfiles put-back can't work", top.display())));
                }
                return Ok(());
            }
        }
        if !probe.pop() {
            return Ok(());
        }
    }
}

/// Whether `name` matches a glob of `*` and `?` (no other specials reach here).
fn glob_match(glob: &[u8], name: &[u8]) -> bool {
    match (glob.first(), name.first()) {
        (None, None) => true,
        (Some(b'*'), _) => glob_match(&glob[1..], name) || (!name.is_empty() && glob_match(glob, &name[1..])),
        (Some(b'?'), Some(_)) => glob_match(&glob[1..], &name[1..]),
        (Some(g), Some(n)) if g == n => glob_match(&glob[1..], &name[1..]),
        _ => false,
    }
}

/// Every path the lines reach, with what it is now, in the order a put-back undoes in
/// reverse. Each path's folders from its `tmpfiles_dirs` folder down are walked without
/// following links; a link anywhere is refused.
pub fn reached(m: &dyn Machine, e: &EnvSettings, lines: &[TmpLine]) -> Result<Vec<TmpEntry>, Refused> {
    let mut out: Vec<TmpEntry> = vec![];
    let push = |out: &mut Vec<TmpEntry>, t: TmpEntry| {
        if !out.iter().any(|x| x.path == t.path) {
            out.push(t);
        }
    };
    for l in lines {
        let p = Path::new(&l.path);
        let top = e.tmpfiles_dirs.iter().find(|d| p.starts_with(d)).ok_or_else(|| Refused(format!("{} isn't in a tmpfiles_dir", l.path)))?;
        let parent_of_top = top.parent().map(|x| x.display().to_string()).unwrap_or_default();
        if !m.root_controlled(&parent_of_top)? {
            return Err(Refused(format!("{parent_of_top} isn't root-controlled all the way down")));
        }
        refuse_overlay(m, top)?;
        let globbed = p.file_name().is_some_and(|f| f.as_bytes().iter().any(|b| matches!(b, b'*' | b'?')));
        let base = if globbed { p.parent().expect("inside a tmpfiles_dir") } else { p };
        // The folders from the tmpfiles_dir down to `base`, then `base` itself.
        let mut walk = vec![top.clone()];
        for c in base.strip_prefix(top).expect("checked").components() {
            let next = walk.last().expect("non-empty").join(c);
            walk.push(next);
        }
        let mut missing = false;
        for (i, q) in walk.iter().enumerate() {
            let qs = q.display().to_string();
            let last = i == walk.len() - 1;
            let want_dir = !last || globbed || l.kind == TmpKind::Dir;
            if missing {
                push(&mut out, absent(qs, want_dir));
                continue;
            }
            let (pdir, name) = crate::rootinstall::open_parent(m, &qs)?;
            match stat_at(&pdir, &name, &qs)? {
                None => {
                    missing = true;
                    push(&mut out, absent(qs, want_dir));
                }
                Some(st) => {
                    let t = present(qs, &st, btime(pdir.as_raw_fd(), &name))?;
                    if !last && !t.dir {
                        return Err(Refused(format!("{} is a file, so {} can't be inside it", t.path, l.path)));
                    }
                    push(&mut out, t);
                }
            }
        }
        if globbed && !missing {
            let glob = p.file_name().expect("globbed").as_bytes().to_vec();
            // Listed through the folder opened without following links, every entry read
            // (review round 2).
            let bs = base.display().to_string();
            let (pdir, name) = crate::rootinstall::open_parent(m, &bs)?;
            // SAFETY: valid dirfd and C string; the result is checked.
            let r = unsafe { libc::openat(pdir.as_raw_fd(), name.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
            if r < 0 {
                return Err(io(&bs, std::io::Error::last_os_error()));
            }
            // SAFETY: a fresh fd we own.
            let folder = unsafe { OwnedFd::from_raw_fd(r) };
            let mut names = vec![];
            for d in std::fs::read_dir(format!("/proc/self/fd/{}", folder.as_raw_fd())).map_err(|err| io(&bs, err))? {
                names.push(d.map_err(|err| io(&bs, err))?.file_name());
            }
            names.sort();
            // As glob(3) without GLOB_PERIOD: a wildcard never matches a leading `.`.
            for n in names.iter().filter(|n| glob_match(&glob, n.as_bytes()) && (!n.as_bytes().starts_with(b".") || glob.starts_with(b"."))) {
                let qs = base.join(n).display().to_string();
                let (pdir, name) = crate::rootinstall::open_parent(m, &qs)?;
                if let Some(st) = stat_at(&pdir, &name, &qs)? {
                    let born = btime(pdir.as_raw_fd(), &name);
                    push(&mut out, present(qs, &st, born)?);
                }
            }
        }
    }
    Ok(out)
}

/// Put back what `reached` recorded, in reverse: owners and modes on what was there, and
/// what wasn't there removed if it is still empty. Something recorded that is gone, or is
/// no longer the same file, is left alone and named in the notes returned: the app may have
/// rotated or replaced it since, and a put-back must never stop on it (review round 1).
/// Every entry is tried; the first real error is returned.
pub fn put_back(m: &dyn Machine, entries: &[TmpEntry]) -> Result<Vec<String>, Refused> {
    let (mut first, mut notes) = (None, vec![]);
    for t in entries.iter().rev() {
        match put_back_one(m, t) {
            Ok(Some(note)) => notes.push(note),
            Ok(None) => {}
            Err(err) => {
                first.get_or_insert(err);
            }
        }
    }
    first.map_or(Ok(notes), Err)
}

fn put_back_one(m: &dyn Machine, t: &TmpEntry) -> Result<Option<String>, Refused> {
    let left = |why: &str| Ok(Some(format!("{} {why}, so it was left as it is", t.path)));
    let (pdir, name) = match crate::rootinstall::open_parent(m, &t.path) {
        Ok(x) => x,
        Err(_) if t.was.is_none() => return Ok(None),
        Err(_) => return left("is no longer reachable"),
    };
    let Some(st) = stat_at(&pdir, &name, &t.path)? else {
        return if t.was.is_none() { Ok(None) } else { left("is gone") };
    };
    let Ok(is_dir) = kind_of(&st, &t.path) else {
        return left("is now a link or something other than a file or folder");
    };
    match t.was {
        Some(meta) => {
            if is_dir != t.dir {
                return left("changed between a folder and a file");
            }
            // SAFETY: valid dirfd and C string; the result is checked.
            let r = unsafe { libc::openat(pdir.as_raw_fd(), name.as_ptr(), libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC) };
            if r < 0 {
                return left("can't be opened without following a link");
            }
            // SAFETY: a fresh fd we own.
            let f = unsafe { std::fs::File::from_raw_fd(r) };
            // The handle itself must be the recorded file, with no second name.
            use std::os::unix::fs::MetadataExt;
            let md = f.metadata().map_err(|err| io(&t.path, err))?;
            if md.is_dir() != t.dir || (!md.is_dir() && !md.is_file()) || md.dev() != t.dev || md.ino() != t.ino || t.btime.is_none() || btime(f.as_raw_fd(), c"") != t.btime {
                return left("is no longer the same file (or its filesystem can't tell)");
            }
            if !md.is_dir() && md.nlink() > 1 {
                return left("has another name now (a hard link)");
            }
            m.chown(&f, meta.uid, meta.gid)?;
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(std::fs::Permissions::from_mode(meta.mode)).map_err(|err| io(&t.path, err))?;
            Ok(None)
        }
        None if is_dir => {
            // SAFETY: valid dirfd and C string; a folder with something in it stays.
            if unsafe { libc::unlinkat(pdir.as_raw_fd(), name.as_ptr(), libc::AT_REMOVEDIR) } < 0 {
                let err = std::io::Error::last_os_error();
                if !matches!(err.raw_os_error(), Some(libc::ENOTEMPTY) | Some(libc::EEXIST) | Some(libc::ENOENT)) {
                    return Err(io(&t.path, err));
                }
            }
            Ok(None)
        }
        None => {
            if st.st_size == 0 {
                // SAFETY: valid dirfd and C string.
                if unsafe { libc::unlinkat(pdir.as_raw_fd(), name.as_ptr(), 0) } < 0 {
                    return Err(io(&t.path, std::io::Error::last_os_error()));
                }
            }
            Ok(None)
        }
    }
}

/// Save the record durably (once, before the first run).
pub fn save(dir: &Path, entries: &[TmpEntry]) -> Result<(), Refused> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let p = dir.join(TMPFILES_BEFORE);
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(&p).map_err(|err| io(TMPFILES_BEFORE, err))?;
    f.write_all(serde_json::to_string(entries).expect("plain").as_bytes()).and_then(|()| f.sync_all()).map_err(|err| io(TMPFILES_BEFORE, err))
}

/// Where a put-back names what it left alone.
pub const TMPFILES_LEFT: &str = "tmpfiles-left.txt";

/// Keep a put-back's notes beside the record, for whoever looks next; how many.
pub fn save_notes(dir: &Path, notes: &[String]) -> usize {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    if !notes.is_empty()
        && let Ok(mut f) = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(dir.join(TMPFILES_LEFT))
    {
        let _ = f.write_all((notes.join("\n") + "\n").as_bytes());
    }
    notes.len()
}

/// The record an install saved, if it saved one.
pub fn load(dir: &Path) -> Result<Vec<TmpEntry>, Refused> {
    match std::fs::read(dir.join(TMPFILES_BEFORE)) {
        Ok(b) => serde_json::from_slice(&b).map_err(|err| Refused(format!("{TMPFILES_BEFORE}: {err}"))),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(vec![]),
        Err(err) => Err(io(TMPFILES_BEFORE, err)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::passkey::testkit::{ORIGIN, key, pinned};
    use crate::rootkinds::AccountLine;
    use crate::settings::Settings;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    /// The test machine: the live tree under a temp folder; owners are left as they are
    /// (the tests run without root, so `chown` is a no-op) and every folder is root's.
    struct Tm {
        root: PathBuf,
    }

    impl Machine for Tm {
        fn base(&self) -> &Path {
            &self.root
        }
        fn root_controlled(&self, _p: &str) -> Result<bool, Refused> {
            Ok(true)
        }
        fn chown(&self, _f: &std::fs::File, _u: u32, _g: u32) -> Result<(), Refused> {
            Ok(())
        }
        fn running(&self, _u: &str) -> Result<bool, Refused> {
            Err(Refused("not used".into()))
        }
        fn daemon_reload(&self) -> Result<(), Refused> {
            Err(Refused("not used".into()))
        }
        fn timer_service(&self, _t: &str) -> Result<String, Refused> {
            Err(Refused("not used".into()))
        }
        fn check_units(&self, _e: &EnvSettings, _u: &[String]) -> Result<(), Refused> {
            Err(Refused("not used".into()))
        }
        fn gid(&self, _g: &str) -> Result<u32, Refused> {
            Err(Refused("not used".into()))
        }
        fn path_dirs(&self) -> Vec<String> {
            vec![]
        }
        fn user_id(&self, _n: &str) -> Result<Option<u32>, Refused> {
            Ok(None)
        }
        fn group_id(&self, _n: &str) -> Result<Option<u32>, Refused> {
            Ok(None)
        }
        fn useradd_defaults(&self) -> Result<(), Refused> {
            Err(Refused("not used".into()))
        }
        fn make_account(&self, _l: &AccountLine) -> Result<u32, Refused> {
            Err(Refused("not used".into()))
        }
        fn remove_account(&self, _l: &AccountLine) -> Result<(), Refused> {
            Err(Refused("not used".into()))
        }
        fn account_check(&self, _e: &EnvSettings, _l: &AccountLine) -> Result<(), Refused> {
            Err(Refused("not used".into()))
        }
        fn tmpfiles_create(&self, _d: &str) -> Result<(), Refused> {
            Err(Refused("not used".into()))
        }
        fn link_protection(&self) -> Result<(), Refused> {
            Err(Refused("not used".into()))
        }
        fn nginx_ready(&self) -> Result<(), Refused> {
            Err(Refused("not used".into()))
        }
        fn nginx_test(&self) -> Result<(), Refused> {
            Err(Refused("not used".into()))
        }
        fn nginx_reload(&self) -> Result<(), Refused> {
            Err(Refused("not used".into()))
        }
    }

    fn env(tmpfiles: &[&str], secret: &[&str]) -> EnvSettings {
        let list = |xs: &[&str]| xs.iter().map(|s| format!("\"{s}\"")).collect::<Vec<_>>().join(", ");
        // Root-kind settings need a gated env, so the env carries a passkey and origin.
        let s = format!(
            "host = \"build1\"\n[env.a]\napp = \"a\"\napp_dir = \"/services/a\"\napp_user = \"appu\"\ngated = true\npasskeys = [\"{}\"]\norigin = \"{}\"\nfile_prefix = \"awiki-\"\ntmpfiles_dirs = [{t}]\nsecret_paths = [{s}]",
            pinned(&key(7)),
            ORIGIN,
            t = list(tmpfiles),
            s = list(secret)
        );
        Settings::parse(&s).unwrap().env.into_iter().next().unwrap().1
    }

    fn line(kind: TmpKind, path: &str) -> TmpLine {
        TmpLine { kind, path: path.into(), mode: 0, user: "root".into(), group: "root".into() }
    }

    fn fake_stat(mode: u32, nlink: u64) -> libc::stat {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        st.st_mode = mode;
        st.st_nlink = nlink;
        st.st_dev = 1;
        st.st_ino = 2;
        st
    }

    /// A small xorshift RNG, so the pair run is the same every time a difference appears.
    struct Rng(u64);

    impl Rng {
        fn below(&mut self, n: u64) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x % n
        }
    }

    /// A plain recursive matcher for `*` and `?` (nothing but a `.` is special): the
    /// expected answer the queue asks for, written inside the test.
    fn plain_match(g: &[u8], n: &[u8]) -> bool {
        match (g.first(), n.first()) {
            (None, None) => true,
            (Some(b'*'), _) => plain_match(&g[1..], n) || (!n.is_empty() && plain_match(g, &n[1..])),
            (Some(b'?'), Some(_)) => plain_match(&g[1..], &n[1..]),
            (Some(a), Some(b)) if a == b => plain_match(&g[1..], &n[1..]),
            _ => false,
        }
    }

    #[test]
    fn glob_match_agrees_with_a_plain_matcher_on_fifty_thousand_pairs() {
        let (pc, nc) = (b"ab.*?", b"ab.");
        let mut rng = Rng(0x2001_0000_0000_0019);
        for i in 0..50_000 {
            let (plen, nlen) = (rng.below(7) as usize, rng.below(7) as usize); // 0–6 picks each
            let mut p = [0u8; 6];
            let mut n = [0u8; 6];
            for s in p[..plen].iter_mut() {
                *s = pc[rng.below(pc.len() as u64) as usize];
            }
            for s in n[..nlen].iter_mut() {
                *s = nc[rng.below(nc.len() as u64) as usize];
            }
            let (g, pl) = (glob_match(&p[..plen], &n[..nlen]), plain_match(&p[..plen], &n[..nlen]));
            assert_eq!(g, pl, "first difference at pair {i}: pattern {:?} name {:?}", std::str::from_utf8(&p[..plen]).unwrap(), std::str::from_utf8(&n[..nlen]).unwrap());
        }
    }

    #[test]
    fn globs_match_like_tmpfiles() {
        for (g, n, want) in [
            ("*", "a", true),
            ("*", "", true),
            ("a*", "abc", true),
            ("a?c", "abc", true),
            ("a?c", "ac", false),
            ("*.pem", "x.pem", true),
            ("*.pem", "x.pem.bak", false),
            ("x", "y", false),
        ] {
            assert_eq!(glob_match(g.as_bytes(), n.as_bytes()), want, "{g} {n}");
        }
    }

    #[test]
    fn rules_for_names_the_owners_and_the_secret_dirs() {
        let e = env(&["/var/lib/awiki", "/var/lib/awiki-sec"], &["/var/lib/awiki-sec/", "/var/cache/other"]);
        let (users, groups, secret) = rules_for(&e);
        assert_eq!(users, vec!["root".to_string(), "appu".to_string()], "root, the app user, then the env's accounts");
        assert_eq!(groups, users);
        assert_eq!(secret, vec![PathBuf::from("/var/lib/awiki-sec")], "only the tmpfiles dirs that are also secret paths, trailing slash trimmed");
    }

    #[test]
    fn present_refuses_what_a_put_back_could_not_handle() {
        let born = Some((1, 2));
        let ok = present("/x/b".into(), &fake_stat(libc::S_IFREG | 0o644, 1), born).unwrap();
        assert_eq!(ok.was, Some(Meta { uid: 0, gid: 0, mode: 0o644 }));
        assert!(!ok.dir);
        assert!(present("/x/d".into(), &fake_stat(libc::S_IFDIR | 0o755, 2), born).unwrap().dir, "a folder's second names are its entries, not hard links");
        let e = present("/x/b".into(), &fake_stat(libc::S_IFREG | 0o644, 2), born).unwrap_err();
        assert!(e.0.contains("another name (a hard link)"), "{}", e.0);
        for mode in [libc::S_IFREG | 0o4755, libc::S_IFREG | 0o2644] {
            let e = present("/x/b".into(), &fake_stat(mode, 1), born).unwrap_err();
            assert!(e.0.contains("setuid or setgid"), "{}", e.0);
        }
        let e = present("/x/b".into(), &fake_stat(libc::S_IFIFO | 0o644, 1), born).unwrap_err();
        assert!(e.0.contains("neither a folder nor a plain file"), "{}", e.0);
        let e = present("/x/b".into(), &fake_stat(libc::S_IFLNK | 0o777, 1), born).unwrap_err();
        assert!(e.0.contains("is a link"), "{}", e.0);
        let e = present("/x/b".into(), &fake_stat(libc::S_IFREG | 0o644, 1), None).unwrap_err();
        assert!(e.0.contains("keeps no birth time"), "{}", e.0);
    }

    #[test]
    fn reached_records_everything_the_lines_reach() {
        let d = tempfile::tempdir().unwrap();
        let m = Tm { root: d.path().to_path_buf() };
        let e = env(&["/var/lib/awiki"], &[]);
        let data = d.path().join("var").join("lib").join("awiki");
        std::fs::create_dir_all(data.join("sub")).unwrap();
        let b = data.join("b.txt");
        std::fs::write(&b, b"hello").unwrap();
        std::fs::set_permissions(&b, std::fs::Permissions::from_mode(0o640)).unwrap();
        std::fs::write(data.join("c1.pem"), b"a").unwrap();
        std::fs::write(data.join("c2.pem"), b"b").unwrap();
        std::fs::write(data.join(".c3.pem"), b"dot").unwrap();
        std::fs::write(data.join("other"), b"o").unwrap();

        let entries =
            reached(&m, &e, &[line(TmpKind::File, "/var/lib/awiki/b.txt"), line(TmpKind::Dir, "/var/lib/awiki/new"), line(TmpKind::File, "/var/lib/awiki/*.pem")]).unwrap();
        let paths: Vec<&str> = entries.iter().map(|t| t.path.as_str()).collect();
        assert!(
            paths.contains(&"/var/lib/awiki") && paths.contains(&"/var/lib/awiki/b.txt") && paths.contains(&"/var/lib/awiki/new"),
            "top, the file and the missing dir: {paths:?}"
        );
        let b_rec = entries.iter().find(|t| t.path == "/var/lib/awiki/b.txt").unwrap();
        let b_meta = std::fs::metadata(&b).unwrap();
        assert_eq!(b_rec.was, Some(Meta { uid: b_meta.uid(), gid: b_meta.gid(), mode: 0o640 }));
        let new = entries.iter().find(|t| t.path == "/var/lib/awiki/new").unwrap();
        assert!(new.was.is_none() && new.dir, "the missing dir is recorded as absent");
        assert!(paths.contains(&"/var/lib/awiki/c1.pem") && paths.contains(&"/var/lib/awiki/c2.pem"), "the glob reached both: {paths:?}");
        assert!(!paths.iter().any(|p| p.contains(".c3")), "a wildcard never matches a dot file: {paths:?}");
        assert!(!paths.iter().any(|p| p.ends_with("/other")), "a non-matching name is not reached: {paths:?}");
        let mut once = paths.clone();
        once.sort();
        once.dedup();
        assert_eq!(once.len(), paths.len(), "no path twice");

        let err = reached(&m, &e, &[line(TmpKind::File, "/elsewhere/x")]).unwrap_err();
        assert!(err.0.contains("isn't in a tmpfiles_dir"), "{}", err.0);
        let err = reached(&m, &e, &[line(TmpKind::Dir, "/var/lib/awiki/b.txt/sub")]).unwrap_err();
        assert!(err.0.contains("is a file, so"), "a folder cannot sit inside a file: {}", err.0);
    }

    #[test]
    fn put_back_restores_removes_and_names_what_it_leaves() {
        let d = tempfile::tempdir().unwrap();
        let m = Tm { root: d.path().to_path_buf() };
        let e = env(&["/var/lib/awiki"], &[]);
        let data = d.path().join("var").join("lib").join("awiki");
        std::fs::create_dir_all(&data).unwrap();
        let b = data.join("b.txt");
        std::fs::write(&b, b"hello").unwrap();
        std::fs::set_permissions(&b, std::fs::Permissions::from_mode(0o640)).unwrap();
        let entries = reached(&m, &e, &[line(TmpKind::File, "/var/lib/awiki/b.txt"), line(TmpKind::Dir, "/var/lib/awiki/new")]).unwrap();

        // tmpfiles did its work: the mode changed, the missing dir appeared (empty).
        std::fs::set_permissions(&b, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::create_dir(data.join("new")).unwrap();
        let notes = put_back(&m, &entries).unwrap();
        assert!(notes.is_empty(), "{notes:?}");
        assert_eq!(std::fs::metadata(&b).unwrap().permissions().mode() & 0o7777, 0o640, "the mode came back");
        assert!(!data.join("new").exists(), "the dir that wasn't there, still empty, went away");

        // What wasn't there, with something in it, stays; an empty stray file goes.
        std::fs::create_dir_all(data.join("new2")).unwrap();
        std::fs::write(data.join("new2").join("keep"), b"x").unwrap();
        assert!(put_back(&m, &[absent("/var/lib/awiki/new2".into(), true)]).unwrap().is_empty());
        assert!(data.join("new2").join("keep").exists(), "a dir with something in it stays");
        std::fs::write(data.join("f.txt"), b"").unwrap();
        put_back(&m, &[absent("/var/lib/awiki/f.txt".into(), false)]).unwrap();
        assert!(!data.join("f.txt").exists(), "the empty file that wasn't there went away");
        std::fs::write(data.join("f2.txt"), b"data").unwrap();
        put_back(&m, &[absent("/var/lib/awiki/f2.txt".into(), false)]).unwrap();
        assert!(data.join("f2.txt").exists(), "a file with data stays");

        // Identity: a replaced file, a gone file, a new second name, and a kind change are
        // all left alone and named, and the put-back still finishes.
        let rec = reached(&m, &e, &[line(TmpKind::File, "/var/lib/awiki/b.txt")]).unwrap();
        let tmp = data.join("b2.txt");
        std::fs::write(&tmp, b"rotated").unwrap();
        std::fs::rename(&tmp, &b).unwrap(); // a different inode and birth time
        let notes = put_back(&m, &rec).unwrap();
        assert!(notes.iter().any(|n| n.contains("no longer the same file")), "{notes:?}");
        assert_eq!(std::fs::read(&b).unwrap(), b"rotated", "the replacement is left as it is");
        let rec = reached(&m, &e, &[line(TmpKind::File, "/var/lib/awiki/b.txt")]).unwrap();
        std::fs::remove_file(&b).unwrap();
        let notes = put_back(&m, &rec).unwrap();
        assert!(notes.iter().any(|n| n.contains("is gone")), "{notes:?}");
        std::fs::write(&b, b"hi").unwrap();
        let rec = reached(&m, &e, &[line(TmpKind::File, "/var/lib/awiki/b.txt")]).unwrap();
        std::fs::hard_link(&b, data.join("b-link.txt")).unwrap();
        let notes = put_back(&m, &rec).unwrap();
        assert!(notes.iter().any(|n| n.contains("another name now")), "{notes:?}");
        std::fs::remove_file(&b).unwrap();
        std::fs::remove_file(data.join("b-link.txt")).unwrap();
        std::fs::create_dir(&b).unwrap(); // a folder where the record said file
        std::fs::write(data.join("b.txt2"), b"x").unwrap();
        let rec = vec![TmpEntry { path: "/var/lib/awiki/b.txt".into(), was: Some(Meta { uid: 0, gid: 0, mode: 0o644 }), dir: false, dev: 1, ino: 9, btime: Some((3, 4)) }];
        let notes = put_back(&m, &rec).unwrap();
        assert!(notes.iter().any(|n| n.contains("changed between a folder and a file")), "{notes:?}");
    }

    #[test]
    fn save_load_and_notes_round_trip_and_save_once() {
        let d = tempfile::tempdir().unwrap();
        let entries = vec![absent("/x".into(), true), present("/y".into(), &fake_stat(libc::S_IFREG | 0o600, 1), Some((5, 6))).unwrap()];
        save(d.path(), &entries).unwrap();
        let p = d.path().join(TMPFILES_BEFORE);
        assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o7777, 0o600, "the record is private");
        assert!(save(d.path(), &entries).is_err(), "a second save must not clobber the record");
        assert_eq!(load(d.path()).unwrap(), entries);
        let d2 = tempfile::tempdir().unwrap();
        assert_eq!(load(d2.path()).unwrap(), Vec::<TmpEntry>::new(), "no record means an empty one");
        assert_eq!(save_notes(d2.path(), &["a was left".into(), "b was left".into()]), 2);
        let left = d2.path().join(TMPFILES_LEFT);
        assert_eq!(std::fs::read_to_string(&left).unwrap(), "a was left\nb was left\n");
        assert_eq!(std::fs::metadata(&left).unwrap().permissions().mode() & 0o7777, 0o600);
        let d3 = tempfile::tempdir().unwrap();
        assert_eq!(save_notes(d3.path(), &[]), 0);
        assert!(!d3.path().join(TMPFILES_LEFT).exists(), "no notes, no file");
    }
}
