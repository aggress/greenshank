//! Unpacking an artifact (`.tar.zst`) safely, and switching releases atomically.
//!
//! The archive is treated as hostile: only regular files and directories, relative paths
//! with plain components, no duplicates, no special modes, and hard caps on the number of
//! entries and on bytes actually written (so a compression bomb stops at the cap).

use std::cell::Cell;
use std::collections::HashSet;
use std::fs::File;
use std::io::{Read, Seek, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;

use crate::{Refused, refuse};

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_entries: usize,
    pub max_total_bytes: u64,
    pub max_file_bytes: u64,
    pub max_path_len: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits { max_entries: 100_000, max_total_bytes: 2 << 30, max_file_bytes: 1 << 30, max_path_len: 1024 }
    }
}

/// Open the artifact once (never through a link) and fingerprint it as statements write
/// it, `blake3:<64 hex>`. The same handle, rewound, is what `unpack` reads, so the bytes
/// unpacked are the bytes hashed. The file itself should be the receiver's own private
/// copy (written from ssh's stdin), so nobody else can rewrite it in between.
pub fn open_artifact(path: &Path) -> Result<(File, String), Refused> {
    let mut f = std::fs::OpenOptions::new().read(true).custom_flags(O_NOFOLLOW).open(path).map_err(|e| Refused(format!("cannot open the artifact: {e}")))?;
    if !f.metadata().map(|m| m.is_file()).unwrap_or(false) {
        return refuse("the artifact is not a regular file");
    }
    let mut h = blake3::Hasher::new();
    std::io::copy(&mut f, &mut h).map_err(|e| Refused(format!("cannot read the artifact: {e}")))?;
    f.rewind().map_err(|e| Refused(format!("cannot rewind the artifact: {e}")))?;
    Ok((f, format!("blake3:{}", h.finalize().to_hex())))
}

/// A reader that stops after a budget of bytes. The tar library reads long-name and pax
/// header entries whole into memory before showing us the next entry, so between entries
/// the budget is small; while we read an entry's data it is that entry's size.
struct Budgeted<R> {
    inner: R,
    left: Rc<Cell<u64>>,
}

impl<R: Read> Read for Budgeted<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let left = self.left.get();
        if left == 0 {
            return Err(std::io::Error::other("artifact headers are too large"));
        }
        let cap = buf.len().min(left.min(usize::MAX as u64) as usize);
        let n = self.inner.read(&mut buf[..cap])?;
        self.left.set(left - n as u64);
        Ok(n)
    }
}

/// Bytes allowed for the headers in front of each entry (names, pax records).
const HEADER_BUDGET: u64 = 64 * 1024;

/// Unpack the artifact into `dest`, which must not exist yet, inside a folder only the
/// receiver can write to. On any refusal the partly written `dest` is removed. Everything
/// written is flushed to disk before this returns.
pub fn unpack(archive: File, dest: &Path, limits: Limits) -> Result<(), Refused> {
    let parent = dest.parent().ok_or_else(|| Refused("the release folder has no parent".into()))?;
    std::fs::DirBuilder::new().mode(0o755).create(dest).map_err(|e| Refused(format!("cannot create {}: {e}", dest.display())))?;
    let r = check_owners(dest, parent).and_then(|()| unpack_into(archive, dest, limits));
    if r.is_err() {
        let _ = std::fs::remove_dir_all(dest);
    }
    r
}

/// `releases/` must be a real folder owned by the receiver (the owner of the `dest` it just
/// made) with no group or other write; the app folder above it must be owned by root or
/// the receiver, also with no group or other write. Otherwise someone else could swap
/// folders under the receiver while it writes.
fn check_owners(dest: &Path, releases: &Path) -> Result<(), Refused> {
    let me = std::fs::symlink_metadata(dest).map_err(|e| Refused(format!("cannot check {}: {e}", dest.display())))?.uid();
    let ok = |p: &Path, owners: &[u32]| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir() && m.mode() & 0o022 == 0 && owners.contains(&m.uid()));
    if !ok(releases, &[me]) {
        return refuse(format!("{} must be a real folder owned by the receiver, writable by nobody else", releases.display()));
    }
    if let Some(app) = releases.parent()
        && !ok(app, &[0, me])
    {
        return refuse(format!("{} must be owned by root or the receiver, writable by nobody else", app.display()));
    }
    Ok(())
}

fn unpack_into(archive: File, dest: &Path, limits: Limits) -> Result<(), Refused> {
    let zst = zstd::stream::read::Decoder::new(archive).map_err(|e| Refused(format!("artifact is not zstd: {e}")))?;
    let left = Rc::new(Cell::new(HEADER_BUDGET));
    let mut tar = tar::Archive::new(Budgeted { inner: zst, left: left.clone() });
    let entries = tar.entries().map_err(|e| Refused(format!("artifact is not a tar archive: {e}")))?;

    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut dirs: Vec<PathBuf> = vec![dest.to_path_buf()];
    let mut total: u64 = 0;
    for (i, entry) in entries.enumerate() {
        if i >= limits.max_entries {
            return refuse(format!("artifact has more than {} entries", limits.max_entries));
        }
        let mut entry = entry.map_err(|e| Refused(format!("bad tar entry: {e}")))?;
        let size = entry.header().entry_size().map_err(|e| Refused(format!("bad tar entry: {e}")))?;
        if size != 0 && !entry.header().entry_type().is_file() {
            return refuse("artifact has a non-file entry that carries data");
        }
        if size > limits.max_file_bytes || size > limits.max_total_bytes - total {
            return refuse(format!("artifact entry of {size} bytes is over the size limits"));
        }
        // This entry's data (padded to 512) plus the next entry's headers.
        left.set(size.div_ceil(512) * 512 + HEADER_BUDGET);
        let raw = entry.path().map_err(|e| Refused(format!("bad path in artifact: {e}")))?.into_owned();
        let rel = safe_relative(&raw, limits.max_path_len)?;
        if !seen.insert(rel.clone()) {
            return refuse(format!("artifact lists {} twice", rel.display()));
        }
        let out = dest.join(&rel);
        let kind = entry.header().entry_type();
        let mode = entry.header().mode().unwrap_or(0o644);
        if kind.is_dir() {
            std::fs::DirBuilder::new().recursive(true).mode(0o755).create(&out).map_err(|e| Refused(format!("cannot create {}: {e}", rel.display())))?;
            dirs.push(out.clone());
        } else if kind.is_file() {
            // Every folder between dest and the file gets flushed at the end.
            let mut up = out.parent();
            while let Some(p) = up.filter(|p| p.starts_with(dest) && *p != dest) {
                dirs.push(p.to_path_buf());
                up = p.parent();
            }
            if let Some(parent) = out.parent() {
                std::fs::DirBuilder::new().recursive(true).mode(0o755).create(parent).map_err(|e| Refused(format!("cannot create the folder for {}: {e}", rel.display())))?;
                dirs.push(parent.to_path_buf());
            }
            // Executable bits survive; setuid, setgid, sticky and group/other write never do.
            let perm = if mode & 0o111 != 0 { 0o755 } else { 0o644 };
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(perm)
                .custom_flags(O_NOFOLLOW)
                .open(&out)
                .map_err(|e| Refused(format!("cannot create {}: {e}", rel.display())))?;
            // The mode is set on the open file, so the receiver's umask (027 on some
            // machines) can't take away the app's read access.
            f.set_permissions(std::fs::Permissions::from_mode(perm)).map_err(|e| Refused(format!("cannot set the mode of {}: {e}", rel.display())))?;
            let budget = limits.max_file_bytes.min(limits.max_total_bytes - total);
            let mut limited = (&mut entry).take(budget + 1);
            let n = copy(&mut limited, &mut f).map_err(|e| Refused(format!("cannot write {}: {e}", rel.display())))?;
            if n > budget {
                return refuse(if n > limits.max_file_bytes {
                    format!("{} is larger than {} bytes", rel.display(), limits.max_file_bytes)
                } else {
                    format!("artifact unpacks to more than {} bytes", limits.max_total_bytes)
                });
            }
            f.sync_all().map_err(|e| Refused(format!("cannot flush {}: {e}", rel.display())))?;
            total += n;
        } else {
            return refuse(format!("{} is not a regular file or folder ({kind:?})", rel.display()));
        }
    }
    if seen.is_empty() {
        return refuse("artifact is empty");
    }
    // Make every new folder entry durable too, then the release folder's own entry.
    dirs.push(dest.to_path_buf());
    dirs.sort();
    dirs.dedup();
    // Our own folders (dest and everything under it) get 0755 whatever the umask; the
    // release folder's parent isn't ours, so it is only flushed.
    for d in &dirs {
        File::open(d)
            .and_then(|f| {
                f.set_permissions(std::fs::Permissions::from_mode(0o755))?;
                f.sync_all()
            })
            .map_err(|e| Refused(format!("cannot flush {}: {e}", d.display())))?;
    }
    let parent = dest.parent().unwrap_or(dest);
    File::open(parent).and_then(|f| f.sync_all()).map_err(|e| Refused(format!("cannot flush {}: {e}", parent.display())))?;
    Ok(())
}

fn copy(r: &mut impl Read, w: &mut impl Write) -> std::io::Result<u64> {
    std::io::copy(r, w)
}

/// O_NOFOLLOW on Linux, without pulling in the libc crate.
const O_NOFOLLOW: i32 = 0o400000;

/// A path from the archive, accepted only if every part is a plain name.
fn safe_relative(p: &Path, max_len: usize) -> Result<PathBuf, Refused> {
    let s = p.to_str().ok_or_else(|| Refused("artifact has a path that is not UTF-8".into()))?;
    if s.is_empty() || s.len() > max_len || s.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return refuse(format!("artifact has an unacceptable path {s:?}"));
    }
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::Normal(n) => out.push(n),
            Component::CurDir => {}
            _ => return refuse(format!("artifact path {s:?} leaves the release folder")),
        }
    }
    if out.as_os_str().is_empty() {
        return refuse(format!("artifact has an unacceptable path {s:?}"));
    }
    Ok(out)
}

/// Point `<app_dir>/current` at `<app_dir>/releases/<name>` in one atomic step: a new link
/// is made beside it, then renamed over the old one. `name` must be one plain folder name,
/// and that folder must exist as a real folder.
pub fn switch_current(app_dir: &Path, name: &str) -> Result<(), Refused> {
    let mut parts = Path::new(name).components();
    if !matches!((parts.next(), parts.next()), (Some(Component::Normal(_)), None)) || name.starts_with('.') {
        return refuse(format!("release folder {name:?} is not a plain name"));
    }
    let rel = Path::new("releases").join(name);
    match std::fs::symlink_metadata(app_dir.join(&rel)) {
        Ok(m) if m.is_dir() => {}
        _ => return refuse(format!("{} is not a real folder", app_dir.join(&rel).display())),
    }
    let tmp = app_dir.join(".current.new");
    let _ = std::fs::remove_file(&tmp);
    std::os::unix::fs::symlink(&rel, &tmp).map_err(|e| Refused(format!("cannot make the new link: {e}")))?;
    std::fs::rename(&tmp, app_dir.join("current")).map_err(|e| Refused(format!("cannot switch current: {e}")))?;
    // The switch has happened. Failing to flush it now would wrongly say it hadn't, so a
    // flush error is ignored; the caller reads the link back to know what is live.
    let _ = std::fs::File::open(app_dir).and_then(|d| d.sync_all());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    enum E<'a> {
        File(&'a str, &'a [u8], u32),
        Dir(&'a str),
        Link(&'a str, &'a str),
        RawPath(&'a [u8], &'a [u8]),
    }

    /// Build a .tar.zst by hand, so tests can write entries `tar::Builder` would refuse.
    fn archive(dir: &Path, entries: &[E]) -> PathBuf {
        let mut raw = Vec::new();
        for e in entries {
            let mut h = tar::Header::new_gnu();
            let data: &[u8] = match e {
                E::File(p, d, mode) => {
                    h.set_path(p).unwrap();
                    h.set_mode(*mode);
                    h.set_entry_type(tar::EntryType::Regular);
                    d
                }
                E::Dir(p) => {
                    h.set_path(p).unwrap();
                    h.set_mode(0o755);
                    h.set_entry_type(tar::EntryType::Directory);
                    b""
                }
                E::Link(p, target) => {
                    h.set_path(p).unwrap();
                    h.set_link_name(target).unwrap();
                    h.set_entry_type(tar::EntryType::Symlink);
                    b""
                }
                E::RawPath(p, d) => {
                    // Write the name field directly, bypassing set_path's own checks.
                    let name = &mut h.as_old_mut().name;
                    name[..p.len()].copy_from_slice(p);
                    h.set_mode(0o644);
                    h.set_entry_type(tar::EntryType::Regular);
                    d
                }
            };
            h.set_size(data.len() as u64);
            h.set_cksum();
            raw.extend_from_slice(h.as_bytes());
            raw.extend_from_slice(data);
            raw.resize(raw.len().div_ceil(512) * 512, 0);
        }
        raw.extend_from_slice(&[0u8; 1024]);
        let path = dir.join("a.tar.zst");
        std::fs::write(&path, zstd::encode_all(&raw[..], 3).unwrap()).unwrap();
        path
    }

    /// A temp folder only we can write to, as the receiver's releases folder will be.
    fn tmp() -> tempfile::TempDir {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        d
    }

    /// `<tmp>/app/releases`, laid out and owned as on a real target.
    fn releases(d: &tempfile::TempDir) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let r = d.path().join("app/releases");
        std::fs::create_dir_all(&r).unwrap();
        for p in [d.path().join("app"), r.clone()] {
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        r
    }

    fn try_unpack(entries: &[E], limits: Limits) -> (tempfile::TempDir, Result<(), Refused>) {
        let d = tmp();
        let a = archive(d.path(), entries);
        let (f, _) = open_artifact(&a).unwrap();
        let r = unpack(f, &releases(&d).join("out"), limits);
        (d, r)
    }

    #[test]
    fn a_normal_release_unpacks() {
        let (d, r) = try_unpack(&[E::Dir("bin"), E::File("bin/app", b"#!/bin/sh\n", 0o4755), E::File("./share/readme", b"hi", 0o666)], Limits::default());
        r.unwrap();
        use std::os::unix::fs::PermissionsExt;
        let m = |p: &str| std::fs::metadata(releases(&d).join("out").join(p)).unwrap().permissions().mode() & 0o7777;
        assert_eq!(m("bin/app"), 0o755, "setuid dropped");
        assert_eq!(m("share/readme"), 0o644, "group/other write dropped");
        assert_eq!(std::fs::read(releases(&d).join("out/share/readme")).unwrap(), b"hi");
    }

    #[test]
    fn hostile_archives_are_refused_and_cleaned_up() {
        let cases: Vec<Vec<E>> = vec![
            vec![E::RawPath(b"../escape", b"x")],
            vec![E::RawPath(b"/etc/passwd", b"x")],
            vec![E::RawPath(b"a/../../escape", b"x")],
            vec![E::Link("bin", "/etc"), E::File("bin/passwd", b"x", 0o644)],
            vec![E::File("a", b"1", 0o644), E::File("a", b"2", 0o644)],
            vec![E::File("a", b"1", 0o644), E::File("./a", b"2", 0o644)],
            vec![E::RawPath(b"bad\nname", b"x")],
            vec![],
        ];
        for (i, c) in cases.iter().enumerate() {
            let (d, r) = try_unpack(c, Limits::default());
            assert!(r.is_err(), "case {i} was accepted");
            assert!(!releases(&d).join("out").exists(), "case {i} left files behind");
            assert!(!d.path().join("escape").exists() && !d.path().parent().unwrap().join("escape").exists());
        }
    }

    #[test]
    fn size_and_count_caps_hold() {
        let small = Limits { max_entries: 2, max_total_bytes: 10, max_file_bytes: 6, max_path_len: 20 };
        assert!(try_unpack(&[E::File("a", b"1234567", 0o644)], small).1.is_err(), "file cap");
        assert!(try_unpack(&[E::File("a", b"123456", 0o644), E::File("b", b"12345", 0o644)], small).1.is_err(), "total cap");
        assert!(try_unpack(&[E::Dir("a"), E::Dir("b"), E::Dir("c")], small).1.is_err(), "entry cap");
        assert!(try_unpack(&[E::File("a-very-long-path-name-indeed", b"", 0o644)], small).1.is_err(), "path cap");
        assert!(try_unpack(&[E::File("a", b"123456", 0o644), E::File("b", b"1234", 0o644)], small).1.is_ok());
    }

    #[test]
    fn a_compression_bomb_stops_at_the_cap() {
        let d = tmp();
        let mut h = tar::Header::new_gnu();
        h.set_path("bomb").unwrap();
        h.set_size(64 << 20);
        h.set_mode(0o644);
        h.set_cksum();
        let mut raw = h.as_bytes().to_vec();
        raw.resize(raw.len() + (64 << 20), 0);
        let a = d.path().join("bomb.tar.zst");
        std::fs::write(&a, zstd::encode_all(&raw[..], 19).unwrap()).unwrap();
        assert!(std::fs::metadata(&a).unwrap().len() < 100_000);
        let lim = Limits { max_file_bytes: 1 << 20, ..Limits::default() };
        let r = unpack(open_artifact(&a).unwrap().0, &releases(&d).join("out"), lim);
        assert!(r.is_err_and(|e| e.0.contains("over the size limits")));
    }

    #[test]
    fn switching_is_atomic_and_relative() {
        let d = tmp();
        let app = d.path();
        for r in ["releases/v1", "releases/v2"] {
            std::fs::create_dir_all(app.join(r)).unwrap();
        }
        switch_current(app, "v1").unwrap();
        switch_current(app, "v2").unwrap();
        assert_eq!(std::fs::read_link(app.join("current")).unwrap(), Path::new("releases/v2"));
        std::os::unix::fs::symlink("/etc", app.join("releases/v3")).unwrap();
        for bad in ["/etc", "..", "../../../etc", "v1/..", ".hidden", "v3", "missing"] {
            assert!(switch_current(app, bad).is_err(), "{bad}");
        }
        assert_eq!(std::fs::read_link(app.join("current")).unwrap(), Path::new("releases/v2"));
    }

    #[test]
    fn folders_with_data_and_shared_parents_are_refused() {
        let d = tmp();
        let mut h = tar::Header::new_gnu();
        h.set_path("dir").unwrap();
        h.set_entry_type(tar::EntryType::Directory);
        h.set_size(8 << 20);
        h.set_cksum();
        let mut raw = h.as_bytes().to_vec();
        raw.resize(raw.len() + (8 << 20) + 1024, 0);
        let a = d.path().join("dirdata.tar.zst");
        std::fs::write(&a, zstd::encode_all(&raw[..], 19).unwrap()).unwrap();
        let r = unpack(open_artifact(&a).unwrap().0, &releases(&d).join("out"), Limits::default());
        assert!(r.is_err_and(|e| e.0.contains("non-file")));

        // A releases folder others can write to is refused.
        use std::os::unix::fs::PermissionsExt;
        let shared = d.path().join("shared");
        std::fs::create_dir(&shared).unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o777)).unwrap();
        let a = archive(d.path(), &[E::File("x", b"1", 0o644)]);
        assert!(unpack(open_artifact(&a).unwrap().0, &shared.join("out"), Limits::default()).is_err());
        assert!(!shared.join("out").exists());
    }

    #[test]
    fn huge_hidden_headers_do_not_eat_memory() {
        // A GNU long-name entry claiming 256 MB of name: refused at the header budget,
        // long before the tar library could buffer it.
        let d = tmp();
        let mut h = tar::Header::new_gnu();
        h.as_old_mut().name[..13].copy_from_slice(b"././@LongLink");
        h.set_entry_type(tar::EntryType::GNULongName);
        h.set_size(256 << 20);
        h.set_cksum();
        let mut raw = h.as_bytes().to_vec();
        raw.resize(raw.len() + (256 << 20), b'a');
        let a = d.path().join("long.tar.zst");
        std::fs::write(&a, zstd::encode_all(&raw[..], 19).unwrap()).unwrap();
        let r = unpack(open_artifact(&a).unwrap().0, &releases(&d).join("out"), Limits::default());
        assert!(r.is_err_and(|e| e.0.contains("too large")), "long name accepted");
    }

    #[test]
    fn the_hash_is_of_the_bytes_unpacked_and_links_are_refused() {
        let d = tmp();
        let a = archive(d.path(), &[E::File("x", b"1", 0o644)]);
        let (_, h1) = open_artifact(&a).unwrap();
        assert!(h1.starts_with("blake3:") && h1.len() == 71);
        std::os::unix::fs::symlink(&a, d.path().join("link")).unwrap();
        assert!(open_artifact(&d.path().join("link")).is_err());
        assert!(open_artifact(d.path()).is_err());
    }

    #[test]
    fn the_fingerprint_is_blake3_of_the_archive_bytes_unpacked() {
        let d = tmp();
        let a = archive(d.path(), &[E::Dir("bin"), E::File("bin/app", b"payload", 0o644)]);
        let bytes = std::fs::read(&a).unwrap();
        let (f, h) = open_artifact(&a).unwrap();
        assert_eq!(h, format!("blake3:{}", blake3::hash(&bytes).to_hex()), "the hash is of the exact file bytes");
        unpack(f, &releases(&d).join("out"), Limits::default()).unwrap();
        assert_eq!(std::fs::read(releases(&d).join("out/bin/app")).unwrap(), b"payload", "and the bytes written are the archive's");
    }

    #[test]
    fn only_the_executable_bits_survive_the_archive_mode() {
        for (in_mode, want) in
            [(0o4755u32, 0o755u32), (0o2644u32, 0o644u32), (0o1644u32, 0o644u32), (0o745u32, 0o755u32), (0o600u32, 0o644u32), (0o700u32, 0o755u32), (0o666u32, 0o644u32)]
        {
            let (d, r) = try_unpack(&[E::File("f", b"x", in_mode)], Limits::default());
            r.unwrap();
            use std::os::unix::fs::PermissionsExt;
            let m = std::fs::metadata(releases(&d).join("out/f")).unwrap().permissions().mode() & 0o7777;
            assert_eq!(m, want, "mode {in_mode:o} → {m:o}, wanted {want:o}");
        }
    }

    #[test]
    fn the_modes_do_not_depend_on_the_umask() {
        // The umask is the whole process's, so the unpack runs in a child copy of this test
        // binary with a strict umask, never beside the other tests' threads.
        if let Some(dir) = std::env::var_os("GSHANK_UMASK_CHILD") {
            let d = PathBuf::from(dir);
            unsafe { libc::umask(0o077) };
            let r = unpack(open_artifact(&d.join("a.tar")).unwrap().0, &d.join("app/releases/out"), Limits::default());
            std::process::exit(if r.is_ok() { 0 } else { 1 });
        }
        let d = tmp();
        let a = archive(d.path(), &[E::Dir("bin"), E::File("bin/app", b"x", 0o700)]);
        std::fs::rename(&a, d.path().join("a.tar")).unwrap();
        releases(&d);
        let st = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "unpack::tests::the_modes_do_not_depend_on_the_umask", "--nocapture"])
            .env("GSHANK_UMASK_CHILD", d.path())
            .status()
            .unwrap();
        assert!(st.success(), "the unpack under umask 077 failed");
        use std::os::unix::fs::PermissionsExt;
        let m = |p: &str| std::fs::metadata(releases(&d).join("out").join(p)).unwrap().permissions().mode() & 0o7777;
        assert_eq!(m("bin"), 0o755, "folders keep their read access");
        assert_eq!(m("bin/app"), 0o755, "the app's read access is not umasked away");
    }

    #[test]
    fn bytes_that_are_not_zstd_or_tar_are_named() {
        let d = tmp();
        let a = d.path().join("x.tar.zst");
        std::fs::write(&a, b"not zstd at all").unwrap();
        let e = unpack(open_artifact(&a).unwrap().0, &releases(&d).join("out"), Limits::default()).unwrap_err().0;
        assert!(!e.is_empty(), "some reason");
        assert!(!releases(&d).join("out").exists());
        // And a valid tar that lists nothing: the empty release is named as such.
        let b = d.path().join("y.tar.zst");
        std::fs::write(&b, zstd::encode_all(&[0u8; 1024][..], 3).unwrap()).unwrap();
        let e = unpack(open_artifact(&b).unwrap().0, &releases(&d).join("out"), Limits::default()).unwrap_err().0;
        assert!(e.contains("empty"), "{e}");
    }

    #[test]
    fn a_special_entry_is_refused_and_leaves_nothing_behind() {
        let d = tmp();
        let mut h = tar::Header::new_gnu();
        h.set_path("pipe").unwrap();
        h.set_entry_type(tar::EntryType::Fifo);
        h.set_size(0);
        h.set_cksum();
        let mut raw = h.as_bytes().to_vec();
        raw.resize(raw.len() + 1024, 0);
        let a = d.path().join("spec.tar.zst");
        std::fs::write(&a, zstd::encode_all(&raw[..], 3).unwrap()).unwrap();
        let e = unpack(open_artifact(&a).unwrap().0, &releases(&d).join("out"), Limits::default()).unwrap_err().0;
        assert!(e.contains("not a regular file or folder"), "{e}");
        assert!(!releases(&d).join("out").exists());
    }

    #[test]
    fn the_releases_folder_must_be_real_and_privately_owned() {
        use std::os::unix::fs::PermissionsExt;
        // A link in place of releases/: refused.
        let d = tmp();
        let real = d.path().join("realrel");
        std::fs::create_dir_all(d.path().join("app")).unwrap();
        std::fs::create_dir(&real).unwrap();
        std::os::unix::fs::symlink(&real, d.path().join("app/releases")).unwrap();
        let a = archive(d.path(), &[E::File("x", b"1", 0o644)]);
        let e = unpack(open_artifact(&a).unwrap().0, &d.path().join("app/releases/out"), Limits::default()).unwrap_err().0;
        assert!(e.contains("owned by the receiver"), "{e}");
        // An app folder others can write: refused.
        let d = tmp();
        let r = releases(&d);
        std::fs::set_permissions(r.parent().unwrap(), std::fs::Permissions::from_mode(0o775)).unwrap();
        let a = archive(d.path(), &[E::File("x", b"1", 0o644)]);
        let e = unpack(open_artifact(&a).unwrap().0, &r.join("out"), Limits::default()).unwrap_err().0;
        assert!(e.contains("owned by root or the receiver"), "{e}");
        assert!(!r.join("out").exists());
    }
}
