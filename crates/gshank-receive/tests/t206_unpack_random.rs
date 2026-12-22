//! 1,500 random .tar.zst archives (files, folders, links, fifos, `..`, absolute paths,
//! duplicates, odd modes, sizes around the caps) unpacked against a small Limits: nothing
//! outside the release folder ever changes, an accepted release holds only plain files and
//! folders with the entry's own bytes, and any archive with a link, `..`, absolute path or
//! duplicate is refused.

use std::fs::File;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use gshank_receive::unpack::{Limits, open_artifact, unpack};

/// Small limits so the size caps are reached with a handful of bytes.
const LIM: Limits = Limits { max_entries: 10, max_total_bytes: 80, max_file_bytes: 32, max_path_len: 40 };

/// One draw from a xorshift state (the same recipe as gshank-receive's t81 test).
fn draw(x: &mut u64, n: usize) -> usize {
    *x ^= *x << 13;
    *x ^= *x >> 7;
    *x ^= *x << 17;
    (*x % n as u64) as usize
}

// ---- raw tar construction, the way t34_unpack_attacks.rs does it -------------

fn octal(dst: &mut [u8], val: u64) {
    let s = format!("{:0width$o}\0", val, width = dst.len() - 1);
    assert!(s.len() <= dst.len(), "field too wide for {val:?}");
    dst[..s.len()].copy_from_slice(s.as_bytes());
}

fn header(name: &[u8], typeflag: u8, mode: u32, size: u64, linkname: &[u8]) -> Vec<u8> {
    let mut h = tar::Header::new_gnu();
    let o = h.as_old_mut();
    assert!(name.len() <= 100 && linkname.len() <= 100);
    o.name[..name.len()].copy_from_slice(name);
    o.linkflag = [typeflag];
    octal(&mut o.mode, u64::from(mode));
    octal(&mut o.size, size);
    octal(&mut o.mtime, 0);
    o.linkname[..linkname.len()].copy_from_slice(linkname);
    h.set_cksum();
    h.as_bytes().to_vec()
}

/// A header plus its data block, zero-padded to a 512-byte multiple.
fn entry(h: Vec<u8>, data: &[u8]) -> Vec<u8> {
    let mut v = h;
    v.extend_from_slice(data);
    v.resize(v.len().div_ceil(512) * 512, 0);
    v
}

fn tar_bytes(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut v: Vec<u8> = parts.iter().flatten().copied().collect();
    v.extend(std::iter::repeat_n(0u8, 1024));
    v
}

// ---- the random archives ------------------------------------------------------

enum Kind {
    File(String, usize, u32),
    Dir(String),
    Symlink(String, String),
    Hardlink(String, String),
    Fifo(String),
}

const PARTS: &[&str] = &["a", "bb", "c-1", "tool", ".", "..", "", "z9", "dir"];

fn rand_path(xs: &mut u64) -> String {
    let n = 1 + draw(xs, 3);
    let p: Vec<String> = (0..n).map(|_| PARTS[draw(xs, PARTS.len())].to_string()).collect();
    let mut s = p.join("/");
    if draw(xs, 5) == 0 {
        s.insert(0, '/');
    }
    s
}

/// The path `unpack` would write to: a leading `/` and empty and `.` parts come off, and
/// any `..` makes the archive refusable.
fn safe_rel(p: &str) -> Option<String> {
    let mut out = Vec::new();
    for part in p.split('/') {
        match part {
            "" | "." => {}
            ".." => return None,
            n => out.push(n.to_string()),
        }
    }
    (!out.is_empty()).then(|| out.join("/"))
}

fn has_dotdot(p: &str) -> bool {
    p.split('/').any(|c| c == "..")
}

fn random_entries(xs: &mut u64) -> (Vec<Kind>, bool, bool, bool, bool) {
    let mut entries = Vec::new();
    let mut link = false;
    let mut dotdot = false;
    let mut abs = false;
    let mut dup = false;
    let mode = [0o644u32, 0o755, 0o4755, 0o2755, 0o1644, 0o777, 0o666, 0];
    let targets = ["/etc", "/etc/passwd", "../..", "a", "no-such"];
    let n = 1 + draw(xs, 8);
    for _ in 0..n {
        let name = if draw(xs, 4) == 0 && !entries.is_empty() {
            // Duplicate an earlier path, sometimes through a `./` spelling.
            dup = true;
            let e = &entries[draw(xs, entries.len())];
            let p = match e {
                Kind::File(p, _, _) | Kind::Dir(p) | Kind::Symlink(p, _) | Kind::Hardlink(p, _) | Kind::Fifo(p) => p.clone(),
            };
            if draw(xs, 2) == 0 { format!("./{p}") } else { p }
        } else {
            rand_path(xs)
        };
        if has_dotdot(&name) {
            dotdot = true;
        }
        if name.starts_with('/') {
            abs = true;
        }
        let kind = match draw(xs, 20) {
            0..=7 => Kind::File(name.clone(), draw(xs, 49), mode[draw(xs, mode.len())]),
            8..=11 => Kind::Dir(name.clone()),
            12..=15 => {
                link = true;
                Kind::Symlink(name.clone(), targets[draw(xs, targets.len())].to_string())
            }
            16..=17 => {
                link = true;
                Kind::Hardlink(name.clone(), targets[draw(xs, targets.len())].to_string())
            }
            18 => Kind::Fifo(name.clone()),
            _ => {
                link = true;
                Kind::Hardlink(name.clone(), "/etc/shadow".to_string())
            }
        };
        entries.push(kind);
    }
    (entries, link, dotdot, abs, dup)
}

fn scaffold() -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    let r = d.path().join("app/releases");
    std::fs::create_dir_all(&r).unwrap();
    for p in [d.path().join("app"), r] {
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    d
}

fn listing(p: &Path, exclude: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(p).unwrap().flatten() {
        let p = e.path();
        if p.starts_with(exclude) {
            continue;
        }
        if p.is_dir() {
            listing(&p, exclude, out);
        }
        out.push(p);
    }
}

fn walk(p: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(p).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() && !p.is_symlink() {
            walk(&p, out);
        }
        out.push(p);
    }
}

#[test]
fn random_hostile_archives_stay_inside_the_release_folder() {
    let mut xs: u64 = 0x9e3779b97f4a7c15;
    for i in 0..1500 {
        let d = scaffold();
        let dest = d.path().join("app/releases/out");
        // Sentinels next to the release folder: anything written outside it changes the
        // tempdir's listing or the sentinel's bytes.
        let sentinel = d.path().join("app/releases/sentinel");
        let sent_bytes = format!("s{i}");
        std::fs::write(&sentinel, &sent_bytes).unwrap();
        std::fs::create_dir(d.path().join("app/releases/sentdir")).unwrap();
        let (entries, link, dotdot, abs, dup) = random_entries(&mut xs);
        let parts: Vec<Vec<u8>> = entries
            .iter()
            .map(|k| match k {
                Kind::File(p, size, mode) => {
                    let data = vec![i as u8; *size];
                    entry(header(p.as_bytes(), b'0', *mode, data.len() as u64, b""), &data)
                }
                Kind::Dir(p) => entry(header(p.as_bytes(), b'5', 0o755, 0, b""), b""),
                Kind::Symlink(p, t) => entry(header(p.as_bytes(), b'l', 0o777, 0, t.as_bytes()), b""),
                Kind::Hardlink(p, t) => entry(header(p.as_bytes(), b'2', 0o644, 0, t.as_bytes()), b""),
                Kind::Fifo(p) => entry(header(p.as_bytes(), b'7', 0o644, 0, b""), b""),
            })
            .collect();
        let raw = tar_bytes(&parts);
        let a = d.path().join("a.tar.zst");
        std::fs::write(&a, zstd::encode_all(&raw[..], 3).unwrap()).unwrap();
        let mut before = Vec::new();
        listing(d.path(), &dest, &mut before);
        before.sort();
        let f: File = open_artifact(&a).unwrap().0;
        let r = unpack(f, &dest, LIM); // no panic

        // Nothing outside the release folder changed.
        let mut after = Vec::new();
        listing(d.path(), &dest, &mut after);
        after.sort();
        assert_eq!(before, after, "archive {i} wrote outside the release folder");
        assert_eq!(std::fs::read(&sentinel).unwrap(), sent_bytes.as_bytes(), "archive {i} touched the sentinel");

        if link || dotdot || abs || dup || entries.iter().any(|k| matches!(k, Kind::Fifo(_))) {
            assert!(r.is_err(), "archive {i} with a link, .., absolute path or duplicate was accepted");
            assert!(!dest.exists(), "archive {i} left a release folder behind");
        } else if let Ok(()) = r {
            // Only regular files and folders, no special bits, and the exact entry bytes.
            let mut files = Vec::new();
            walk(&dest, &mut files);
            for p in &files {
                let m = std::fs::symlink_metadata(p).unwrap();
                assert!(m.is_file() || m.is_dir(), "archive {i} left a non plain entry {p:?}");
                assert_eq!(m.mode() & 0o7000, 0, "archive {i} kept special bits on {p:?}");
            }
            for k in &entries {
                if let Kind::File(p, size, _) = k {
                    let rel = safe_rel(p).unwrap();
                    let got = std::fs::read(dest.join(&rel)).unwrap();
                    assert_eq!(got, vec![i as u8; *size], "archive {i}: the bytes of {rel:?} changed");
                }
            }
        }
    }
}
