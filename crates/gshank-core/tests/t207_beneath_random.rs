//! `read_beneath`/`remove_beneath` over 300 random trees. A plain reference walks the parts
//! one by one: `..` steps up and fails if it would leave the base, any symlink met on the
//! way fails, and the end must be a regular file (at most `max` bytes for a read).
//! `read_beneath` must agree with the reference every time, and `remove_beneath` must never
//! remove anything the reference can't reach.

use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use gshank_core::fsutil::{open_base_dir, read_beneath, remove_beneath};

/// One draw from a xorshift state (the same recipe as gshank-receive's t81 test).
fn draw(x: &mut u64, n: usize) -> usize {
    *x ^= *x << 13;
    *x ^= *x >> 7;
    *x ^= *x << 17;
    (*x % n as u64) as usize
}

/// What the final name is, after a walk that failed nowhere.
#[derive(PartialEq, Debug)]
enum End {
    File,
    Link,
    Dir,
    Missing,
}

/// The plain reference: walk `rel` under `base` without following symlinks. `..` may step
/// up but never out of `base`; any symlink or non-folder met before the last name fails.
/// The parts are taken literally from the string, as the kernel's resolver sees them
/// (`Path::components` would quietly drop a trailing `.`).
fn walk(base: &Path, rel: &Path) -> Result<(PathBuf, End), ()> {
    let parts: Vec<&str> = rel.to_str().unwrap().split('/').collect();
    let mut cur = base.to_path_buf();
    for (i, part) in parts.iter().enumerate() {
        let is_last = i + 1 == parts.len();
        match *part {
            "" => continue,
            "." => {}
            ".." => {
                if cur == *base {
                    return Err(());
                }
                cur.pop();
                continue; // a parent of a folder already walked is a folder
            }
            n => cur = cur.join(n),
        }
        let m = std::fs::symlink_metadata(&cur).map_err(|_| ())?;
        if !is_last && (m.file_type().is_symlink() || !m.is_dir()) {
            return Err(());
        }
    }
    let end = match std::fs::symlink_metadata(&cur) {
        Err(_) => End::Missing,
        Ok(m) => {
            let t = m.file_type();
            if t.is_symlink() {
                End::Link
            } else if t.is_dir() {
                End::Dir
            } else {
                End::File
            }
        }
    };
    Ok((cur, end))
}

/// Everything under `root` (including outside the base), skipping at most one path.
fn listing(root: &Path, skip: Option<&Path>, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(root).unwrap().flatten() {
        let p = e.path();
        if skip.is_some_and(|s| p == s) {
            continue;
        }
        if p.is_dir() && !p.is_symlink() {
            listing(&p, skip, out);
        }
        out.push(p);
    }
}

#[test]
fn beneath_agrees_with_the_plain_reference_on_random_trees() {
    for i in 0..300u64 {
        let d = tempfile::tempdir().unwrap();
        let mut xs = 0x243f6a8885a308d3u64.wrapping_mul(31).wrapping_add(i);
        // Outside the base: two files and one folder, reachable only through links.
        std::fs::write(d.path().join("outside1.txt"), b"OUT1").unwrap();
        std::fs::write(d.path().join("outside2.txt"), b"OUT2").unwrap();
        std::fs::create_dir_all(d.path().join("outside")).unwrap();
        std::fs::write(d.path().join("outside/inner.txt"), b"OUT3").unwrap();

        // A random tree of 1-12 folders, files and symlinks.
        let base = d.path().join("base");
        std::fs::create_dir_all(&base).unwrap();
        let mut names: Vec<String> = Vec::new();
        for j in 0..(1 + draw(&mut xs, 12)) {
            let name = format!("n{j}");
            match draw(&mut xs, 10) {
                0..=3 => std::fs::create_dir_all(base.join(&name)).unwrap(),
                4..=7 => std::fs::write(base.join(&name), vec![j as u8; draw(&mut xs, 2001)]).unwrap(),
                _ => {
                    let target = match draw(&mut xs, 6) {
                        0 if !names.is_empty() => base.join(&names[draw(&mut xs, names.len())]),
                        1 => PathBuf::from(".."),
                        2 => PathBuf::from("../outside1.txt"),
                        3 => d.path().join("outside2.txt"), // an absolute path outside
                        4 => PathBuf::from("../outside"),
                        _ => PathBuf::from("missing-target"),
                    };
                    symlink(&target, base.join(&name)).unwrap();
                }
            };
            names.push(name);
        }
        let b = open_base_dir(&base).unwrap();
        let max = 1000u64;

        // 50 random paths made of the tree's names, `.`, `..` and a missing name.
        let pool: Vec<String> = names.iter().cloned().chain([".".to_string(), "..".to_string(), "missing".to_string()]).collect();
        for _ in 0..50 {
            let p: PathBuf = (0..(1 + draw(&mut xs, 3))).map(|_| pool[draw(&mut xs, pool.len())].as_str()).collect::<Vec<_>>().join("/").into();

            // The read must agree with the reference.
            let want = match walk(&base, &p) {
                Ok((f, End::File)) if f.metadata().unwrap().len() <= max => Some(std::fs::read(&f).unwrap()),
                _ => None,
            };
            match (want, read_beneath(&b, &p, max)) {
                (Some(w), Ok(g)) => assert_eq!(g, w, "tree {i}: read of {p:?} differs from the reference"),
                (None, Err(_)) => {}
                (w, r) => panic!("tree {i}: read of {p:?} is {r:?} but the reference says {w:?}"),
            }

            // A removal may take at most the final name when it is a file or a link.
            let can_drop = match walk(&base, &p) {
                Ok((f, End::File | End::Link)) => Some(f),
                _ => None,
            };
            let mut before = Vec::new();
            listing(d.path(), can_drop.as_deref(), &mut before);
            let r = remove_beneath(&b, &p);
            let mut after = Vec::new();
            listing(d.path(), can_drop.as_deref(), &mut after);
            before.sort();
            after.sort();
            match can_drop {
                Some(f) => {
                    assert!(!f.exists(), "tree {i}: {p:?} could be removed but is still there ({r:?})");
                    assert_eq!(before, after, "tree {i}: removing {p:?} changed more than the file itself");
                }
                None => {
                    assert_eq!(before, after, "tree {i}: removing {p:?} ({r:?}) touched something the reference can't reach");
                }
            }
        }
        // Nothing outside the base ever changed.
        assert_eq!(std::fs::read(d.path().join("outside1.txt")).unwrap(), b"OUT1");
        assert_eq!(std::fs::read(d.path().join("outside2.txt")).unwrap(), b"OUT2");
        assert_eq!(std::fs::read(d.path().join("outside/inner.txt")).unwrap(), b"OUT3");
    }
}
