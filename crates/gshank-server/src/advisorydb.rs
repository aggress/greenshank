//! The advisories a Cargo.lock change is judged against (the reading part): RUSTSEC
//! files from cargo-deny's advisory database folders, read only for the crates a change
//! names. [`marks`] is what the approval page shows next to each change.
//!
//! Layout: `root` holds one folder per database (cargo-deny's `advisory-dbs`, e.g.
//! `github.com-a946fc29ac602819`), each with `crates/<crate>/RUSTSEC-YYYY-NNNN.md`.

use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use crate::lockfix::{Advisory, LockChange, fixes, lock_changes, parse_advisory};

/// The largest advisory file read, in bytes; a bigger one is skipped.
pub const MAX_ADVISORY: u64 = 64 * 1024;

/// Every advisory for a crate in `crates`, from each database folder directly under `root`,
/// sorted by `id`, one per `id` (the first database folder, in name order, wins).
///
/// - `Err` when `root` can't be listed, or holds no database folder (even when `crates` is
///   empty). A database folder is a
///   real directory (not a symlink) whose name doesn't start with `.`; anything else under
///   `root` is ignored.
/// - A crate name is used as a path only when it is non-empty and every character is an
///   ASCII letter, digit, `-` or `_`; any other name is skipped.
/// - `<db>/crates` and `<db>/crates/<crate>` are each skipped when missing or not a real
///   directory (a symlink or a file). In the crate folder, a file is read when its name
///   starts `RUSTSEC-` and ends `.md`, it is a regular file (not a symlink) and at most
///   [`MAX_ADVISORY`] bytes. A file that is not UTF-8, that
///   [`parse_advisory`](crate::lockfix::parse_advisory) refuses, or whose `package` is not
///   that crate, is skipped: a damaged or misfiled advisory never marks a change.
/// - Any other I/O error (an unreadable folder or file) is `Err` naming the path.
///
/// Folders are checked and then listed by path, so one swapped for a symlink in between is
/// followed; files are opened without following. The database is the server's own.
pub fn load(root: &Path, crates: &BTreeSet<String>) -> Result<Vec<Advisory>, String> {
    let err = |p: &Path, e: std::io::Error| format!("reading {}: {e}", p.display());
    let mut out: Vec<Advisory> = Vec::new();
    for db in database_folders(root)? {
        let crates_dir = db.join("crates");
        if !real_dir(&crates_dir)? {
            continue;
        }
        for name in crates.iter().filter(|n| plain_crate_name(n)) {
            let dir = crates_dir.join(name);
            if !real_dir(&dir)? {
                continue;
            }
            // In name order, so two files with one id in a folder always keep the same one.
            let mut files = Vec::new();
            for entry in fs::read_dir(&dir).map_err(|e| err(&dir, e))? {
                let name = entry.map_err(|e| err(&dir, e))?.file_name();
                if name.to_str().is_some_and(|n| n.starts_with("RUSTSEC-") && n.ends_with(".md")) {
                    files.push(dir.join(name));
                }
            }
            files.sort();
            for path in files {
                // O_NOFOLLOW, O_NONBLOCK and fstat: a symlink or a FIFO, even one swapped in, is never read.
                let f = match fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(&path) {
                    Ok(f) => f,
                    Err(e) if e.raw_os_error() == Some(libc::ELOOP) => continue,
                    Err(e) => return Err(err(&path, e)),
                };
                let meta = f.metadata().map_err(|e| err(&path, e))?;
                if !meta.is_file() || meta.len() > MAX_ADVISORY {
                    continue;
                }
                let mut bytes = Vec::new();
                f.take(MAX_ADVISORY + 1).read_to_end(&mut bytes).map_err(|e| err(&path, e))?;
                let Ok(text) = String::from_utf8(bytes) else { continue };
                match parse_advisory(&text) {
                    Ok(a) if a.package == *name && !out.iter().any(|o| o.id == a.id) => out.push(a),
                    _ => {}
                }
            }
        }
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(out)
}

/// Each change from the Cargo.lock text `old` to `new` ([`lock_changes`](crate::lockfix::lock_changes)
/// order), with the ids of the advisories it fixes ([`fixes`](crate::lockfix::fixes)), the
/// advisories read by [`load`] for the changed crates' names only (an unchanged crate's
/// folder is never read). With no changes, `root` is
/// never read. `Err` when either lock is refused or [`load`] fails.
pub fn marks(old: &str, new: &str, root: &Path) -> Result<Vec<(LockChange, Vec<String>)>, String> {
    let changes = lock_changes(old, new)?;
    if changes.is_empty() {
        return Ok(Vec::new());
    }
    let names: BTreeSet<String> = changes.iter().map(|c| c.name.clone()).collect();
    let advisories = load(root, &names)?;
    Ok(changes
        .into_iter()
        .map(|c| {
            let f = fixes(&c, &advisories);
            (c, f)
        })
        .collect())
}

/// The database folders directly under `root`: real directories (not symlinks) whose name
/// doesn't start with `.`, in name order. `Err` when `root` can't be listed or holds none.
fn database_folders(root: &Path) -> Result<Vec<PathBuf>, String> {
    let mut dbs = Vec::new();
    for entry in fs::read_dir(root).map_err(|e| format!("listing {}: {e}", root.display()))? {
        let entry = entry.map_err(|e| format!("listing {}: {e}", root.display()))?;
        if !entry.file_name().to_string_lossy().starts_with('.') && real_dir(&entry.path())? {
            dbs.push(entry.path());
        }
    }
    dbs.sort();
    if dbs.is_empty() {
        return Err(format!("{}: no database folder", root.display()));
    }
    Ok(dbs)
}

/// Whether the path is a real directory, not a symlink to one; a missing path is not, and
/// any other error is `Err`.
fn real_dir(p: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(p) {
        Ok(m) => Ok(m.file_type().is_dir()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("reading {}: {e}", p.display())),
    }
}

/// True when the name may be used as a path: non-empty, every character an ASCII letter,
/// digit, `-` or `_`.
fn plain_crate_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
