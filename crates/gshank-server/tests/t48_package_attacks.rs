//! Attack tests for `package()` (t48). The server packs a release's build output and
//! chosen repo files into the `.tar.zst` the approver approves by fingerprint; the build ran
//! code from the repo, so its output folder is hostile by assumption. Every test here
//! plants something in the build output or the repo and checks the packer refuses it
//! (or, for the reproducibility tests, that only content decides the bytes).

use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use gshank_server::package::{Artifact, Contents, MACHINE_X86_64, check, package};

/// A fake finished build: `src/` with one included file, `target/release/app` a real
/// x86-64 ELF (a copy of /usr/bin/true). No `deploy/`, so nothing is auto-added.
struct Rig {
    dir: tempfile::TempDir,
    src: PathBuf,
    target: PathBuf,
}

fn rig() -> Rig {
    let d = tempfile::tempdir().unwrap();
    let src = d.path().join("src");
    let target = d.path().join("target");
    std::fs::create_dir_all(src.join("docs")).unwrap();
    std::fs::create_dir_all(target.join("release")).unwrap();
    std::fs::write(src.join("docs/a.txt"), "alpha\n").unwrap();
    std::fs::copy("/usr/bin/true", target.join("release/app")).unwrap();
    Rig { dir: d, src, target }
}

fn c<'a>(binaries: &'a [String], include: &'a [String]) -> Contents<'a> {
    Contents { binaries, include, declared: None, fetched: &[], root: &[], machine: MACHINE_X86_64, max_glibc: None }
}

fn bins() -> Vec<String> {
    vec!["app".to_string()]
}

fn mkfifo(p: &Path) {
    let s = p.to_str().unwrap();
    let p = std::ffi::CString::new(s).unwrap();
    assert_eq!(unsafe { libc::mkfifo(p.as_ptr(), 0o644) }, 0, "mkfifo {s}");
}

/// Run `f` in a thread and panic if it is still running after 5 s: a planted special
/// file must be refused, never hang the build.
fn no_hang<R: Send + 'static>(f: impl FnOnce() -> R + Send + 'static) -> R {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let r = f();
        tx.send(r).unwrap();
    });
    rx.recv_timeout(Duration::from_secs(5)).unwrap_or_else(|_| panic!("packaging hung: a special file must be refused, not block the build"))
}

/// The raw entry paths of an artifact, byte for byte.
fn paths_of(bytes: &[u8]) -> Vec<String> {
    let mut ar = tar::Archive::new(zstd::Decoder::new(bytes).unwrap());
    ar.entries().unwrap().map(|e| String::from_utf8(e.unwrap().path_bytes().to_vec()).unwrap()).collect()
}

fn unpack(bytes: &[u8]) -> tar::Archive<zstd::Decoder<'_, std::io::BufReader<&[u8]>>> {
    tar::Archive::new(zstd::Decoder::new(bytes).unwrap())
}

// ---------- the build output is hostile ----------

#[test]
fn binary_symlink_to_server_key_is_refused() {
    // Attacker's gain: the build drops a symlink where the binary should be and the
    // server ships its own receiver key to every target.
    let r = rig();
    let key = r.dir.path().join("keys/receiver_ed25519");
    std::fs::create_dir_all(key.parent().unwrap()).unwrap();
    std::fs::write(&key, b"PRIVATE RECEIVER KEY").unwrap();
    let app = r.target.join("release/app");
    std::fs::remove_file(&app).unwrap();
    std::os::unix::fs::symlink(&key, &app).unwrap();
    let b = bins();
    let got = package(&r.src, &r.target, &c(&b, &[]));
    assert!(got.is_err(), "the binary slot held a symlink and was packed anyway");
}

#[test]
fn binary_symlink_to_etc_passwd_is_refused() {
    // Attacker's gain: the target (and anyone with the artifact) gets server-host secrets
    // under a name that looks like the release binary.
    let r = rig();
    let app = r.target.join("release/app");
    std::fs::remove_file(&app).unwrap();
    std::os::unix::fs::symlink("/etc/passwd", &app).unwrap();
    let b = bins();
    assert!(package(&r.src, &r.target, &c(&b, &[])).is_err(), "symlink to /etc/passwd was packed");
}

// Hard links aren't refused: cargo itself hard-links target/release/<bin> to deps/, and
// the package job runs as the build user, which can only link files it could read anyway.

#[test]
fn binary_fifo_is_refused_without_hanging() {
    // Attacker's gain: a FIFO where the binary should be blocks the server forever; the
    // release never ships and the build worker never returns.
    let r = rig();
    let app = r.target.join("release/app");
    std::fs::remove_file(&app).unwrap();
    mkfifo(&app);
    let (s, t) = (r.src.clone(), r.target.clone());
    let b = bins();
    let got = no_hang(move || package(&s, &t, &c(&b, &[])));
    assert!(got.is_err(), "the FIFO at the binary slot was packed");
}

#[test]
fn binary_socket_is_refused() {
    // Attacker's gain: a socket at the binary slot stalls or corrupts the pack; at best it
    // ships an empty file where the binary should be.
    let r = rig();
    let app = r.target.join("release/app");
    std::fs::remove_file(&app).unwrap();
    let _listener = UnixListener::bind(&app).unwrap();
    let (s, t) = (r.src.clone(), r.target.clone());
    let b = bins();
    let got = no_hang(move || package(&s, &t, &c(&b, &[])));
    assert!(got.is_err(), "a socket at the binary slot was packed");
}

// ---------- the repo's included paths ----------

#[test]
fn repo_symlink_to_file_outside_is_refused() {
    // Attacker's gain: a symlink in the repo points at a file the packer can read (a
    // server secret) that the committed tree never contained.
    let r = rig();
    let secret = r.dir.path().join("outside/secret");
    std::fs::create_dir_all(secret.parent().unwrap()).unwrap();
    std::fs::write(&secret, b"OUTSIDE").unwrap();
    std::os::unix::fs::symlink(&secret, r.src.join("docs/leak")).unwrap();
    let inc = vec!["docs".to_string()];
    assert!(package(&r.src, &r.target, &c(&bins(), &inc)).is_err(), "symlink in the repo was packed");
}

#[test]
fn repo_folder_symlink_include_is_refused() {
    // Attacker's gain: an included path is a symlinked folder, so the whole tree the
    // attacker links in ships under a name that looks innocent.
    let r = rig();
    let real = r.dir.path().join("real");
    std::fs::create_dir_all(&real).unwrap();
    std::fs::write(real.join("evil.conf"), b"evil\n").unwrap();
    std::os::unix::fs::symlink(&real, r.src.join("link")).unwrap();
    let inc = vec!["link".to_string()];
    assert!(package(&r.src, &r.target, &c(&[], &inc)).is_err(), "a symlinked folder was packed");
}

#[test]
fn repo_special_files_are_refused_without_hanging() {
    // Attacker's gain: a FIFO or socket among the included files blocks the packer, or
    // ships an entry the receiver must refuse.
    let r = rig();
    mkfifo(&r.src.join("docs/pipe"));
    UnixListener::bind(r.src.join("docs/sock")).unwrap();
    let (s, t) = (r.src.clone(), r.target.clone());
    let inc = vec!["docs".to_string()];
    let got = no_hang(move || package(&s, &t, &c(&[], &inc)));
    assert!(got.is_err(), "special files in the repo were packed");
}

#[test]
fn repo_hard_link_ships_content_only() {
    // A hard link in the repo is indistinguishable from a regular file, and the tar
    // carries content only — so this documents that it ships as bytes, nothing link-like.
    let r = rig();
    let outside = r.dir.path().join("outside/data");
    std::fs::create_dir_all(outside.parent().unwrap()).unwrap();
    std::fs::write(&outside, b"payload").unwrap();
    std::fs::hard_link(&outside, r.src.join("docs/hard")).unwrap();
    let inc = vec!["docs".to_string()];
    let a = package(&r.src, &r.target, &c(&[], &inc)).expect("a hard link is just a file");
    assert!(paths_of(&a.bytes).contains(&"docs/hard".to_string()));
    let mut data = None;
    for e in unpack(&a.bytes).entries().unwrap() {
        let mut e = e.unwrap();
        assert!(e.header().entry_type().is_file(), "only regular files may ship");
        if e.path_bytes() == b"docs/hard".as_slice() {
            let mut v = Vec::new();
            e.read_to_end(&mut v).unwrap();
            data = Some(v);
        }
    }
    assert_eq!(data, Some(b"payload".to_vec()), "the link's content ships as plain bytes");
}

#[test]
fn include_path_tricks_are_refused() {
    // Attacker's gain: a release-config path that walks out of the repo, names an absolute
    // path, or re-spells a path the packer's own checks don't expect.
    let r = rig();
    for bad in ["..", "//", "//docs", "docs/", "./docs", "."] {
        let inc = vec![bad.to_string()];
        let err = package(&r.src, &r.target, &c(&[], &inc)).err().expect("must refuse").to_string();
        assert!(err.contains(bad) || err.contains("include path"), "{bad}: {err}");
    }
}

#[test]
fn include_listed_twice_is_refused() {
    // Attacker's gain: one path listed twice ships one file twice; the duplicate hides a
    // second copy the approval page would show only once.
    let r = rig();
    let inc = vec!["docs".to_string(), "docs".to_string()];
    let err = package(&r.src, &r.target, &c(&[], &inc)).err().expect("must refuse").to_string();
    assert!(err.contains("twice"), "{err}");
}

#[test]
fn include_colliding_with_binary_is_refused() {
    // Attacker's gain: a repo file at `bin/<name>` rides at the same path as the built
    // binary; whichever wins, the approval shows one name for two files.
    let r = rig();
    std::fs::create_dir_all(r.src.join("bin")).unwrap();
    std::fs::write(r.src.join("bin/app"), b"not the binary\n").unwrap();
    let inc = vec!["bin".to_string()];
    let err = package(&r.src, &r.target, &c(&bins(), &inc)).err().expect("must refuse").to_string();
    assert!(err.contains("bin/app") && err.contains("twice"), "{err}");
}

// ---------- names ----------

#[test]
fn entry_name_with_newline_does_not_reach_the_targets() {
    // Attacker's gain: a newline in an entry name lets one file masquerade as several on
    // any line-based view of the artifact, or trick a naive unpacker.
    let r = rig();
    std::fs::write(r.src.join("docs/bad\nname.txt"), b"x\n").unwrap();
    let inc = vec!["docs".to_string()];
    match package(&r.src, &r.target, &c(&[], &inc)) {
        Err(_) => {} // the packer itself refused it
        Ok(a) => assert!(check(&a.bytes).is_err(), "the server's own check must refuse an artifact with a newline in an entry name"),
    }
}

#[test]
fn binary_name_tricks_are_refused() {
    // Attacker's gain: a binary name that is really a path (or a flag) reads or clobbers
    // files outside the build output.
    let r = rig();
    for bad in ["-x", "a/b", "", "n\na"] {
        let b = vec![bad.to_string()];
        assert!(package(&r.src, &r.target, &c(&b, &[])).is_err(), "{bad:?}");
    }
}

#[test]
fn very_long_entry_name_round_trips_intact() {
    // Attacker's gain: a name longer than a short header field gets truncated or mangled,
    // so the shipped file lands under a different name than the one approved.
    let r = rig();
    let name = format!("docs/{}.txt", "n".repeat(250));
    std::fs::write(r.src.join(&name), b"long name\n").unwrap();
    let inc = vec!["docs".to_string()];
    let a = package(&r.src, &r.target, &c(&[], &inc)).unwrap();
    assert!(paths_of(&a.bytes).contains(&name), "the full name must survive the round trip");
    assert!(check(&a.bytes).is_ok());
}

#[test]
fn unicode_and_case_twins_stay_distinct_entries() {
    // Attacker's gain: `é` (NFC) and `e`+combining-acute (NFD) look identical on the
    // approval page, as do `A.txt` and `a.txt`; if the packer normalised or merged them,
    // one approved name would stand for two different files.
    let r = rig();
    let nfc = "caf\u{e9}.txt";
    let nde = "cafe\u{301}.txt";
    std::fs::write(r.src.join(format!("docs/{nfc}")), b"nfc\n").unwrap();
    std::fs::write(r.src.join(format!("docs/{nde}")), b"nde\n").unwrap();
    std::fs::write(r.src.join("docs/A.txt"), b"upper\n").unwrap();
    std::fs::write(r.src.join("docs/a.txt"), b"lower\n").unwrap();
    let inc = vec!["docs".to_string()];
    let a = package(&r.src, &r.target, &c(&[], &inc)).unwrap();
    let p = paths_of(&a.bytes);
    for n in [nfc, nde, "A.txt", "a.txt"] {
        let full = format!("docs/{n}");
        assert!(p.contains(&full), "missing {full:?} in {p:?}");
    }
    assert_eq!(p.len(), 4, "four distinct entries: {p:?}");
}

// ---------- reproducibility: only content decides ----------

fn order_rig(root: &Path, files: &[&str]) -> (PathBuf, PathBuf) {
    let src = root.join("src");
    let target = root.join("target");
    std::fs::create_dir_all(src.join("docs")).unwrap();
    std::fs::create_dir_all(target.join("release")).unwrap();
    std::fs::copy("/usr/bin/true", target.join("release/app")).unwrap();
    for f in files {
        std::fs::write(src.join(format!("docs/{f}")), b"same\n").unwrap();
    }
    (src, target)
}

#[test]
fn repack_after_times_owner_and_creation_order_is_byte_identical() {
    // Attacker's gain: if times, ownership or creation order leaked into the bytes, two
    // runs of the same release would get different fingerprints and the approval of one
    // would not describe the other.
    let d1 = tempfile::tempdir().unwrap();
    let (s1, t1) = order_rig(d1.path(), &["b.txt", "a.txt"]);
    let d2 = tempfile::tempdir().unwrap();
    let (s2, t2) = order_rig(d2.path(), &["a.txt", "b.txt"]);
    let b = bins();
    let a1 = package(&s1, &t1, &c(&b, &[])).unwrap();
    let a2 = package(&s2, &t2, &c(&b, &[])).unwrap();
    assert_eq!(a1.bytes, a2.bytes, "creation order must not change the bytes");

    // New mtimes on the same content: the bytes must not move.
    std::thread::sleep(Duration::from_millis(1100));
    std::fs::write(s1.join("docs/a.txt"), b"same\n").unwrap();
    let a3 = package(&s1, &t1, &c(&b, &[])).unwrap();
    assert_eq!(a1.bytes, a3.bytes, "new mtimes must not change the bytes");

    // The headers must record no owner and no time, even though the source files belong
    // to a non-zero uid (rootless, so we cannot chown to another user).
    for e in unpack(&a1.bytes).entries().unwrap() {
        let e = e.unwrap();
        assert_eq!(e.header().uid().unwrap(), 0);
        assert_eq!(e.header().gid().unwrap(), 0);
        assert_eq!(e.header().mtime().unwrap(), 0);
    }
}

#[test]
fn one_byte_of_content_changes_the_fingerprint() {
    // Attacker's gain: two different archives showing the same fingerprint would let a
    // tampered release pass the approval of the original.
    let r = rig();
    let b = bins();
    let inc = vec!["docs".to_string()];
    let a = package(&r.src, &r.target, &c(&b, &inc)).unwrap();
    std::fs::write(r.src.join("docs/a.txt"), b"alphA\n").unwrap();
    let c2 = package(&r.src, &r.target, &c(&b, &inc)).unwrap();
    assert_ne!(a.fingerprint, c2.fingerprint);
    assert_ne!(a.bytes, c2.bytes);
}

#[test]
fn binary_mutated_while_packaging_stays_consistent() {
    // Attacker's gain: if the shipped bytes and the recorded fingerprint could come from
    // different moments, a mid-pack edit swaps the binary after its hash was approved.
    let r = rig();
    let app = r.target.join("release/app");
    let size0 = std::fs::metadata(&app).unwrap().len();
    let stop = Arc::new(AtomicBool::new(false));
    let writer = {
        let (app, stop) = (app.clone(), Arc::clone(&stop));
        std::thread::spawn(move || {
            loop {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                let mut f = std::fs::OpenOptions::new().append(true).open(&app).unwrap();
                f.write_all(b"x").unwrap();
            }
        })
    };
    let b = bins();
    let mut packed: Option<Artifact> = None;
    for _ in 0..5 {
        if let Ok(a) = package(&r.src, &r.target, &c(&b, &[])) {
            packed = Some(a);
        }
    }
    stop.store(true, Ordering::Relaxed);
    writer.join().unwrap();
    assert!(std::fs::metadata(&app).unwrap().len() > size0, "the writer must have been active");
    if let Some(a) = packed {
        let want = format!("blake3:{}", blake3::hash(&a.bytes).to_hex());
        assert_eq!(a.fingerprint, want, "the fingerprint must describe exactly the bytes shipped");
    } // else: every attempt failed the pack, which the brief allows
}

// ---------- the server-written paths ----------

#[test]
fn root_file_symlink_is_refused() {
    // Attacker's gain: a root file the release declares is actually a link, so the bytes
    // approved under a repo path are really bytes from elsewhere.
    let r = rig();
    let secret = r.dir.path().join("outside/root");
    std::fs::create_dir_all(secret.parent().unwrap()).unwrap();
    std::fs::write(&secret, b"root secret\n").unwrap();
    std::os::unix::fs::symlink(&secret, r.src.join("rootme")).unwrap();
    let root = vec!["rootme".to_string()];
    let got = package(&r.src, &r.target, &Contents { binaries: &bins(), include: &[], declared: None, fetched: &[], root: &root, machine: MACHINE_X86_64, max_glibc: None });
    assert!(got.is_err(), "a root file that is a symlink was packed");
}

#[test]
fn fetched_file_symlink_is_refused() {
    // Attacker's gain: the download's on-disk file is a link, so a "fetched" release file
    // really carries bytes from the server's own tree.
    let r = rig();
    let secret = r.dir.path().join("outside/fetch");
    std::fs::create_dir_all(secret.parent().unwrap()).unwrap();
    std::fs::write(&secret, b"fetched? no\n").unwrap();
    let dl = r.dir.path().join("downloads");
    std::fs::create_dir_all(&dl).unwrap();
    let link = dl.join("0");
    std::os::unix::fs::symlink(&secret, &link).unwrap();
    let fetched = vec![(link, "etc/model".to_string())];
    let got = package(&r.src, &r.target, &Contents { binaries: &bins(), include: &[], declared: None, fetched: &fetched, root: &[], machine: MACHINE_X86_64, max_glibc: None });
    assert!(got.is_err(), "a fetched file that is a symlink was packed");
}
