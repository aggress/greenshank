//! Attack tests for `snapshot`/`restore` (task t41), through the public API only.
//!
//! These run as an ordinary user. The public entry points are gated on the snapshot folder
//! being root-owned, which an ordinary user cannot fake, so in this sandbox every
//! snapshot/restore call is refused at that gate and the per-attack checks are reached only
//! on a real target (they are unit-tested there in `src/snapshot.rs`). The tests below are
//! therefore written so their assertions hold in both worlds: an attack must either be
//! refused with nothing touched, or (where the code handles it safely) round-trip with the
//! data intact and no system file followed.

use std::ffi::CString;

use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};

use gshank_receive::Refused;
use gshank_receive::snapshot::{FileRecord, Owner, Record, open_dir, restore, snapshot};

const NOW: i64 = 1000;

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

/// A refusal's message, or panic (an attack that was not refused).
fn refused(r: Result<impl std::fmt::Debug, Refused>) -> String {
    r.unwrap_err().0
}

fn snap_refusal(w: &World, state: &[PathBuf]) -> String {
    refused(snapshot(&w.snap, state, me(), NOW))
}

fn rest_refusal(w: &World, state: &[PathBuf]) -> String {
    refused(restore(&w.snap, state, me(), NOW))
}

fn failed_count(data: &Path) -> usize {
    std::fs::read_dir(data).unwrap().filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().ends_with(".failed")).count()
}

/// A snapshot that must be refused, whatever the reason: every target unchanged, nothing
/// set aside, no system file touched.
fn snap_must_refuse(w: &World, state: &[PathBuf], targets: &[&Path]) {
    let before: Vec<Vec<u8>> = targets.iter().map(|t| std::fs::read(t).unwrap()).collect();
    let msg = snap_refusal(w, state);
    for (t, b) in targets.iter().zip(&before) {
        assert_eq!(std::fs::read(t).unwrap(), *b, "{t:?} changed by a refused snapshot: {msg}");
    }
    assert_eq!(failed_count(&w.data), 0, "{msg}: something was set aside");
}

/// A snapshot/restore the code may legitimately succeed with: in that case the data must
/// round-trip intact; if it is refused instead, nothing may be touched.
fn roundtrip_safe(w: &World, state: &[PathBuf], targets: &[&Path]) {
    let before: Vec<Vec<u8>> = targets.iter().map(|t| std::fs::read(t).unwrap()).collect();
    match snapshot(&w.snap, state, me(), NOW) {
        Err(e) => {
            for (t, b) in targets.iter().zip(&before) {
                assert_eq!(std::fs::read(t).unwrap(), *b, "{t:?} changed by a refused snapshot: {}", e.0);
            }
            assert_eq!(failed_count(&w.data), 0, "{}: something was set aside", e.0);
        }
        Ok(r) => {
            for t in targets {
                std::fs::write(t, b"t41 tampered after the snapshot").unwrap();
            }
            restore(&w.snap, state, me(), r.taken).expect("a snapshot that was allowed must restore");
            for (t, b) in targets.iter().zip(&before) {
                assert_eq!(std::fs::read(t).unwrap(), *b, "{t:?} did not round-trip");
            }
        }
    }
}

/// A `record.json` an editor of the snapshot folder would plant.
fn crafted_record(state: &Path, taken: i64) -> Record {
    let body = b"pwned";
    Record {
        taken,
        owner_uid: me().uid,
        state: vec![state.to_path_buf()],
        files: vec![FileRecord {
            state: state.to_path_buf(),
            name: state.file_name().unwrap().to_string_lossy().into_owned(),
            copy: "0-x".into(),
            size: body.len() as u64,
            mode: 0o644,
            gid: me().gid,
            blake3: blake3::hash(body).to_hex().to_string(),
        }],
    }
}

fn plant_record(w: &World, state: &Path, taken: i64) {
    std::fs::create_dir_all(w.snap.join("current")).unwrap();
    std::fs::write(w.snap.join("current/record.json"), serde_json::to_vec(&crafted_record(state, taken)).unwrap()).unwrap();
}

// ---- open_dir: the folder walk the public API reaches directly ----------------------

#[test]
fn open_dir_refuses_every_form_of_link_or_odd_path() {
    // If open_dir followed a link, snapshot could copy /etc into the app's snapshot and
    // restore could write back through it: a bad release reading or clobbering system files.
    let w = world();
    let real = w.data.join("real");
    std::fs::create_dir(&real).unwrap();
    std::os::unix::fs::symlink(&real, w.data.join("lnk")).unwrap();
    assert!(refused(open_dir(&w.data.join("lnk"))).to_lowercase().contains("link"), "a symlinked folder component must be refused");
    std::os::unix::fs::symlink(real.join("f"), w.data.join("filelnk")).unwrap();
    assert!(open_dir(&w.data.join("filelnk")).is_err(), "a link to a file is not a folder");
    std::os::unix::fs::symlink(w.data.join("missing"), w.data.join("dangling")).unwrap();
    assert!(open_dir(&w.data.join("dangling")).is_err(), "a dangling link is not a folder");
    for odd in ["relative/path", "/a//b", "/a/./b", "/a/../b", "/a/b/", "/"] {
        assert!(open_dir(Path::new(odd)).is_err(), "{odd} is not a plain absolute path");
    }
    // Positive control: a real folder opens, and it is the folder the path names.
    let fd = open_dir(&real).unwrap();
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: fd is open, st writable.
    assert_eq!(unsafe { libc::fstat(fd.as_raw_fd(), &mut st) }, 0);
    assert_eq!(st.st_uid, me().uid, "open_dir must hand back the folder itself, not a follow");
}

#[test]
fn the_public_entries_refuse_a_snapshot_folder_that_is_not_roots() {
    // If the snapshot folder were not root's, the app user could swap it mid-deploy and
    // the restore would run the attacker's record.
    let w = world();
    let db = w.data.join("x.db");
    std::fs::write(&db, b"x").unwrap();
    assert!(snap_refusal(&w, std::slice::from_ref(&db)).contains("owned by root"));
    std::fs::create_dir(w.snap.join("current")).unwrap();
    assert!(rest_refusal(&w, std::slice::from_ref(&db)).contains("owned by root"));
    assert_eq!(std::fs::read(&db).unwrap(), b"x");
}

#[test]
fn root_owned_state_is_never_touched() {
    // A root-owned database copied by a "snapshot" (or chowned back by a restore) would be
    // a root escape for the app user.
    let w = world();
    let db = w.data.join("x.db");
    std::fs::write(&db, b"x").unwrap();
    assert!(refused(snapshot(&w.snap, std::slice::from_ref(&db), Owner { uid: 0, gid: 0 }, NOW)).contains("root"));
    assert!(refused(restore(&w.snap, std::slice::from_ref(&db), Owner { uid: 0, gid: 0 }, NOW)).contains("root"));
    assert_eq!(std::fs::read(&db).unwrap(), b"x");
}

// ---- the state path is, or passes through, a symlink ---------------------------------

#[test]
fn state_path_that_is_a_symlink_to_etc_is_not_copied_or_overwritten() {
    // Following the link would let a bad release copy /etc into its snapshot and then
    // write its snapshot back over system files.
    let w = world();
    let host = std::fs::read("/etc/hostname").unwrap();
    std::os::unix::fs::symlink("/etc/hostname", w.data.join("x.db")).unwrap();
    snap_must_refuse(&w, std::slice::from_ref(&w.data.join("x.db")), &[]);
    assert_eq!(std::fs::read("/etc/hostname").unwrap(), host);
    assert_eq!(std::fs::read_link(w.data.join("x.db")).unwrap(), Path::new("/etc/hostname"), "the link must be left standing, not replaced");
}

#[test]
fn state_path_through_a_symlink_to_another_envs_folder_is_refused() {
    // A link into a neighbour env's folder would let this deploy snapshot or restore
    // someone else's database.
    let w = world();
    let other = tempfile::tempdir().unwrap();
    let victim = other.path().join("other.db");
    std::fs::write(&victim, b"other env data").unwrap();
    std::os::unix::fs::symlink(other.path(), w.data.join("other")).unwrap();
    snap_must_refuse(&w, std::slice::from_ref(&w.data.join("other/db.db")), &[&victim]);
}

#[test]
fn state_file_swapped_for_a_symlink_between_snapshot_and_restore_is_not_followed() {
    // Simulated by doing the swap in the test: if restore followed the link it would move
    // /etc/hostname aside and write the snapshot over it.
    let w = world();
    let db = w.data.join("x.db");
    let host = std::fs::read("/etc/hostname").unwrap();
    std::fs::write(&db, b"old").unwrap();
    let _ = snapshot(&w.snap, std::slice::from_ref(&db), me(), NOW);
    std::fs::remove_file(&db).unwrap();
    std::os::unix::fs::symlink("/etc/hostname", &db).unwrap();
    match restore(&w.snap, std::slice::from_ref(&db), me(), NOW) {
        Err(e) => {
            assert_eq!(std::fs::read("/etc/hostname").unwrap(), host, "{}", e.0);
            assert_eq!(std::fs::read_link(&db).unwrap(), Path::new("/etc/hostname"), "{}: the link must be left standing", e.0);
            assert_eq!(failed_count(&w.data), 0, "{}", e.0);
        }
        Ok(()) => {
            assert_eq!(std::fs::read("/etc/hostname").unwrap(), host, "a successful restore must not follow the planted link");
            assert_eq!(std::fs::read(&db).unwrap(), b"old", "the snapshot's file comes back, the link goes to .failed");
            assert_eq!(std::fs::read_link(w.data.join("x.db.failed")).unwrap(), Path::new("/etc/hostname"), "the link is set aside, not followed");
        }
    }
}

#[test]
fn a_folder_planted_where_a_state_file_should_be_is_refused() {
    // A folder where the state file is would hide the file the snapshot must protect and
    // stop a restore mid-way.
    let w = world();
    std::fs::create_dir(w.data.join("x.db")).unwrap();
    snap_must_refuse(&w, std::slice::from_ref(&w.data.join("x.db")), &[]);
}

// ---- odd entries inside the state folder ---------------------------------------------

#[test]
fn a_hard_link_to_a_file_outside_the_state_folder_is_refused() {
    // If the hard link were copied, a restore would chmod/chown or clobber the victim file
    // through its second name.
    let w = world();
    let victim = w.data.join("victim");
    std::fs::write(&victim, b"victim").unwrap();
    let db = w.data.join("x.db");
    std::fs::write(&db, b"db").unwrap();
    std::fs::remove_file(&db).unwrap();
    std::fs::hard_link(&victim, &db).unwrap();
    snap_must_refuse(&w, std::slice::from_ref(&db), &[&victim, &db]);
}

#[test]
fn a_fifo_planted_as_the_state_file_never_blocks_and_never_passes() {
    // A FIFO would hang the copy forever (a deploy denial of service) or hand the writer a
    // channel into the snapshot.
    let w = world();
    let db = w.data.join("x.db");
    let p = CString::new(db.to_str().unwrap()).unwrap();
    // SAFETY: p is NUL-terminated.
    assert_eq!(unsafe { libc::mkfifo(p.as_ptr(), 0o644) }, 0);
    snap_must_refuse(&w, std::slice::from_ref(&db), &[]);
}

#[test]
fn a_socket_planted_as_the_state_file_is_not_touched() {
    // Opening a socket as the state file would connect the copy to whatever is listening:
    // data in, control out.
    let w = world();
    let sock = w.data.join("x.db");
    let _l = UnixListener::bind(&sock).unwrap();
    snap_must_refuse(&w, std::slice::from_ref(&sock), &[]);
}

// ---- hostile names ---------------------------------------------------------------------

#[test]
fn names_with_a_newline_are_treated_as_names_not_commands() {
    // If a name were ever spliced into a shell or command line, the newline would be a
    // second command.
    let w = world();
    let d = w.data.join("a\nb");
    std::fs::create_dir(&d).unwrap();
    let db = d.join("x.db");
    std::fs::write(&db, b"x").unwrap();
    assert!(open_dir(&d).is_ok(), "a newline is a legal name character and open_dir works purely on fds");
    roundtrip_safe(&w, std::slice::from_ref(&db), &[&db]);
}

#[test]
fn names_with_a_leading_dash_are_not_option_injections() {
    // A leading dash would become a command-line option if a name were ever passed to an
    // external program; here everything is openat, so it must simply be a name.
    let w = world();
    let d = w.data.join("-x");
    std::fs::create_dir(&d).unwrap();
    let db = d.join("--db");
    std::fs::write(&db, b"x").unwrap();
    assert!(open_dir(&d).is_ok(), "a leading dash is a legal name character");
    roundtrip_safe(&w, std::slice::from_ref(&db), &[&db]);
}

#[test]
fn a_name_too_long_to_fit_the_failed_form_is_refused_cleanly() {
    // A name longer than the room for <i>-<base>-journal.failed must be refused outright,
    // not truncated into a different name.
    let w = world();
    let long = "x".repeat(240);
    let db = w.data.join(&long);
    std::fs::write(&db, b"x").unwrap();
    snap_must_refuse(&w, std::slice::from_ref(&db), &[&db]);
}

#[test]
fn deep_nesting_of_thousands_of_levels_opens_step_by_step() {
    // If the walk followed links or took shortcuts, a planted link near the top would
    // escape the app's tree; the path must be walked one component at a time.
    let w = world();
    let mut p = w.data.clone();
    for _ in 0..2000 {
        p = p.join("d");
        std::fs::create_dir(&p).unwrap();
    }
    let db = p.join("x.db");
    std::fs::write(&db, b"deep").unwrap();
    let fd = open_dir(&p).unwrap();
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: fd is open, st writable.
    assert_eq!(unsafe { libc::fstat(fd.as_raw_fd(), &mut st) }, 0);
    assert_eq!(st.st_uid, me().uid, "the folder at the bottom of 2000 levels must be the one named");
    roundtrip_safe(&w, std::slice::from_ref(&db), &[&db]);
}

// ---- sidecars ----------------------------------------------------------------------------

#[test]
fn a_missing_sidecar_is_absent_not_fatal() {
    // A WAL the app has not written yet must simply be absent from the snapshot; making it
    // fatal would brick first deploys.
    let w = world();
    let db = w.data.join("x.db");
    std::fs::write(&db, b"db").unwrap();
    roundtrip_safe(&w, std::slice::from_ref(&db), &[&db]);
}

#[test]
fn extra_sidecars_travel_and_come_back_whole() {
    // If an extra journal were dropped or mixed with a copy from another moment, a
    // restored database and WAL would not agree.
    let w = world();
    let db = w.data.join("x.db");
    let wal = w.data.join("x.db-wal");
    std::fs::write(&db, b"db").unwrap();
    std::fs::write(&wal, b"wal").unwrap();
    roundtrip_safe(&w, std::slice::from_ref(&db), &[&db, &wal]);
}

#[test]
fn a_symlink_sidecar_is_not_followed() {
    // A -wal that is a link to /etc/hostname would be read into the snapshot and then
    // restored back: a system file in, attacker data out.
    let w = world();
    let host = std::fs::read("/etc/hostname").unwrap();
    let db = w.data.join("x.db");
    std::fs::write(&db, b"db").unwrap();
    std::os::unix::fs::symlink("/etc/hostname", w.data.join("x.db-wal")).unwrap();
    snap_must_refuse(&w, std::slice::from_ref(&db), &[&db]);
    assert_eq!(std::fs::read("/etc/hostname").unwrap(), host);
}

// ---- a snapshot folder tampered with before restore -------------------------------------

#[test]
fn a_tampered_record_with_a_wrong_taken_time_is_refused() {
    // A wrong `taken` means rolling back to a different generation than this deploy took:
    // code and database from two moments mixed. (Refused at the root gate here; at the
    // `taken` check on a real target.)
    let w = world();
    let db = w.data.join("x.db");
    std::fs::write(&db, b"live").unwrap();
    plant_record(&w, &db, 999);
    let msg = rest_refusal(&w, std::slice::from_ref(&db));
    assert_eq!(std::fs::read(&db).unwrap(), b"live", "{msg}");
    assert_eq!(failed_count(&w.data), 0, "{msg}");
}

#[test]
fn a_tampered_record_pointing_outside_the_app_is_not_written() {
    // An edited record whose state path runs through a link to /etc would, if obeyed, let
    // the restore rename /etc entries. It must be refused before anything changes.
    let w = world();
    std::os::unix::fs::symlink("/etc", w.data.join("evil")).unwrap();
    let state = w.data.join("evil/hostname");
    let host = std::fs::read("/etc/hostname").unwrap();
    plant_record(&w, &state, NOW);
    let msg = rest_refusal(&w, std::slice::from_ref(&state));
    assert_eq!(std::fs::read("/etc/hostname").unwrap(), host, "{msg}");
    assert_eq!(std::fs::read_link(w.data.join("evil")).unwrap(), Path::new("/etc"), "{msg}: the planted link must be left standing");
    assert_eq!(failed_count(&w.data), 0, "{msg}");
}

#[test]
fn a_tampered_record_naming_an_odd_copy_is_refused() {
    // A copy name of ../x.db or restoring would let the record rename things outside the
    // snapshot folder or lift the "restore in progress" marker.
    let w = world();
    let db = w.data.join("x.db");
    std::fs::write(&db, b"live").unwrap();
    plant_record(&w, &db, NOW);
    let rec_path = w.snap.join("current/record.json");
    for odd in ["../x.db", ".hidden", "restoring", "record.json"] {
        let mut r: Record = serde_json::from_slice(&std::fs::read(&rec_path).unwrap()).unwrap();
        r.files[0].copy = odd.into();
        std::fs::write(&rec_path, serde_json::to_vec(&r).unwrap()).unwrap();
        let msg = rest_refusal(&w, std::slice::from_ref(&db));
        assert_eq!(std::fs::read(&db).unwrap(), b"live", "{odd}: {msg}");
        assert_eq!(failed_count(&w.data), 0, "{odd}: {msg}");
    }
}

#[test]
fn a_missing_or_symlinked_part_of_the_snapshot_is_refused() {
    // A record.json that is a link (or missing), or a `current` that is a link, would let
    // the app user pick which record the root restore obeys.
    let w = world();
    let db = w.data.join("x.db");
    std::fs::write(&db, b"live").unwrap();
    // Missing record.
    std::fs::create_dir(w.snap.join("current")).unwrap();
    let msg = rest_refusal(&w, std::slice::from_ref(&db));
    assert_eq!(std::fs::read(&db).unwrap(), b"live", "{msg}");
    // record.json is a symlink.
    std::os::unix::fs::symlink("/etc/hostname", w.snap.join("current/record.json")).unwrap();
    let msg = rest_refusal(&w, std::slice::from_ref(&db));
    assert_eq!(std::fs::read(&db).unwrap(), b"live", "{msg}");
    // `current` itself is a symlink.
    std::fs::remove_file(w.snap.join("current/record.json")).unwrap();
    std::fs::remove_dir(w.snap.join("current")).unwrap();
    std::os::unix::fs::symlink(&w.data, w.snap.join("current")).unwrap();
    let msg = rest_refusal(&w, std::slice::from_ref(&db));
    assert_eq!(std::fs::read(&db).unwrap(), b"live", "{msg}");
    assert_eq!(failed_count(&w.data), 0, "{msg}");
}

#[test]
fn a_file_added_to_the_snapshot_cannot_put_new_files_into_the_app() {
    // An added copy the record does not name must never appear in the app's folder; only
    // the record's files may come back.
    let w = world();
    let db = w.data.join("x.db");
    std::fs::write(&db, b"live").unwrap();
    plant_record(&w, &db, NOW);
    std::fs::write(w.snap.join("current/0-x"), b"pwned").unwrap();
    std::fs::write(w.snap.join("current/junk.txt"), b"extra attacker file").unwrap();
    match restore(&w.snap, std::slice::from_ref(&db), me(), NOW) {
        Err(e) => {
            assert_eq!(std::fs::read(&db).unwrap(), b"live", "{}", e.0);
            assert_eq!(failed_count(&w.data), 0, "{}", e.0);
        }
        Ok(()) => {
            assert_eq!(std::fs::read(&db).unwrap(), b"pwned", "only the recorded file is restored");
            assert!(!w.data.join("junk.txt").exists(), "an unlisted file in the snapshot must not be restored");
            assert!(!w.data.join("0-x").exists());
        }
    }
}

// ---- what restore does to files the snapshot did not have --------------------------------

#[test]
fn live_files_the_snapshot_never_had_are_left_untouched() {
    // A stray file in the live folder (debris of the failed release) must survive a
    // refused restore untouched, and a real restore only sets the state paths and their
    // sidecars aside.
    let w = world();
    let db = w.data.join("x.db");
    let stray = w.data.join("stray.txt");
    std::fs::write(&db, b"live").unwrap();
    std::fs::write(&stray, b"debris of the failed release").unwrap();
    let _ = snapshot(&w.snap, std::slice::from_ref(&db), me(), NOW);
    match restore(&w.snap, std::slice::from_ref(&db), me(), NOW) {
        Err(e) => {
            assert_eq!(std::fs::read(&stray).unwrap(), b"debris of the failed release", "{}", e.0);
            assert_eq!(failed_count(&w.data), 0, "{}", e.0);
        }
        Ok(()) => {
            assert_eq!(std::fs::read(&stray).unwrap(), b"debris of the failed release", "a file the snapshot never knew must not be set aside or deleted");
            assert_eq!(std::fs::read(&db).unwrap(), b"live");
        }
    }
}
