//! Attack tests for installing and putting back root files (task t47).
//!
//! `rootinstall::install` and `rootinstall::restore` are the last gate: they run as root on
//! the machine, and whatever they refuse or follow is final. The staging folder
//! (`confirmed`, `root/<n>`, `before.json`) is treated here as hostile: wrong paths, wrong
//! hashes, links, hard links, extra files, and a tampered record.
//!
//! A temp folder stands in for the machine's `/` (the `Machine::base` hook) and the tests run
//! as an ordinary user; only the real machine needs root: chowning the written files to root,
//! and a staging folder only root can enter (0700).

use std::cell::RefCell;
use std::fs::File;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use gshank_receive::Refused;
use gshank_receive::applyroot::{self, Copied, Record};
use gshank_receive::passkey::{Assertion, challenge_for};
use gshank_receive::rootinstall::{self, Confirmed, ConfirmedFile, install, restore};
use gshank_receive::settings::{EnvSettings, Settings};
use gshank_statement::{Deploy, Statement};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use sha2::{Digest, Sha256};

const UNIT: &str = "/etc/systemd/system/wiki.service";
const SCRIPT: &str = "/usr/local/bin/wiki-check";
const SCRIPT2: &str = "/usr/local/bin/wiki-check2";
const A_CONF: &str = "/etc/systemd/system/wiki.service.d/a.conf";
const B_CONF: &str = "/etc/systemd/system/wiki.service.d/b.conf";
const ORIGIN: &str = "https://greenshank.example.com";
const RP: &str = "greenshank.example.com";

/// The machine, as the root installer sees it: a temp folder for `/`, no units running.
struct Machine {
    base: tempfile::TempDir,
    reloads: RefCell<u32>,
}

impl rootinstall::Machine for Machine {
    fn running(&self, _unit: &str) -> Result<bool, Refused> {
        Ok(false)
    }
    fn daemon_reload(&self) -> Result<(), Refused> {
        *self.reloads.borrow_mut() += 1;
        Ok(())
    }
    fn timer_service(&self, timer: &str) -> Result<String, Refused> {
        Ok(timer.trim_end_matches(".timer").to_string())
    }
    fn check_units(&self, _e: &EnvSettings, _units: &[String]) -> Result<(), Refused> {
        Ok(())
    }
    fn gid(&self, _group: &str) -> Result<u32, Refused> {
        Ok(unsafe { libc::getgid() }) // on the machine: the group's real gid (needs root to chown)
    }
    fn root_controlled(&self, _path: &str) -> Result<bool, Refused> {
        Ok(true)
    }
    fn chown(&self, _f: &File, _uid: u32, _gid: u32) -> Result<(), Refused> {
        Ok(()) // on the machine: root sets the written file's owner to root
    }
    fn base(&self) -> &Path {
        self.base.path()
    }
    fn path_dirs(&self) -> Vec<String> {
        vec!["/usr/local/bin".into(), "/usr/bin".into()]
    }
    fn user_id(&self, _name: &str) -> Result<Option<u32>, Refused> {
        Ok(None)
    }
    fn group_id(&self, _name: &str) -> Result<Option<u32>, Refused> {
        Ok(None)
    }
    fn useradd_defaults(&self) -> Result<(), Refused> {
        Ok(())
    }
    fn make_account(&self, _line: &gshank_receive::rootkinds::AccountLine) -> Result<u32, Refused> {
        Err(Refused("no accounts here".into()))
    }
    fn remove_account(&self, _line: &gshank_receive::rootkinds::AccountLine) -> Result<(), Refused> {
        Err(Refused("no accounts here".into()))
    }
    fn account_check(&self, _e: &EnvSettings, _line: &gshank_receive::rootkinds::AccountLine) -> Result<(), Refused> {
        Ok(())
    }
    fn tmpfiles_create(&self, _dest: &str) -> Result<(), Refused> {
        Err(Refused("no tmpfiles here".into()))
    }
    fn link_protection(&self) -> Result<(), Refused> {
        Ok(())
    }
    fn nginx_ready(&self) -> Result<(), Refused> {
        Err(Refused("no nginx here".into()))
    }
    fn nginx_test(&self) -> Result<(), Refused> {
        Err(Refused("no nginx here".into()))
    }
    fn nginx_reload(&self) -> Result<(), Refused> {
        Err(Refused("no nginx here".into()))
    }
}

fn at(m: &Machine, dest: &str) -> PathBuf {
    m.base.path().join(dest.trim_start_matches('/'))
}

fn mode(p: &Path) -> u32 {
    std::fs::metadata(p).unwrap().permissions().mode() & 0o7777
}

fn set_mode(p: &Path, m: u32) {
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
}

/// The env: one unit and scripts, as `envs.toml` would say (the trusted input).
fn env() -> (Settings, EnvSettings) {
    let k = pinned(&key(7));
    let rp = [(UNIT, "unit", "0644"), (SCRIPT, "file", "0755"), (SCRIPT2, "file", "0755"), (A_CONF, "unit", "0644"), (B_CONF, "unit", "0644")]
        .iter()
        .map(|(p, kind, mode)| format!("[[env.e.root_paths]]\npath = \"{p}\"\nkind = \"{kind}\"\nowner = \"root\"\ngroup = \"root\"\nmode = \"{mode}\"\n"))
        .collect::<Vec<_>>()
        .join("");
    let s = Settings::parse(&format!(
        "host = \"web1\"\n[env.e]\napp = \"notes\"\napp_dir = \"/services/notes\"\napp_user = \"wiki\"\nunits = [\"wiki.service\"]\ngated = true\npasskeys = [\"{k}\"]\norigin = \"{ORIGIN}\"\n{rp}\n"
    ))
    .unwrap();
    let e = s.env("e").unwrap().clone();
    (s, e)
}

struct World {
    m: Machine,
    e: EnvSettings,
}

fn world() -> World {
    let base = tempfile::tempdir().unwrap();
    for d in ["etc/systemd/system", "usr/local/bin", "usr/bin"] {
        std::fs::create_dir_all(base.path().join(d)).unwrap();
    }
    let m = Machine { base, reloads: RefCell::new(0) };
    let (_, e) = env();
    World { m, e }
}

/// Stage `files` (dest, bytes) for `seq`, the way `gshank-apply-root` does after the confirm.
fn stage(dir: &Path, seq: u64, files: &[(&str, &str)]) {
    std::fs::create_dir_all(dir.join("root")).unwrap();
    let list: Vec<ConfirmedFile> = files
        .iter()
        .enumerate()
        .map(|(n, (dest, b))| {
            std::fs::write(dir.join("root").join(n.to_string()), b).unwrap();
            ConfirmedFile { dest: dest.to_string(), sha256: sha(b), was: None }
        })
        .collect();
    std::fs::write(dir.join("confirmed"), serde_json::to_string(&Confirmed { seq, files: list, accounts_ok: vec![] }).unwrap()).unwrap();
}

/// Overwrite the confirmed list with a hostile one.
fn hostile_confirmed(dir: &Path, seq: u64, files: Vec<ConfirmedFile>) {
    std::fs::write(dir.join("confirmed"), serde_json::to_string(&Confirmed { seq, files, accounts_ok: vec![] }).unwrap()).unwrap();
}

fn sha(b: &str) -> String {
    applyroot::sha256_hex(b.as_bytes())
}

fn walk(root: &Path, f: &mut impl FnMut(&Path)) {
    for entry in std::fs::read_dir(root).unwrap() {
        let p = entry.unwrap().path();
        if p.is_dir() {
            walk(&p, f);
        } else {
            f(&p);
        }
    }
}

/// The software P-256 key and a real approval, as t37 builds them.
fn key(seed: u8) -> SigningKey {
    SigningKey::from_slice(&[seed; 32]).unwrap()
}

fn pinned(k: &SigningKey) -> String {
    let pt = k.verifying_key().to_sec1_point(false);
    format!("es256:{}", URL_SAFE_NO_PAD.encode(pt.as_bytes()))
}

fn approval(k: &SigningKey, statement: &str) -> Assertion {
    let client = format!(r#"{{"type":"webauthn.get","challenge":"{}","origin":"{}"}}"#, challenge_for(statement), ORIGIN);
    let mut auth = Sha256::digest(RP.as_bytes()).to_vec();
    auth.push(0x05); // user present + user verified
    auth.extend([0u8; 4]);
    let mut signed = auth.clone();
    signed.extend_from_slice(&Sha256::digest(client.as_bytes()));
    let sig: Signature = k.sign(&signed);
    Assertion {
        authenticator_data: URL_SAFE_NO_PAD.encode(&auth),
        client_data_json: URL_SAFE_NO_PAD.encode(client.as_bytes()),
        signature: URL_SAFE_NO_PAD.encode(sig.to_der().as_bytes()),
    }
}

// ---- what `confirmed` names --------------------------------------------------

#[test]
fn a_dest_outside_the_confirmed_scope_is_refused() {
    // Any of these would install bytes to a path the operator never saw on the confirm screen.
    for dest in [
        "etc/systemd/system/wiki.service",                    // relative
        "/etc/systemd/system/../systemd/system/wiki.service", // a `..`
        "/etc/systemd/system/./wiki.service",                 // a `.`
        "/etc/systemd/system/wiki.service/",                  // trailing slash
        "/etc/systemd/system/WIKI.service",                   // case
        "/etc/systemd/system/sshd.service",                   // another unit
    ] {
        let w = world();
        let s = tempfile::tempdir().unwrap();
        stage(s.path(), 5, &[(dest, "x\n")]);
        let e = install(&w.m, &w.e, s.path(), 5).unwrap_err();
        assert!(e.0.contains("root_paths"), "{dest}: {e:?}");
        assert!(!s.path().join("before.json").exists(), "{dest}: nothing may be recorded");
        assert_eq!(*w.m.reloads.borrow(), 0, "{dest}");
    }
}

#[test]
fn a_dest_that_is_a_folder_is_refused() {
    // A folder at the dest would be replaced, deleting whatever config the unit held.
    let w = world();
    std::fs::create_dir(at(&w.m, UNIT)).unwrap();
    let s = tempfile::tempdir().unwrap();
    stage(s.path(), 5, &[(UNIT, "[Service]\nUser=wiki\n")]);
    let e = install(&w.m, &w.e, s.path(), 5).unwrap_err();
    assert!(e.0.contains("isn't a plain file"), "{e:?}");
    assert!(at(&w.m, UNIT).is_dir(), "the folder must be left alone");
    assert!(!s.path().join("before.json").exists());
}

#[test]
fn a_dest_swapped_for_a_link_after_the_screen_is_refused() {
    // If the link were followed, the install would overwrite whatever it points at (say /etc/passwd).
    let w = world();
    let target = at(&w.m, "/etc/systemd/system/real.unit");
    std::fs::write(&target, "pristine\n").unwrap();
    std::os::unix::fs::symlink(&target, at(&w.m, UNIT)).unwrap();
    let s = tempfile::tempdir().unwrap();
    stage(s.path(), 5, &[(UNIT, "[Service]\nUser=wiki\n")]);
    let e = install(&w.m, &w.e, s.path(), 5).unwrap_err();
    assert!(e.0.contains("link"), "{e:?}");
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "pristine\n", "the link's target must be untouched");
    assert!(std::fs::symlink_metadata(at(&w.m, UNIT)).unwrap().file_type().is_symlink(), "the link must not be replaced");
    assert!(!s.path().join("before.json").exists());
}

#[test]
fn a_dest_listed_twice_in_confirmed_is_refused() {
    // The artifact layer refuses a dest twice; the last gate must too, or a second confirmed
    // entry could carry bytes the screen showed once and the bookkeeping counts as one file.
    let w = world();
    let s = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(s.path().join("root")).unwrap();
    std::fs::write(s.path().join("root/0"), "v one\n").unwrap();
    std::fs::write(s.path().join("root/1"), "v two\n").unwrap();
    hostile_confirmed(
        s.path(),
        5,
        vec![ConfirmedFile { dest: UNIT.into(), sha256: sha("v one\n"), was: None }, ConfirmedFile { dest: UNIT.into(), sha256: sha("v two\n"), was: None }],
    );
    let e = install(&w.m, &w.e, s.path(), 5).unwrap_err();
    assert!(e.0.contains("twice"), "{e:?}");
    assert!(!at(&w.m, UNIT).exists(), "nothing may be written");
}

#[test]
fn a_sha_that_differs_in_case_or_is_malformed_is_refused() {
    // A sha that is not exactly the hash of the staged bytes means the installed bytes were
    // not the ones the approver confirmed.
    let good = sha("[Service]\nUser=wiki\n");
    for (what, bad) in [("upper case", good.to_uppercase()), ("short", good[..16].to_string()), ("junk", "z".repeat(32)), ("a hash of other bytes", sha("other\n"))] {
        let w = world();
        let s = tempfile::tempdir().unwrap();
        stage(s.path(), 5, &[(UNIT, "[Service]\nUser=wiki\n")]);
        hostile_confirmed(s.path(), 5, vec![ConfirmedFile { dest: UNIT.into(), sha256: bad, was: None }]);
        let e = install(&w.m, &w.e, s.path(), 5).unwrap_err();
        assert!(e.0.contains("aren't the confirmed"), "{what}: {e:?}");
        assert!(!at(&w.m, UNIT).exists(), "{what}: nothing may be written");
    }
}

// ---- the staged `root/<n>` files ----------------------------------------------

#[test]
fn a_missing_staged_file_is_refused() {
    // If a missing file were skipped, the deploy would switch releases without one confirmed
    // root file in place.
    let w = world();
    let s = tempfile::tempdir().unwrap();
    stage(s.path(), 5, &[(UNIT, "u\n"), (SCRIPT, "#!/bin/sh\n")]);
    std::fs::remove_file(s.path().join("root/1")).unwrap();
    let e = install(&w.m, &w.e, s.path(), 5).unwrap_err();
    assert!(e.0.contains("root/1"), "{e:?}");
    assert!(!at(&w.m, UNIT).exists() && !at(&w.m, SCRIPT).exists(), "nothing may be written");
    assert!(!s.path().join("before.json").exists());
}

#[test]
fn a_staged_file_that_is_a_link_is_refused() {
    // Following the link would install bytes from outside the staging folder, not the
    // confirmed ones.
    let w = world();
    let s = tempfile::tempdir().unwrap();
    stage(s.path(), 5, &[(UNIT, "x\n")]);
    let outside = tempfile::tempdir().unwrap();
    std::fs::remove_file(s.path().join("root/0")).unwrap();
    std::fs::write(outside.path().join("elsewhere"), "x\n").unwrap();
    std::os::unix::fs::symlink(outside.path().join("elsewhere"), s.path().join("root/0")).unwrap();
    let e = install(&w.m, &w.e, s.path(), 5).unwrap_err();
    assert!(e.0.contains("root/0"), "{e:?}");
    assert!(!at(&w.m, UNIT).exists());
    assert!(!s.path().join("before.json").exists());
}

#[test]
fn an_extra_staged_file_is_never_installed() {
    // An extra entry in the staging folder that the confirmed list never names must not reach
    // the machine.
    let w = world();
    let s = tempfile::tempdir().unwrap();
    stage(s.path(), 5, &[(UNIT, "u\n"), (SCRIPT, "#!/bin/sh\n")]);
    std::fs::write(s.path().join("root/2"), "EXTRA-MARKER\n").unwrap();
    install(&w.m, &w.e, s.path(), 5).unwrap();
    let mut found = false;
    walk(w.m.base.path(), &mut |p| {
        found |= std::fs::read(p).map(|b| b == b"EXTRA-MARKER\n".to_vec()).unwrap_or(false);
    });
    assert!(!found, "the extra staged bytes must not land on the machine");
}

#[test]
fn a_hardlinked_staged_file_is_checked_by_bytes() {
    // A hard link to a file the attacker can write would let the bytes change after the screen
    // showed them; only the sha check stops it.
    let w = world();
    let outside = tempfile::tempdir().unwrap();
    let shared = outside.path().join("shared");
    std::fs::write(&shared, "hard linked bytes\n").unwrap();
    let s1 = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(s1.path().join("root")).unwrap();
    std::fs::hard_link(&shared, s1.path().join("root/0")).unwrap();
    hostile_confirmed(s1.path(), 5, vec![ConfirmedFile { dest: UNIT.into(), sha256: sha("hard linked bytes\n"), was: None }]);
    install(&w.m, &w.e, s1.path(), 5).unwrap(); // the bytes are the confirmed ones
    assert_eq!(std::fs::read_to_string(at(&w.m, UNIT)).unwrap(), "hard linked bytes\n");
    // A second staging folder linked to the same file, after the file's bytes change.
    let s2 = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(s2.path().join("root")).unwrap();
    std::fs::hard_link(&shared, s2.path().join("root/0")).unwrap();
    std::fs::write(&shared, "swapped after the screen\n").unwrap();
    hostile_confirmed(s2.path(), 5, vec![ConfirmedFile { dest: SCRIPT.into(), sha256: sha("hard linked bytes\n"), was: None }]);
    let e = install(&w.m, &w.e, s2.path(), 5).unwrap_err();
    assert!(e.0.contains("aren't the confirmed"), "{e:?}");
    assert!(!at(&w.m, SCRIPT).exists());
}

#[test]
fn a_staged_file_over_the_cap_is_refused() {
    // A root file is at most 64 KB of text; a bigger one must not reach the machine.
    let w = world();
    let s = tempfile::tempdir().unwrap();
    stage(s.path(), 5, &[(UNIT, &"a".repeat(64 * 1024 + 1))]);
    let e = install(&w.m, &w.e, s.path(), 5).unwrap_err();
    assert!(e.0.contains("too big"), "{e:?}");
    assert!(!at(&w.m, UNIT).exists());
    assert!(!s.path().join("before.json").exists());
}

#[test]
fn a_live_file_over_the_keep_cap_is_refused() {
    // If a bigger live file were replaced anyway, its old bytes would be lost for good.
    let w = world();
    let big = "b".repeat(gshank_receive::ROOT_FILE_KEEP_MAX as usize + 1);
    std::fs::write(at(&w.m, SCRIPT), &big).unwrap();
    let s = tempfile::tempdir().unwrap();
    stage(s.path(), 5, &[(SCRIPT, "new\n")]);
    let e = install(&w.m, &w.e, s.path(), 5).unwrap_err();
    assert!(e.0.contains("too big to keep"), "{e:?}");
    assert_eq!(std::fs::read(at(&w.m, SCRIPT)).unwrap().len(), big.len(), "the live file must be untouched");
    assert!(!s.path().join("before.json").exists());
}

// ---- the run-once rule ----------------------------------------------------------

#[test]
fn a_restore_without_an_install_is_refused() {
    // Staging an `installed`-looking folder without installing would let an attacker make
    // root-restore act on made-up prior state.
    let w = world();
    let s = tempfile::tempdir().unwrap();
    stage(s.path(), 5, &[(UNIT, "u\n")]);
    let e = restore(&w.m, &w.e, s.path(), 5).unwrap_err();
    assert!(e.0.contains("nothing was installed"), "{e:?}");
    assert!(!s.path().join("restored").exists());
}

#[test]
fn a_lower_seq_for_an_installed_folder_is_refused() {
    // A lower seq in the same folder would reinstall an older, superseded set of bytes.
    let w = world();
    std::fs::write(at(&w.m, UNIT), "old unit\n").unwrap();
    let s = tempfile::tempdir().unwrap();
    stage(s.path(), 5, &[(UNIT, "new unit\n")]);
    install(&w.m, &w.e, s.path(), 5).unwrap();
    let e = install(&w.m, &w.e, s.path(), 4).unwrap_err();
    assert!(e.0.contains("already installed"), "{e:?}");
    assert_eq!(std::fs::read_to_string(at(&w.m, UNIT)).unwrap(), "new unit\n");
}

#[test]
fn a_seq_below_the_machines_floor_is_refused() {
    // apply-root's record is what stops a signed statement for an old seq from rolling root
    // files back to an older approval.
    let (settings, _) = env();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let mk = |seq: u64| Deploy {
        target_seq: seq,
        deployment: 1042,
        project: "notes".into(),
        env: "e".into(),
        host: "web1".into(),
        app: "notes".into(),
        release: "v39".into(),
        commit: "0123456789abcdef0123456789abcdef01234567".into(),
        artifact: format!("blake3:{:064}", 1u64),
        from: None,
        not_before: now,
        not_after: now + 3600,
        hotfix: false,
        nonce: "ab12cd34ef56ab12cd34ef56ab12cd34".into(),
    };
    let d = mk(9);
    let text = Statement::Deploy(d.clone()).to_text();
    let copied = Copied { statement: text.clone(), approval: approval(&key(7), &text), artifact_hash: d.artifact.clone() };
    let mut floor10 = Record::default();
    floor10.floor.insert("e".into(), 10);
    let e = applyroot::check_approval(&settings, "e", &copied, &floor10, now).unwrap_err();
    assert!(e.0.contains("older than one already applied"), "{e:?}");
    let mut floor8 = Record::default();
    floor8.floor.insert("e".into(), 8);
    assert!(applyroot::check_approval(&settings, "e", &copied, &floor8, now).is_ok(), "seq 9 is above floor 8");
    // And a seq already used up here is refused even though it is above any floor.
    let d2 = mk(11);
    let text2 = Statement::Deploy(d2.clone()).to_text();
    let copied2 = Copied { statement: text2.clone(), approval: approval(&key(7), &text2), artifact_hash: d2.artifact };
    let mut used = Record::default();
    used.use_up(11, now);
    let e = applyroot::check_approval(&settings, "e", &copied2, &used, now).unwrap_err();
    assert!(e.0.contains("already applied, dropped"), "{e:?}");
}

// ---- all or nothing -------------------------------------------------------------

#[test]
fn a_failed_third_of_four_writes_puts_back_the_first_two() {
    // If the first two writes were left in place, the machine would run a mix of one release's
    // root files with another's, with no record of it.
    let w = world();
    let dropin = at(&w.m, "/etc/systemd/system/wiki.service.d");
    std::fs::create_dir(&dropin).unwrap();
    set_mode(&dropin, 0o555); // the third and fourth writes fail here
    let old = "old script\n";
    std::fs::write(at(&w.m, SCRIPT), old).unwrap();
    set_mode(at(&w.m, SCRIPT).as_path(), 0o700);
    let s = tempfile::tempdir().unwrap();
    stage(s.path(), 5, &[(SCRIPT, "#!/bin/sh\necho one\n"), (SCRIPT2, "#!/bin/sh\necho two\n"), (A_CONF, "MemoryMax=1G\n"), (B_CONF, "LimitNOFILE=1024\n")]);
    let e = install(&w.m, &w.e, s.path(), 5).unwrap_err();
    assert!(e.0.contains("put back as they were"), "{e:?}");
    set_mode(&dropin, 0o755);
    assert_eq!(std::fs::read_to_string(at(&w.m, SCRIPT)).unwrap(), old, "byte for byte");
    assert_eq!(mode(at(&w.m, SCRIPT).as_path()), 0o700, "and its old mode");
    assert!(!at(&w.m, SCRIPT2).exists(), "a file that was not there must be removed again");
    assert!(!at(&w.m, A_CONF).exists() && !at(&w.m, B_CONF).exists());
    assert!(!s.path().join("installed").exists());
    let mut tmp_left = false;
    walk(w.m.base.path(), &mut |p| {
        tmp_left |= p.file_name().is_some_and(|n| n.to_string_lossy().contains("gshank-tmp"));
    });
    assert!(!tmp_left, "no temp files may be left behind");
}

// ---- `before.json` as the record restore follows --------------------------------
// Not tested: tampering with before.json needs root, since it lives in root's own 0700
// staging folder, which nothing from gshank-recv writes (rootinstall.rs header).
