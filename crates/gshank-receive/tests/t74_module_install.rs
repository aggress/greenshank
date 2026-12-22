//! Module envs, step 3: putting a checked module live and back (docs/module-envs.md, "A deploy,
//! step by step", 3 and 5). A temp folder stands in for the machine's `/`; only the real
//! machine chowns to root.

use std::cell::Cell;
use std::fs::File;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use gshank_receive::Refused;
use gshank_receive::rootinstall::{self, ModuleBefore, module_install, module_restore};
use gshank_receive::settings::{EnvSettings, ModuleSettings};

struct Machine {
    base: tempfile::TempDir,
    fail_chown: bool,
    chowns: Cell<u32>,
    controlled: bool,
}

impl rootinstall::Machine for Machine {
    fn running(&self, _unit: &str) -> Result<bool, Refused> {
        Ok(false)
    }
    fn daemon_reload(&self) -> Result<(), Refused> {
        panic!("a module install never reloads systemd")
    }
    fn timer_service(&self, _timer: &str) -> Result<String, Refused> {
        unreachable!()
    }
    fn check_units(&self, _e: &EnvSettings, _units: &[String]) -> Result<(), Refused> {
        unreachable!()
    }
    fn gid(&self, _group: &str) -> Result<u32, Refused> {
        unreachable!()
    }
    fn root_controlled(&self, _path: &str) -> Result<bool, Refused> {
        Ok(self.controlled)
    }
    fn chown(&self, _f: &File, uid: u32, gid: u32) -> Result<(), Refused> {
        assert!(uid == 0 && gid == 0 || self.chowns.get() > 0, "the new module is root's");
        self.chowns.set(self.chowns.get() + 1);
        if self.fail_chown { Err(Refused("chown: not permitted".into())) } else { Ok(()) }
    }
    fn base(&self) -> &Path {
        self.base.path()
    }
    fn path_dirs(&self) -> Vec<String> {
        vec![]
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

fn machine() -> Machine {
    let base = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(base.path().join("etc/mon/modules.d")).unwrap();
    Machine { base, fail_chown: false, chowns: Cell::new(0), controlled: true }
}

fn settings() -> ModuleSettings {
    ModuleSettings {
        service: "auth".into(),
        modules_dir: "/etc/mon/modules.d".into(),
        program: "/usr/local/bin/mon".into(),
        program_env: None,
        unit: "mon.service".into(),
        release_dir: "mon".into(),
        config: "/etc/mon/mon.toml".into(),
        check_net: vec![],
        health: "http://127.0.0.1:8787/healthz".into(),
        pass_metric: "mon_last_pass_timestamp_seconds".into(),
        env_only: vec![],
    }
}

fn live(m: &Machine) -> PathBuf {
    m.base.path().join("etc/mon/modules.d/auth.toml")
}

fn mode(p: &Path) -> u32 {
    std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o7777
}

/// The module check's copy, and the env's snapshot folder (not made yet).
fn work(text: &[u8]) -> (tempfile::TempDir, PathBuf, PathBuf) {
    let d = tempfile::tempdir().unwrap();
    let copy = d.path().join("module.toml");
    std::fs::write(&copy, text).unwrap();
    let snap = d.path().join("snapshots/mon1-auth-module");
    (d, copy, snap)
}

fn record(snap: &Path, seq: u64) -> ModuleBefore {
    serde_json::from_slice(&std::fs::read(snap.join(format!("module.before.{seq}.json"))).unwrap()).unwrap()
}

#[test]
fn a_new_module_is_written_root_0644_and_removed_on_restore() {
    let m = machine();
    let (_d, copy, snap) = work(b"[service]\nname = \"auth\"\n");
    module_install(&m, &settings(), &copy, &snap, 9).unwrap();
    assert_eq!(std::fs::read(live(&m)).unwrap(), b"[service]\nname = \"auth\"\n");
    assert_eq!(mode(&live(&m)), 0o644);
    assert_eq!(m.chowns.get(), 1);
    assert_eq!(mode(&snap), 0o700, "the snapshot folder is made, root's alone");
    let r = record(&snap, 9);
    assert_eq!((r.seq, r.path.as_str(), r.was, r.sha256), (9, "/etc/mon/modules.d/auth.toml", None, None));
    assert!(!snap.join("module.before.9").exists());
    module_restore(&m, &settings(), &snap, 9).unwrap();
    assert!(!live(&m).exists(), "there was none, so there is none again");
    assert!(module_restore(&m, &settings(), &snap, 9).is_err(), "once");
}

#[test]
fn an_old_module_is_kept_exactly_and_put_back_exactly() {
    let m = machine();
    std::fs::write(live(&m), "old\n").unwrap();
    std::fs::set_permissions(live(&m), std::fs::Permissions::from_mode(0o640)).unwrap();
    let (_d, copy, snap) = work(b"new\n");
    module_install(&m, &settings(), &copy, &snap, 3).unwrap();
    assert_eq!(std::fs::read(live(&m)).unwrap(), b"new\n");
    assert_eq!(mode(&live(&m)), 0o644);
    assert_eq!(std::fs::read(snap.join("module.before.3")).unwrap(), b"old\n");
    let r = record(&snap, 3);
    assert_eq!(r.was.unwrap().mode, 0o640);
    assert!(module_install(&m, &settings(), &copy, &snap, 3).unwrap_err().0.contains("already"), "once per seq");
    module_restore(&m, &settings(), &snap, 3).unwrap();
    assert_eq!(std::fs::read(live(&m)).unwrap(), b"old\n");
    assert_eq!(mode(&live(&m)), 0o640, "the old mode, not 0644");
    assert!(!std::fs::read_dir(live(&m).parent().unwrap()).unwrap().any(|e| e.unwrap().file_name().to_string_lossy().contains("gshank-tmp")));
}

#[test]
fn a_failed_write_leaves_the_old_module_in_place() {
    let mut m = machine();
    m.fail_chown = true;
    std::fs::write(live(&m), "old\n").unwrap();
    let (_d, copy, snap) = work(b"new\n");
    let e = module_install(&m, &settings(), &copy, &snap, 4).unwrap_err();
    assert!(e.0.contains("old module is still in place"), "{e:?}");
    assert_eq!(std::fs::read(live(&m)).unwrap(), b"old\n");
    assert_eq!(std::fs::read_dir(live(&m).parent().unwrap()).unwrap().count(), 1, "no temp file left");
    m.fail_chown = false;
    module_restore(&m, &settings(), &snap, 4).unwrap();
    assert_eq!(std::fs::read(live(&m)).unwrap(), b"old\n", "a restore after a failed install is harmless");
}

#[test]
fn links_are_never_followed() {
    // A link at the module path.
    let m = machine();
    let target = m.base.path().join("etc/shadow");
    std::fs::write(&target, "secret\n").unwrap();
    std::os::unix::fs::symlink(&target, live(&m)).unwrap();
    let (_d, copy, snap) = work(b"new\n");
    assert!(module_install(&m, &settings(), &copy, &snap, 1).unwrap_err().0.contains("link"));
    assert_eq!(std::fs::read(&target).unwrap(), b"secret\n");
    assert!(!snap.join("module.before.1.json").exists(), "refused before recording");

    // modules_dir is a link.
    let m = machine();
    let dir = m.base.path().join("etc/mon/modules.d");
    std::fs::remove_dir(&dir).unwrap();
    std::fs::create_dir(m.base.path().join("elsewhere")).unwrap();
    std::os::unix::fs::symlink(m.base.path().join("elsewhere"), &dir).unwrap();
    let (_d, copy, snap) = work(b"new\n");
    assert!(module_install(&m, &settings(), &copy, &snap, 1).is_err());
    assert!(!m.base.path().join("elsewhere/auth.toml").exists());

    // The copy is a link.
    let m = machine();
    let (d, _, snap) = work(b"new\n");
    let copy = d.path().join("link.toml");
    std::os::unix::fs::symlink(&target, &copy).unwrap();
    assert!(module_install(&m, &settings(), &copy, &snap, 1).is_err());
    assert!(!live(&m).exists());

    // The snapshot folder is a link.
    let m = machine();
    let (d, copy, snap) = work(b"new\n");
    std::fs::create_dir_all(snap.parent().unwrap()).unwrap();
    std::fs::create_dir(d.path().join("open")).unwrap();
    std::os::unix::fs::symlink(d.path().join("open"), &snap).unwrap();
    assert!(module_install(&m, &settings(), &copy, &snap, 1).is_err());
    assert!(!live(&m).exists());
}

#[test]
fn bad_copies_and_folders_are_refused_before_anything_changes() {
    let cases: Vec<(&[u8], bool, u32, &str)> =
        vec![(&[0xff, 0xfe], true, 0o700, "UTF-8"), (b"ok\n", false, 0o700, "root-controlled"), (b"ok\n", true, 0o755, "only root can enter")];
    for (text, controlled, snap_mode, why) in cases {
        let mut m = machine();
        m.controlled = controlled;
        std::fs::write(live(&m), "old\n").unwrap();
        let (_d, copy, snap) = work(text);
        std::fs::create_dir_all(&snap).unwrap();
        std::fs::set_permissions(&snap, std::fs::Permissions::from_mode(snap_mode)).unwrap();
        let e = module_install(&m, &settings(), &copy, &snap, 2).unwrap_err();
        assert!(e.0.contains(why), "{why}: {e:?}");
        assert_eq!(std::fs::read(live(&m)).unwrap(), b"old\n", "{why}");
        assert!(!snap.join("module.before.2.json").exists(), "{why}");
    }
    let m = machine();
    let (_d, copy, snap) = work(&vec![b'#'; (1 << 20) + 1]);
    assert!(module_install(&m, &settings(), &copy, &snap, 2).unwrap_err().0.contains("too big"));
    assert!(!live(&m).exists());
}

#[test]
fn restore_checks_its_record() {
    let m = machine();
    let (_d, copy, snap) = work(b"new\n");
    module_restore(&m, &settings(), &snap, 5).expect("no record: the install refused before writing, so nothing to put back");
    assert!(!live(&m).exists());
    std::fs::write(live(&m), "old\n").unwrap();
    module_install(&m, &settings(), &copy, &snap, 5).unwrap();
    // The kept bytes changed since.
    std::fs::write(snap.join("module.before.5"), "evil\n").unwrap();
    assert!(module_restore(&m, &settings(), &snap, 5).unwrap_err().0.contains("isn't the module"));
    assert_eq!(std::fs::read(live(&m)).unwrap(), b"new\n");
    // A record for another path.
    let mut other = settings();
    other.service = "other".into();
    assert!(module_restore(&m, &other, &snap, 5).is_err(), "seq 5's record is for auth.toml");
}

#[test]
fn an_older_deploys_restore_never_replaces_a_newer_module() {
    let m = machine();
    std::fs::write(live(&m), "m4\n").unwrap();
    let (_d, copy5, snap) = work(b"m5\n");
    module_install(&m, &settings(), &copy5, &snap, 5).unwrap();
    let (_d6, copy6, _) = work(b"m6\n");
    module_install(&m, &settings(), &copy6, &snap, 6).unwrap();
    let e = module_restore(&m, &settings(), &snap, 5).unwrap_err();
    assert!(e.0.contains("after seq 5"), "{e:?}");
    assert_eq!(std::fs::read(live(&m)).unwrap(), b"m6\n");
    module_restore(&m, &settings(), &snap, 6).unwrap();
    assert_eq!(std::fs::read(live(&m)).unwrap(), b"m5\n");
}

#[test]
fn a_first_install_replayed_later_never_deletes_the_module() {
    let m = machine();
    let (_d, copy, snap) = work(b"m1\n");
    module_install(&m, &settings(), &copy, &snap, 1).unwrap();
    let (_d2, copy2, _) = work(b"m2\n");
    module_install(&m, &settings(), &copy2, &snap, 2).unwrap();
    assert!(module_restore(&m, &settings(), &snap, 1).is_err());
    assert_eq!(std::fs::read(live(&m)).unwrap(), b"m2\n");
}

#[test]
fn old_records_are_pruned() {
    let m = machine();
    let (_d, copy, snap) = work(b"m\n");
    for seq in 1..=13 {
        module_install(&m, &settings(), &copy, &snap, seq).unwrap();
    }
    let mut kept: Vec<String> = std::fs::read_dir(&snap).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).filter(|n| n.ends_with(".json")).collect();
    kept.sort();
    assert_eq!(kept.len(), rootinstall::MODULE_RECORDS_KEPT, "{kept:?}");
    assert!(!snap.join("module.before.3.json").exists() && snap.join("module.before.4.json").exists() && snap.join("module.before.13.json").exists());
}

#[test]
fn a_restore_goes_by_seq_not_by_bytes() {
    // 5: A to B, 6: B to C, 7: C to B. Seq 5's restore must not put A back over seq 7's B.
    let m = machine();
    std::fs::write(live(&m), "A\n").unwrap();
    let (_d, b, snap) = work(b"B\n");
    let (_d2, c, _) = work(b"C\n");
    module_install(&m, &settings(), &b, &snap, 5).unwrap();
    module_install(&m, &settings(), &c, &snap, 6).unwrap();
    module_install(&m, &settings(), &b, &snap, 7).unwrap();
    assert!(module_restore(&m, &settings(), &snap, 5).is_err());
    assert_eq!(std::fs::read(live(&m)).unwrap(), b"B\n");
}

#[test]
fn an_install_older_than_a_record_is_refused_and_never_pruned_away() {
    let m = machine();
    let (_d, copy, snap) = work(b"m\n");
    for seq in [20, 21] {
        module_install(&m, &settings(), &copy, &snap, seq).unwrap();
    }
    let e = module_install(&m, &settings(), &copy, &snap, 3).unwrap_err();
    assert!(e.0.contains("later than 3"), "{e:?}");
    assert!(!snap.join("module.before.3.json").exists());
}
