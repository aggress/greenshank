//! Attack tests for the root helper's verbs (task t46).
//!
//! `gshank-recv-helper` runs as root on the target through one sudo rule, and its caller
//! (the receiver) reads what the build host sends, so every name it is handed is hostile. These
//! tests drive the helper's public functions — and the compiled helper binary — with
//! crafted env names, release folder names, accounts and planted symlinks, as an
//! ordinary user, in temp folders.
//!
//! Only a root target can settle: the binary's argument parser (a private function that
//! also needs the root-owned `envs.toml`), the lock file itself (its folder must be
//! root's before it is opened), and each verb's real systemctl work. The tests that
//! reach those boundaries say so in a comment.

use std::collections::HashMap;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use gshank_receive::helper::{MANIFEST, env_lock, hook_run_as, read_manifest, release_dir, state_ids};
use gshank_receive::hookcmd::{HookName, Run, RunAs, hook_argv};
use gshank_receive::privileged::{Account, Accounts};
use gshank_receive::settings::{EnvSettings, Hook, Hooks, Settings};

const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

/// A temp apps root with two envs, `a1` (user `shop`) and `a2` (user `shop2`), so an attack
/// can aim at a neighbour's release.
struct World {
    _root: tempfile::TempDir,
    settings: Settings,
}

fn world() -> World {
    let root = tempfile::tempdir().unwrap();
    let apps = std::fs::canonicalize(root.path()).unwrap();
    let a1 = apps.join("a1");
    let a2 = apps.join("a2");
    for d in [&a1, &a2] {
        std::fs::create_dir_all(d.join("releases")).unwrap();
    }
    let s = Settings::parse(&format!(
        "host = \"web1\"\napps_root = \"{apps}\"\n[env.a1]\napp = \"shop-app\"\napp_dir = \"{a1}\"\napp_user = \"shop\"\ngated = false\nunits = [\"shop-daemon.service\"]\n[env.a2]\napp = \"other-app\"\napp_dir = \"{a2}\"\napp_user = \"shop2\"\ngated = false\n",
        apps = apps.display(),
        a1 = a1.display(),
        a2 = a2.display(),
    ))
    .unwrap();
    World { _root: root, settings: s }
}

fn app_dir(w: &World, env: &str) -> PathBuf {
    w.settings.env(env).unwrap().app_dir.clone()
}

/// A valid release folder with a manifest, as unpack would make one.
fn real_release(dir: &Path, name: &str) {
    let d = dir.join(name);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join(MANIFEST), format!("{{\"release\": \"{name}\", \"commit\": \"{COMMIT}\"}}")).unwrap();
}

/// The accounts on the machine, as the helper's checks see them.
struct People(HashMap<String, Account>);

impl Accounts for People {
    fn by_name(&self, n: &str) -> Result<Option<Account>, gshank_receive::Refused> {
        Ok(self.0.get(n).cloned())
    }
    fn by_uid(&self, u: u32) -> Result<Option<Account>, gshank_receive::Refused> {
        Ok(self.0.values().find(|a| a.uid == u).cloned())
    }
    fn group_ids(&self, a: &Account) -> Result<Vec<u32>, gshank_receive::Refused> {
        Ok(vec![a.gid])
    }
    fn group_by_name(&self, _: &str) -> Result<Option<u32>, gshank_receive::Refused> {
        Ok(None)
    }
    fn group_name(&self, gid: u32) -> Result<Option<String>, gshank_receive::Refused> {
        // Each account's own primary group, named after the account.
        Ok(self.0.values().find(|a| a.gid == gid).map(|a| a.name.clone()))
    }
    fn has_sudo_rules(&self, _: &str) -> Result<bool, gshank_receive::Refused> {
        Ok(false)
    }
    fn sudoers_group(&self, _: &str, _: u32) -> Result<Option<String>, gshank_receive::Refused> {
        Ok(None)
    }
    fn polkit_names(&self, _: &[String]) -> Result<Option<String>, gshank_receive::Refused> {
        Ok(None)
    }
    fn root_controlled(&self, _: &str) -> Result<bool, gshank_receive::Refused> {
        Ok(true)
    }
}

// ---- the env and release folder names the caller passes ------------------------

#[test]
fn release_folder_names_that_traverse_are_refused() {
    // If one of these passed, the helper would apply, switch or hook another env's release.
    let w = world();
    let e = w.settings.env("a1").unwrap();
    for name in ["..", "../v2", "a/b", "./v3", "a/../../a2/releases/v1", "v1/.."] {
        assert!(release_dir(e, name).is_err(), "{name:?}");
    }
}

#[test]
fn release_folder_names_that_are_absolute_paths_are_refused() {
    // An absolute folder would let the caller point root at any path on the machine.
    let w = world();
    let e = w.settings.env("a1").unwrap();
    for name in ["/", "/etc", "/etc/passwd", "/a2/releases/v1", app_dir(&w, "a2").join("releases").join("v1").to_str().unwrap()] {
        assert!(release_dir(e, name).is_err(), "{name:?}");
    }
}

#[test]
fn release_folder_names_that_look_like_options_are_refused() {
    // A leading dash read as a flag would pass an extra switch to systemctl or systemd-run.
    let w = world();
    let e = w.settings.env("a1").unwrap();
    for name in ["-e", "--help", "-x"] {
        assert!(release_dir(e, name).is_err(), "{name:?}");
    }
}

#[test]
fn release_folder_names_with_nul_newline_or_tab_are_refused() {
    // A NUL could truncate the name mid-path; a newline could forge another line of the caller's reply.
    let w = world();
    let e = w.settings.env("a1").unwrap();
    for name in ["v38\x00x", "v38\nx", "v38\tx", "v38\rx"] {
        assert!(release_dir(e, name).is_err(), "{name:?}");
    }
}

#[test]
fn release_folder_names_with_shell_metacharacters_or_unicode_are_refused() {
    // If any of these ran in a shell or opened the wrong folder, a hook could run the attacker's script.
    let w = world();
    let e = w.settings.env("a1").unwrap();
    for name in ["", "v38 x", "v38;reboot", "v38$(id)", "v38`id`", "v38|id", "v38&&id", "\"v38\"", "v38'", "v38é", "v38*", "v38?", "v38[", "v38\\"] {
        assert!(release_dir(e, name).is_err(), "{name:?}");
    }
    assert!(release_dir(e, &"a".repeat(161)).is_err(), "161 chars");
    assert!(release_dir(e, &"a".repeat(160)).is_ok(), "160 chars");
    for good in ["v38", "v38-12", "2026.10.11-3"] {
        assert!(release_dir(e, good).is_ok(), "{good:?}");
    }
}

#[test]
fn release_dir_points_only_inside_this_envs_own_releases() {
    // The name is checked, but the joined path must still land where the env's release lives.
    let w = world();
    for env in ["a1", "a2"] {
        let e = w.settings.env(env).unwrap();
        let p = release_dir(e, "v38-12").unwrap();
        assert_eq!(p, app_dir(&w, env).join("releases").join("v38-12"));
        assert!(p.starts_with(app_dir(&w, env)));
    }
}

#[test]
fn env_names_not_in_envs_toml_are_refused() {
    // An unknown or forged env name must not resolve to any app dir, lock or unit.
    let w = world();
    for name in ["", "a3", "../a1", "-e", "/etc", "A1", "a1 ", "a1\x00"] {
        assert!(w.settings.env(name).is_err(), "{name:?}");
    }
}

#[test]
fn manifest_of_a_missing_release_folder_is_refused() {
    // The helper must not read a manifest from a folder that is not there.
    let w = world();
    assert!(read_manifest(&app_dir(&w, "a1").join("releases").join("v99")).is_err());
}

#[test]
fn a_symlinked_release_folder_is_not_read_as_a_release() {
    // If the manifest were read through a link, a planted folder could hand env a1 the
    // release (and its hooks) of another env or of anywhere the link points.
    let w = world();
    real_release(&app_dir(&w, "a2").join("releases"), "v1");
    let link = app_dir(&w, "a1").join("releases").join("v38");
    std::os::unix::fs::symlink(app_dir(&w, "a2").join("releases").join("v1"), &link).unwrap();
    assert!(read_manifest(&link).is_err(), "read_manifest followed a symlinked release folder to another env's release");
}

#[test]
fn a_manifest_that_is_a_folder_is_refused() {
    // A folder in place of the manifest would be opened and read as a file's contents.
    let w = world();
    let d = app_dir(&w, "a1").join("releases").join("v38");
    std::fs::create_dir_all(&d).unwrap();
    std::fs::create_dir(d.join(MANIFEST)).unwrap();
    assert!(read_manifest(&d).unwrap_err().0.contains("plain file"));
}

// ---- the hook's command line ----------------------------------------------------

fn argv(w: &World, dir: &Path, who: &RunAs) -> Result<Vec<String>, gshank_receive::Refused> {
    let e = w.settings.env("a1").unwrap();
    let r = Run { env_name: "a1", release_dir: dir, release: "v38", commit: COMMIT, apps_root: w.settings.apps_root(), systemd: 259 };
    hook_argv(e, HookName::Install, who, &r)
}

#[test]
fn a_hook_release_folder_name_with_shell_metacharacters_is_refused() {
    // The folder becomes systemd-run's working directory and the hook's script runs from
    // it; a crafted name could reach outside the env's own release.
    let w = world();
    let shop = RunAs::Account("shop".into());
    for name in ["v38;reboot", "v38$(id)", "v38`id`", "v38|id", "v38 x", "v38é"] {
        let dir = app_dir(&w, "a1").join("releases").join(name);
        assert!(argv(&w, &dir, &shop).is_err(), "{name:?}");
    }
}

/// An env table built by hand, so hookcmd's own checks are tested without the settings
/// parser standing in for them.
fn hand_made_env(hook: Hooks) -> EnvSettings {
    EnvSettings {
        own_dirs: vec![],
        app: "shop-app".into(),
        app_dir: PathBuf::from("/services/shop-app"),
        app_user: "shop".into(),
        units: vec![],
        gated: false,
        passkeys: vec![],
        origin: None,
        migrates: false,
        on_failed_migration: None,
        state: vec![],
        snapshot_dir: None,
        quiet_hours: vec![],
        quiet: vec![],
        groups: vec![],
        secret_paths: vec![],
        credentials: vec![],
        hook,
        settle: None,
        root_paths: vec![],
        module: None,
        file_prefix: None,
        accounts: vec![],
        tmpfiles_dirs: vec![],
        hostnames: vec![],
        www_dirs: vec![],
        tls_files: vec![],
        nginx_prefix: None,
        nginx_ports: vec![],
        nginx_upstreams: vec![],
        nginx_includes: vec![],
        journal_reader: None,
    }
}

#[test]
fn hookcmd_does_not_trust_writable_folder_names_from_settings() {
    // A writable name lands in a systemd-run ReadWritePaths= property; a shell or
    // traversal smuggled in there would make the hook's sandbox write outside the app.
    let shop = RunAs::Account("shop".into());
    let dir = PathBuf::from("/services/shop-app/releases/v38-12");
    for w in ["data; id", "data|id", "$(id)", "data/x", "../etc", ".ssh", "/etc"] {
        let e = hand_made_env(Hooks { install: Some(Hook { user: None, writable: vec![w.into()], timeout: None, network: false }), ..Hooks::default() });
        let r = Run { env_name: "a1", release_dir: &dir, release: "v38", commit: COMMIT, apps_root: Path::new("/services"), systemd: 259 };
        // Note: a leading dash ("-x") is accepted: it lands in an absolute path, `ReadWritePaths=-/services/shop-app/-x`,
        // so it injects nothing; only a name that escapes or smuggles a shell/flag is refused.
        assert!(hook_argv(&e, HookName::Install, &shop, &r).is_err(), "{w:?}");
    }
}

#[test]
fn hooks_never_run_as_root() {
    // If the helper built a hook command for uid 0, a release's script would run as root.
    let shop = Account { name: "shop".into(), uid: 1001, gid: 1001 };
    let p = People(HashMap::from([("shop".to_string(), shop.clone()), ("root".to_string(), Account { name: "root".into(), uid: 0, gid: 0 })]));

    // The env's own app_user is root.
    let rooted = tempfile::tempdir().unwrap();
    let apps = std::fs::canonicalize(rooted.path()).unwrap();
    let s = Settings::parse(&format!(
        "host = \"web1\"\napps_root = \"{apps}\"\n[env.a1]\napp = \"shop-app\"\napp_dir = \"{a1}\"\napp_user = \"root\"\ngated = false\n",
        apps = apps.display(),
        a1 = apps.join("a1").display(),
    ))
    .unwrap();
    assert!(hook_run_as(&p, s.env("a1").unwrap(), HookName::Install).is_err(), "app_user root ran a hook");

    // A numeric uid in the hook's user.
    let e = hand_made_env(Hooks { install: Some(Hook { user: Some("0".into()), writable: vec![], timeout: None, network: false }), ..Hooks::default() });
    assert!(hook_run_as(&p, &e, HookName::Install).unwrap_err().0.contains("uid 0"));

    // The plain case: the env's app user.
    let plain = hand_made_env(Hooks::default());
    assert_eq!(hook_run_as(&p, &plain, HookName::Install).unwrap(), RunAs::Account("shop".into()));
}

#[test]
fn the_hook_command_names_the_app_user_not_root() {
    // The command it builds is what systemd runs: the uid in it is who the release's
    // script becomes, so it must be the env's account, never 0.
    let w = world();
    let dir = app_dir(&w, "a1").join("releases").join("v38-12");
    for who in [RunAs::Account("shop".into()), RunAs::Dynamic("svc".into())] {
        let a = argv(&w, &dir, &who).unwrap();
        assert!(!a.iter().any(|v| v.starts_with("--uid=0") || v.starts_with("--uid=root")), "{who:?}: {a:?}");
        let uids: Vec<String> = a.iter().filter(|v| v.starts_with("--uid=")).cloned().collect();
        let expected: Vec<String> = match &who {
            RunAs::Account(n) => vec![format!("--uid={n}")],
            RunAs::Dynamic(_) => vec![],
        };
        assert_eq!(uids, expected);
        if let RunAs::Dynamic(n) = &who {
            assert!(a.iter().any(|v| v == &format!("--property=User={n}")), "{who:?}");
        }
        assert_eq!(&a[a.len() - 3..], ["--", "/bin/sh", "deploy/install.sh"]);
    }
}

// ---- the env's lock and state files ----------------------------------------------

#[test]
fn env_lock_refuses_unplain_env_names() {
    // A crafted env name would name its lock `<run_dir>/<name>.lock`, so `-` or `..`
    // could lock (and hold up) another env's deploys.
    let missing = PathBuf::from("/nonexistent-gshank-t46");
    for name in ["", "a1 x", "../a1", "-e", "--help", "/etc", "a1\x00"] {
        assert!(env_lock(name, &missing).is_err(), "{name:?}");
    }
    assert!(!missing.exists(), "a bad env name made the run dir anyway");
}

#[test]
fn env_lock_refuses_a_run_dir_that_is_a_link_or_not_roots() {
    // If the run dir were a link or writable by others, someone could swap the lock file
    // it opens. Only the last step — the lock file itself being a link, which needs a
    // root-owned run dir — can only be tested as root on a target.
    let t = tempfile::tempdir().unwrap();
    let real = t.path().join("real");
    std::fs::create_dir(&real).unwrap();
    let link = t.path().join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    assert!(env_lock("a1", &link).is_err(), "symlinked run dir");

    let mine = t.path().join("mine");
    std::fs::create_dir(&mine).unwrap();
    std::fs::set_permissions(&mine, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(env_lock("a1", &mine).unwrap_err().0.contains("root"), "our own dir passed the root check");

    let group_writable = t.path().join("gw");
    std::fs::create_dir(&group_writable).unwrap();
    std::fs::set_permissions(&group_writable, std::fs::Permissions::from_mode(0o775)).unwrap();
    assert!(env_lock("a1", &group_writable).is_err(), "group-writable run dir");
}

#[test]
fn state_files_that_are_links_are_not_seen_by_the_holder_scan() {
    // If the scan followed a link, the app could point its state at any file on the
    // machine: `stop` would wait on that file's holders instead of the state's own.
    let root = tempfile::tempdir().unwrap();
    let apps = std::fs::canonicalize(root.path()).unwrap();
    let a1 = apps.join("a1");
    let db = a1.join("data").join("x.db");
    std::fs::create_dir_all(db.parent().unwrap()).unwrap();
    std::fs::write(&db, b"db").unwrap();
    std::os::unix::fs::symlink("/etc/hostname", a1.join("data").join("x.db-wal")).unwrap();
    let s = Settings::parse(&format!(
        "host = \"web1\"\napps_root = \"{apps}\"\n[env.a1]\napp = \"shop-app\"\napp_dir = \"{a1}\"\napp_user = \"shop\"\ngated = false\nstate = [\"{db}\"]\n",
        apps = apps.display(),
        a1 = a1.display(),
        db = db.display(),
    ))
    .unwrap();
    let e = s.env("a1").unwrap();
    let m = std::fs::metadata(&db).unwrap();
    assert_eq!(state_ids(e), vec![(m.dev(), m.ino())], "the link's target leaked into the scan");
}

// ---- the binary itself -----------------------------------------------------------

#[test]
fn the_binary_exits_cleanly_on_hostile_arguments() {
    // If a crafted argument made the helper panic or print something it mistook for a
    // result, the receiver could be fooled. The argument parser is a private function,
    // and before it runs the helper loads the root-owned envs.toml from a fixed path, so
    // the parser itself can only be exercised on a target as root; this pins what a
    // hostile argv still cannot do from the outside.
    let bin = env!("CARGO_BIN_EXE_gshank-recv-helper");
    for args in [
        vec!["--help"],
        vec!["-e"],
        vec![""],
        vec!["frobnicate"],
        vec!["switch"],
        vec!["switch", "zz-attack"],
        vec!["switch", "zz-attack", "v38", "v38", "extra"],
        vec!["switch", "zz-attack", "v38", "v38"],
        vec!["stop", "zz-attack", "extra"],
        vec!["apply", "zz-attack", "v38", "not-a-number"],
    ] {
        let out = std::process::Command::new(bin).args(&args).output().expect("run the helper");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{args:?} succeeded");
        assert!(err.contains("gshank-recv-helper: "), "{args:?}: {err:?}");
        assert!(!err.contains("panicked"), "{args:?} panicked: {err:?}");
    }
}
