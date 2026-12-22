//! The command line that runs one of a release's hooks (`deploy/preflight.sh`,
//! `install.sh`, `health.sh`) in a sandbox (deploy-model §3 "Hooks", §4).
//!
//! This only builds the `systemd-run` arguments. The caller (the root helper) has already
//! checked the account with [`crate::privileged`], and checked, without following links,
//! that the release folder is sealed (root-owned, writable by no one) and that each
//! writable folder is a real folder owned by the hook's account. The hook:
//! - runs `deploy/<hook>.sh` from the exact release folder it is given, never through the
//!   `current` link (preflight runs before the switch, and rollback checks the old release);
//! - runs as the env's account, or for `unit:<name>.service` as that unit's own dynamic
//!   user, with no state folder;
//! - gets no new privileges, no capabilities, no setuid, its own process view (so it can't
//!   reach the running app's files through `/proc/<pid>/root`), its own IPC, /tmp and
//!   /dev/shm, a read-only system, and no D-Bus or systemd sockets (polkit acts over them);
//! - sees the apps folder (`/services`) empty except its own app, read-only, plus the
//!   folders `envs.toml` lists as writable, made writable in place (never bind-mounted
//!   from a path that could be a link);
//! - reaches localhost only, unless the env lets it out;
//! - has the env's time limit, no stdin, and an environment of exactly `GSHANK_RELEASE`,
//!   `GSHANK_COMMIT` and `GSHANK_ENV` (the env's name, so one release's hooks can tell its
//!   envs apart).

use std::path::Path;

use crate::Refused;
use crate::settings::{EnvSettings, Hook};

/// The oldest systemd that can isolate a hook's process view (`PrivatePIDs=`).
pub const MIN_SYSTEMD: u32 = 257;

/// The three hooks a release may ship.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookName {
    Preflight,
    Install,
    Health,
}

impl HookName {
    pub fn as_str(self) -> &'static str {
        match self {
            HookName::Preflight => "preflight",
            HookName::Install => "install",
            HookName::Health => "health",
        }
    }

    /// This env's settings for the hook, if any.
    pub fn settings(self, e: &EnvSettings) -> Option<&Hook> {
        match self {
            HookName::Preflight => e.hook.preflight.as_ref(),
            HookName::Install => e.hook.install.as_ref(),
            HookName::Health => e.hook.health.as_ref(),
        }
    }
}

/// Who a hook runs as, once the caller has resolved and checked it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunAs {
    /// A static account, by name.
    Account(String),
    /// A unit's dynamic user: the name systemd gives it (the unit's `User=`, or the name
    /// derived from the unit).
    Dynamic(String),
}

/// What a hook run is about: the release and where it is unpacked.
#[derive(Debug, Clone)]
pub struct Run<'a> {
    pub env_name: &'a str,
    /// The release's sealed folder, `<app_dir>/releases/<name>`.
    pub release_dir: &'a Path,
    pub release: &'a str,
    pub commit: &'a str,
    /// The folder every app lives in (`/services`).
    pub apps_root: &'a Path,
    /// The machine's systemd version (`systemctl --version`).
    pub systemd: u32,
}

/// A release name: starts with a letter or digit, then letters, digits, `.`, `_`, `-`, `+`.
fn plain_release(s: &str) -> bool {
    (1..=128).contains(&s.len()) && s.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-+".contains(&b))
}

/// The `systemd-run` argv for `hook` of the env `e`, running as `run_as`.
pub fn hook_argv(e: &EnvSettings, hook: HookName, run_as: &RunAs, r: &Run) -> Result<Vec<String>, Refused> {
    let refuse = |why: String| Err(Refused(format!("hook {} of {}: {why}", hook.as_str(), r.env_name)));
    if r.systemd < MIN_SYSTEMD {
        return refuse(format!("this machine's systemd is {}; hooks need {MIN_SYSTEMD} or newer to isolate them from the running app", r.systemd));
    }
    if !plain_release(r.release) || !(r.commit.len() == 40 && r.commit.bytes().all(|b| b.is_ascii_hexdigit())) {
        return refuse(format!("release {:?} or commit {:?} is not plain", r.release, r.commit));
    }
    let app_dir = &e.app_dir;
    if r.release_dir.parent() != Some(app_dir.join("releases").as_path()) || r.release_dir.file_name().is_none_or(|f| !plain_release(&f.to_string_lossy())) {
        return refuse(format!("{} is not a folder in {}/releases", r.release_dir.display(), app_dir.display()));
    }
    if app_dir.parent() != Some(r.apps_root) {
        return refuse(format!("{} is not directly in {}", app_dir.display(), r.apps_root.display()));
    }
    let name = match run_as {
        RunAs::Account(n) | RunAs::Dynamic(n) => n,
    };
    if !crate::privileged::plain_name(name) {
        return refuse(format!("{name:?} is not a plain account name"));
    }
    let settings = hook.settings(e);
    let writable: &[String] = settings.map_or(&[], |h| &h.writable);
    if matches!(run_as, RunAs::Dynamic(_)) && !writable.is_empty() {
        return refuse("a unit's dynamic user may not be given writable folders".into());
    }
    if hook == HookName::Preflight && !writable.is_empty() {
        return refuse("preflight only reads".into());
    }
    for w in writable {
        if w.is_empty() || w.starts_with('.') || !w.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) {
            return refuse(format!("writable {w:?} is not one plain folder"));
        }
    }
    let timeout = settings.map_or(300, Hook::timeout_secs);
    let network = settings.is_some_and(|h| h.network);
    let script = format!("deploy/{}.sh", hook.as_str());

    let mut a: Vec<String> = ["/usr/bin/systemd-run", "--wait", "--pipe", "--collect", "--quiet", "--service-type=exec"].map(String::from).to_vec();
    a.push(format!("--unit=gshank-hook-{}-{}", r.env_name, hook.as_str()));
    match run_as {
        RunAs::Account(n) => a.push(format!("--uid={n}")),
        RunAs::Dynamic(n) => {
            a.push("--property=DynamicUser=yes".into());
            a.push(format!("--property=User={n}"));
        }
    }
    a.push(format!("--working-directory={}", r.release_dir.display()));
    a.push(format!("--property=RuntimeMaxSec={timeout}"));
    let mut props = sandbox_properties();
    if !network {
        props.push("IPAddressDeny=any".into());
        // The journal reader's hooks: 127.0.0.1 only, not the resolver's stub at 127.0.0.53
        // (docs/journal-exception.md, "The collector's own limits").
        props.push(if e.journal_reader.is_some() { "IPAddressAllow=127.0.0.1".into() } else { "IPAddressAllow=localhost".into() });
    }
    if e.journal_reader.is_some() {
        // And no unix sockets: IPAddressDeny doesn't cover them (crate::privileged::JOURNAL_FAMILIES).
        // Replace the sandbox's own list: systemd merges two allow-lists, so adding would keep AF_UNIX.
        props.retain(|p| !p.starts_with("RestrictAddressFamilies="));
        props.push(format!("RestrictAddressFamilies={}", crate::privileged::JOURNAL_FAMILIES));
    }
    // The apps folder empty but for this app: a fresh tmpfs over it, the app's own folder
    // read-only on top, then the listed folders made writable where they already are.
    props.push(format!("TemporaryFileSystem={}:ro", r.apps_root.display()));
    props.push(format!("BindReadOnlyPaths={}", app_dir.display()));
    for w in writable {
        // "-": a folder that doesn't exist yet must not stop the hook.
        props.push(format!("ReadWritePaths=-{}", app_dir.join(w).display()));
    }
    a.extend(props.into_iter().map(|p| format!("--property={p}")));
    a.push(format!("--setenv=GSHANK_RELEASE={}", r.release));
    a.push(format!("--setenv=GSHANK_COMMIT={}", r.commit));
    a.push(format!("--setenv=GSHANK_ENV={}", r.env_name));
    a.extend(["--".to_string(), "/bin/sh".to_string(), script]);
    Ok(a)
}

/// The sandbox every hook gets, whoever it runs as (and the module check, which shares it):
/// no privileges, a read-only system, its own process view, IPC, /tmp and /dev/shm, and no
/// D-Bus or systemd sockets. Network and folders are added by the caller.
pub fn sandbox_properties() -> Vec<String> {
    [
        "StandardInput=null",
        "NoNewPrivileges=yes",
        "CapabilityBoundingSet=",
        "AmbientCapabilities=",
        "RestrictSUIDSGID=yes",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        "PrivateTmp=yes",
        "PrivateDevices=yes",
        "PrivateIPC=yes",
        "PrivatePIDs=yes",
        "ProtectProc=invisible",
        "ProcSubset=pid",
        "ProtectKernelTunables=yes",
        "ProtectKernelModules=yes",
        "ProtectKernelLogs=yes",
        "ProtectControlGroups=yes",
        "ProtectClock=yes",
        "ProtectHostname=yes",
        "LockPersonality=yes",
        "RestrictRealtime=yes",
        "RestrictNamespaces=yes",
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
        "SystemCallArchitectures=native",
        "SystemCallFilter=@system-service",
        "SystemCallErrorNumber=EPERM",
        "KeyringMode=private",
        "UMask=0027",
        "TasksMax=512",
        "CPUWeight=20",
        "IOWeight=20",
        "TimeoutStopSec=15",
        "TemporaryFileSystem=/dev/shm",
        // polkit and systemd's own services act over these; a hook never needs them.
        "InaccessiblePaths=-/run/dbus",
        "InaccessiblePaths=-/run/systemd",
    ]
    .map(String::from)
    .to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::Settings;

    const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

    fn env(extra: &str) -> Settings {
        Settings::parse(&format!(
            "host = \"web1\"\n[env.web1-shop]\napp = \"shop\"\napp_dir = \"/services/shop\"\napp_user = \"shop\"\ngated = false\nunits = [\"shop-daemon.service\"]\n{extra}"
        ))
        .unwrap()
    }

    fn run(dir: &Path) -> Run<'_> {
        Run { env_name: "web1-shop", release_dir: dir, release: "v38", commit: COMMIT, apps_root: Path::new("/services"), systemd: 259 }
    }

    fn argv(s: &Settings, hook: HookName, who: RunAs) -> Result<Vec<String>, Refused> {
        hook_argv(s.env("web1-shop").unwrap(), hook, &who, &run(Path::new("/services/shop/releases/v38-12")))
    }

    #[test]
    fn an_install_hook_runs_sandboxed_in_its_own_release() {
        let s = env("[env.web1-shop.hook.install]\nwritable = [\"data\", \"logs\"]\ntimeout = \"20m\"\n");
        let a = argv(&s, HookName::Install, RunAs::Account("shop".into())).unwrap();
        let has = |x: &str| a.iter().any(|v| v == x);
        assert_eq!(a[0], "/usr/bin/systemd-run");
        assert!(has("--uid=shop"));
        assert!(has("--working-directory=/services/shop/releases/v38-12"), "the exact release, never current");
        assert!(!a.iter().any(|v| v.contains("/current")));
        assert!(has("--property=RuntimeMaxSec=1200"));
        for p in [
            "NoNewPrivileges=yes",
            "ProtectSystem=strict",
            "ProtectHome=yes",
            "PrivateTmp=yes",
            "PrivatePIDs=yes",
            "ProtectProc=invisible",
            "PrivateIPC=yes",
            "CapabilityBoundingSet=",
            "RestrictSUIDSGID=yes",
            "StandardInput=null",
            "InaccessiblePaths=-/run/dbus",
            "InaccessiblePaths=-/run/systemd",
            "TemporaryFileSystem=/dev/shm",
            "IPAddressDeny=any",
            "IPAddressAllow=localhost",
            "UMask=0027",
        ] {
            assert!(has(&format!("--property={p}")), "{p}");
        }
        assert!(has("--property=TemporaryFileSystem=/services:ro"));
        assert!(has("--property=BindReadOnlyPaths=/services/shop"));
        assert!(has("--property=ReadWritePaths=-/services/shop/data"));
        assert!(has("--property=ReadWritePaths=-/services/shop/logs"));
        assert!(!a.iter().any(|v| v.starts_with("--property=BindPaths")), "never a bind from a path that could be a link");
        assert!(has("--setenv=GSHANK_RELEASE=v38"));
        assert!(has(&format!("--setenv=GSHANK_COMMIT={COMMIT}")));
        assert!(has("--setenv=GSHANK_ENV=web1-shop"), "{a:?}");
        assert_eq!(&a[a.len() - 3..], ["--", "/bin/sh", "deploy/install.sh"]);
    }

    #[test]
    fn each_hook_runs_only_its_own_script_with_a_default_limit() {
        let s = env("");
        for (h, script) in [(HookName::Preflight, "deploy/preflight.sh"), (HookName::Health, "deploy/health.sh")] {
            let a = argv(&s, h, RunAs::Account("shop".into())).unwrap();
            assert_eq!(a.last().unwrap(), script);
            assert!(a.iter().any(|v| v == "--property=RuntimeMaxSec=300"));
            assert!(!a.iter().any(|v| v.starts_with("--property=ReadWritePaths=")), "nothing writable unless listed");
        }
    }

    #[test]
    fn the_journal_readers_hooks_reach_127_0_0_1_only() {
        let k = "passkeys = [\"es256:MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEf1GjJbRCUVe6hRmfhEF8ndbGWB2Ycege3Ua022UByiTHfqfMjVCnJyrQk8DpVZsxVQTYqaW341g98epMhjHLfA\"]\norigin = \"https://greenshank.example.com\"";
        let s = Settings::parse(&format!("host = \"web1\"\n[env.logs-collector]\napp = \"logship\"\napp_dir = \"/services/logship\"\napp_user = \"logship\"\njournal_reader = \"logship\"\nunits = [\"logship.service\"]\ngated = true\n{k}\n")).unwrap();
        let r = Run { env_name: "logs-collector", ..run(Path::new("/services/logship/releases/v1-1")) };
        let a = hook_argv(s.env("logs-collector").unwrap(), HookName::Health, &RunAs::Account("logship".into()), &r).unwrap();
        assert!(a.iter().any(|v| v == "--property=IPAddressAllow=127.0.0.1"), "{a:?}");
        assert!(a.iter().any(|v| v == "--property=IPAddressDeny=any"));
        assert!(!a.iter().any(|v| v.contains("IPAddressAllow=localhost")), "not the resolver's stub at 127.0.0.53");
        let fam: Vec<_> = a.iter().filter(|v| v.starts_with("--property=RestrictAddressFamilies=")).collect();
        assert_eq!(fam, ["--property=RestrictAddressFamilies=AF_INET AF_INET6"], "one list, no unix sockets (systemd merges allow-lists)");
    }

    #[test]
    fn network_beyond_localhost_only_when_the_env_says_so() {
        let s = env("[env.web1-shop.hook.install]\nnetwork = true\n");
        let a = argv(&s, HookName::Install, RunAs::Account("shop".into())).unwrap();
        assert!(!a.iter().any(|v| v.contains("IPAddressDeny")));
    }

    #[test]
    fn a_units_dynamic_user_gets_no_state_and_nothing_writable() {
        let s = env("");
        let a = argv(&s, HookName::Health, RunAs::Dynamic("mon".into())).unwrap();
        assert!(a.iter().any(|v| v == "--property=DynamicUser=yes"));
        assert!(a.iter().any(|v| v == "--property=User=mon"));
        assert!(!a.iter().any(|v| v.starts_with("--uid=") || v.contains("StateDirectory")));
        let s = env("[env.web1-shop.hook.health]\nwritable = [\"data\"]\n");
        assert!(argv(&s, HookName::Health, RunAs::Dynamic("mon".into())).unwrap_err().0.contains("dynamic user"));
    }

    #[test]
    fn preflight_only_reads_and_writable_names_are_plain() {
        // The settings refuse a writable preflight outright...
        let bad = "host = \"web1\"\n[env.web1-shop]\napp = \"shop\"\napp_dir = \"/services/shop\"\napp_user = \"shop\"\ngated = false\n[env.web1-shop.hook.preflight]\nwritable = [\"data\"]\n";
        let e = Settings::parse(bad).unwrap_err().0;
        assert!(e.contains("preflight only reads"), "{e}");
        let dir = Path::new("/services/shop/releases/v38-12");
        // None of these may ever reach a rendered hook, at whichever layer they are refused.
        for bad in ["", ".", "..", "data logs", "../data", "data/inner", "x;y", "releases", "current"] {
            let w = format!(
                "host = \"web1\"\n[env.web1-shop]\napp = \"shop\"\napp_dir = \"/services/shop\"\napp_user = \"shop\"\ngated = false\n[env.web1-shop.hook.install]\nwritable = [\"{bad}\"]\n"
            );
            let refused = match Settings::parse(&w) {
                Err(_) => true,
                Ok(s) => hook_argv(s.env("web1-shop").unwrap(), HookName::Install, &RunAs::Account("shop".into()), &run(dir)).is_err(),
            };
            assert!(refused, "{bad:?} rendered a hook");
        }
        let s = env("[env.web1-shop.hook.install]\nwritable = [\"da.ta\", \"logs-2\"]\n");
        let a = argv(&s, HookName::Install, RunAs::Account("shop".into())).unwrap();
        assert!(a.iter().any(|v| v == "--property=ReadWritePaths=-/services/shop/da.ta"));
        assert!(a.iter().any(|v| v == "--property=ReadWritePaths=-/services/shop/logs-2"));
    }

    #[test]
    fn the_unit_the_limit_and_the_three_env_vars_are_rendered_exactly() {
        let s = env("[env.web1-shop.hook.health]\ntimeout = \"90s\"\n");
        let a = argv(&s, HookName::Health, RunAs::Account("shop".into())).unwrap();
        assert!(a.iter().any(|v| v == "--property=RuntimeMaxSec=90"));
        assert!(a.iter().any(|v| v == "--unit=gshank-hook-web1-shop-health"));
        let setenv: Vec<&String> = a.iter().filter(|v| v.starts_with("--setenv=")).collect();
        assert_eq!(setenv, vec![&String::from("--setenv=GSHANK_RELEASE=v38"), &format!("--setenv=GSHANK_COMMIT={COMMIT}"), &String::from("--setenv=GSHANK_ENV=web1-shop")]);
        let s = env("[env.web1-shop.hook.health]\ntimeout = \"1h\"\n");
        assert!(argv(&s, HookName::Health, RunAs::Account("shop".into())).unwrap().iter().any(|v| v == "--property=RuntimeMaxSec=3600"));
    }

    #[test]
    fn a_release_name_may_carry_a_plus_but_the_commit_is_exactly_40_hex() {
        let s = env("");
        let e = s.env("web1-shop").unwrap();
        let shop = RunAs::Account("shop".into());
        let dir = Path::new("/services/shop/releases/v38+1");
        assert!(hook_argv(e, HookName::Health, &shop, &Run { release: "v38+1", release_dir: dir, ..run(dir) }).is_ok());
        for commit in ["0123456789abcdef0123456789abcdef0123456", "0123456789abcdef0123456789abcdef012345678"] {
            assert!(hook_argv(e, HookName::Health, &shop, &Run { commit, ..run(dir) }).is_err(), "{commit} ({} chars)", commit.len());
        }
    }

    /// One draw from a xorshift state (the same recipe as gshank-receive's t81 test).
    fn draw(x: &mut u64, n: usize) -> usize {
        *x ^= *x << 13;
        *x ^= *x >> 7;
        *x ^= *x << 17;
        (*x % n as u64) as usize
    }

    /// 5,000 random release names and commits: `hook_argv` accepts exactly the plain release
    /// names with a 40-hex-digit commit, and an accepted argv carries no control character,
    /// names the exact release folder, and never the `current` link.
    #[test]
    fn random_names_are_accepted_exactly_when_plain() {
        let s = env("");
        let e = s.env("web1-shop").unwrap();
        let shop = RunAs::Account("shop".into());
        let pool: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789._-+/\nABCDEF0123456789";
        let name = |xs: &mut u64| -> String {
            let len = if draw(xs, 2) == 0 { draw(xs, 131) } else { 39 + draw(xs, 3) };
            (0..len).map(|_| pool[draw(xs, pool.len())] as char).collect()
        };
        let dir = Path::new("/services/shop/releases/v38-12");
        let mut xs: u64 = 0x0a87c493b5166ab5;
        for i in 0..5000u64 {
            let release = name(&mut xs);
            let commit = name(&mut xs);
            let r = Run { release: &release, commit: &commit, ..run(dir) };
            let want = plain_release(&release) && commit.len() == 40 && commit.bytes().all(|b| b.is_ascii_hexdigit());
            let a = hook_argv(e, HookName::Health, &shop, &r);
            assert_eq!(a.is_ok(), want, "case {i}: release {release:?} commit {commit:?}");
            if let Ok(a) = a {
                assert!(a.iter().all(|v| !v.contains(['\0', '\n'])), "case {i}: a control character");
                assert!(a.iter().any(|v| v == &format!("--working-directory={}", dir.display())), "case {i}: the exact release folder");
                assert!(!a.iter().any(|v| v.contains("/current")), "case {i}: current");
            }
        }
    }

    #[test]
    fn odd_names_folders_and_old_systemd_are_refused() {
        let s = env("");
        let e = s.env("web1-shop").unwrap();
        let dir = Path::new("/services/shop/releases/v38-12");
        for who in [RunAs::Account("root; rm".into()), RunAs::Account("-U".into()), RunAs::Dynamic("Mon".into())] {
            assert!(hook_argv(e, HookName::Health, &who, &run(dir)).is_err(), "{who:?}");
        }
        let shop = RunAs::Account("shop".into());
        let bad_commit = "g".repeat(40);
        for (release, commit) in [("v38 x", COMMIT), ("v38", "abc"), ("v38\n", COMMIT), ("", COMMIT), ("..", COMMIT), (".", COMMIT), ("v38", bad_commit.as_str())] {
            let r = Run { release, commit, ..run(dir) };
            assert!(hook_argv(e, HookName::Health, &shop, &r).is_err(), "{release:?} {commit:?}");
        }
        for d in ["/services/shop/current", "/services/shop/releases/..", "/services/other/releases/v1", "/services/shop/releases/a/b", "/tmp/v38"] {
            assert!(hook_argv(e, HookName::Health, &shop, &run(Path::new(d))).is_err(), "{d}");
        }
        let old = Run { systemd: 252, ..run(dir) };
        assert!(hook_argv(e, HookName::Health, &shop, &old).unwrap_err().0.contains("257"));
        let elsewhere = Run { apps_root: Path::new("/opt"), ..run(dir) };
        assert!(hook_argv(e, HookName::Health, &shop, &elsewhere).is_err());
    }
}
