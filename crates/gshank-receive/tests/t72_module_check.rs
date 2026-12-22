#![allow(clippy::type_complexity)]
//! Module envs, step 2: the module check's pure parts (docs/module-envs.md, step 2).

use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use gshank_receive::modulecheck::{
    MAX_BYTES, MAX_FILES, MAX_SHOWN, Verdict, check_argv, clean, configured_modules_dir, copy_once, env_only_keys_set, judge, new_fails, parse_report, stage,
};
use gshank_receive::settings::ModuleSettings;

/// The example program's env-only keys (a module env's `env_only`).
fn keys() -> Vec<String> {
    ["MON_METRICS_URL", "MON_BIND", "MON_DATA_DIR", "MON_PUBLIC_URL", "MON_METRICS_AUTH_FILE"].map(String::from).to_vec()
}

fn m() -> ModuleSettings {
    ModuleSettings {
        service: "auth".into(),
        modules_dir: PathBuf::from("/etc/mon/modules.d"),
        program: PathBuf::from("/usr/local/bin/mon"),
        program_env: None,
        unit: "mon.service".into(),
        release_dir: "mon".into(),
        config: PathBuf::from("/etc/mon/mon.toml"),
        check_net: vec!["192.0.2.18".into()],
        health: "http://127.0.0.1:8787/healthz".into(),
        pass_metric: "mon_last_pass_timestamp_seconds".into(),
        env_only: vec![],
    }
}

fn write(p: &Path, text: &str, mode: u32) {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, text).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

// --- copy_once -----------------------------------------------------------------------

#[test]
fn copy_once_copies_the_release_file_and_refuses_anything_else() {
    let t = tempfile::tempdir().unwrap();
    let rel = t.path().join("rel");
    write(&rel.join("mon/auth.toml"), "[service]\nname = \"auth\"\n", 0o644);
    let dest = t.path().join("module.toml");
    let bytes = copy_once(&rel, &m(), &dest).unwrap();
    assert_eq!(bytes, b"[service]\nname = \"auth\"\n");
    assert_eq!(std::fs::read(&dest).unwrap(), bytes);
    assert_eq!(std::fs::metadata(&dest).unwrap().permissions().mode() & 0o777, 0o644);
    // dest must not exist yet.
    assert!(copy_once(&rel, &m(), &dest).is_err(), "dest exists");

    // Missing, a link, a folder, too big, not UTF-8: refused.
    let cases: [(&str, Box<dyn Fn(&Path)>); 5] = [
        ("missing", Box::new(|_r: &Path| {})),
        (
            "a link",
            Box::new(|r: &Path| {
                std::fs::create_dir_all(r.join("mon")).unwrap();
                symlink("/etc/hostname", r.join("mon/auth.toml")).unwrap();
            }),
        ),
        ("a folder", Box::new(|r: &Path| std::fs::create_dir_all(r.join("mon/auth.toml")).unwrap())),
        ("too big", Box::new(|r: &Path| write(&r.join("mon/auth.toml"), &"x".repeat(MAX_BYTES as usize + 1), 0o644))),
        (
            "not UTF-8",
            Box::new(|r: &Path| {
                std::fs::create_dir_all(r.join("mon")).unwrap();
                std::fs::write(r.join("mon/auth.toml"), [0xff, 0xfe, 0x00]).unwrap();
            }),
        ),
    ];
    for (i, (why, make)) in cases.iter().enumerate() {
        let r = t.path().join(format!("r{i}"));
        std::fs::create_dir_all(&r).unwrap();
        make(&r);
        assert!(copy_once(&r, &m(), &t.path().join(format!("d{i}"))).is_err(), "{why}");
        assert!(!t.path().join(format!("d{i}")).exists(), "{why}: nothing written");
    }
    // A link in the middle (mon/ itself is a link): refused.
    let r = t.path().join("rl");
    write(&t.path().join("elsewhere/auth.toml"), "x", 0o644);
    std::fs::create_dir_all(&r).unwrap();
    symlink(t.path().join("elsewhere"), r.join("mon")).unwrap();
    assert!(copy_once(&r, &m(), &t.path().join("dl")).is_err(), "mon/ is a link");
}

// --- stage ----------------------------------------------------------------------------

#[test]
fn stage_copies_plain_toml_files_swaps_in_the_new_module_and_skips_the_rest() {
    let t = tempfile::tempdir().unwrap();
    let live = t.path().join("live");
    write(&live.join("shop.toml"), "shop", 0o644);
    write(&live.join("auth.toml"), "old auth", 0o644);
    write(&live.join("README"), "not a module", 0o644);
    std::fs::create_dir_all(live.join("notes")).unwrap();
    let staged = t.path().join("staged");
    std::fs::create_dir(&staged).unwrap();
    let mut skipped = stage(&live, &m(), b"new auth", &staged).unwrap();
    skipped.sort();
    assert_eq!(skipped, ["README", "notes"]);
    let mut names: Vec<String> = std::fs::read_dir(&staged).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    names.sort();
    assert_eq!(names, ["auth.toml", "shop.toml"]);
    assert_eq!(std::fs::read(staged.join("auth.toml")).unwrap(), b"new auth");
    assert_eq!(std::fs::read(staged.join("shop.toml")).unwrap(), b"shop");
    for n in &names {
        assert_eq!(std::fs::symlink_metadata(staged.join(n)).unwrap().permissions().mode() & 0o777, 0o644, "{n}");
    }
}

#[test]
fn stage_refuses_what_mon_would_load_but_the_check_would_not_see() {
    // The program loads every entry ending in .toml: a link, a folder, a dotfile.
    for (i, make) in [
        Box::new(|l: &Path| symlink("/etc/hostname", l.join("evil.toml")).unwrap()) as Box<dyn Fn(&Path)>,
        Box::new(|l: &Path| std::fs::create_dir(l.join("sub.toml")).unwrap()),
        Box::new(|l: &Path| write(&l.join(".hidden.toml"), "x", 0o644)),
    ]
    .into_iter()
    .enumerate()
    {
        let t = tempfile::tempdir().unwrap();
        let live = t.path().join("live");
        std::fs::create_dir(&live).unwrap();
        make(&live);
        let staged = t.path().join("staged");
        std::fs::create_dir(&staged).unwrap();
        assert!(stage(&live, &m(), b"a", &staged).is_err(), "case {i}");
    }
}

#[test]
fn files_are_0644_whatever_the_umask_or_the_sources_mode() {
    let t = tempfile::tempdir().unwrap();
    let live = t.path().join("live");
    write(&live.join("shop.toml"), "shop", 0o755);
    let staged = t.path().join("staged");
    std::fs::create_dir(&staged).unwrap();
    // SAFETY: tests in this file don't depend on the umask otherwise.
    let old = unsafe { libc::umask(0o077) };
    let r = stage(&live, &m(), b"a", &staged);
    let rel = t.path().join("rel");
    write(&rel.join("mon/auth.toml"), "x", 0o600);
    let c = copy_once(&rel, &m(), &t.path().join("copy.toml"));
    unsafe { libc::umask(old) };
    r.unwrap();
    c.unwrap();
    for p in [staged.join("shop.toml"), staged.join("auth.toml"), t.path().join("copy.toml")] {
        assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o644, "{}", p.display());
    }
}

#[test]
fn a_service_name_never_climbs_out_of_its_folder() {
    let t = tempfile::tempdir().unwrap();
    let mut bad = m();
    bad.service = "../x".into();
    write(&t.path().join("x.toml"), "outside", 0o644);
    let rel = t.path().join("rel");
    std::fs::create_dir_all(rel.join("mon")).unwrap();
    assert!(copy_once(&rel, &bad, &t.path().join("d")).is_err());
    let live = t.path().join("live");
    std::fs::create_dir(&live).unwrap();
    let staged = t.path().join("staged");
    std::fs::create_dir(&staged).unwrap();
    assert!(stage(&live, &bad, b"a", &staged).is_err());
    assert!(check_argv("mon1", &bad, Path::new("/run/x"), true).is_err());
}

#[test]
fn stage_adds_the_module_when_the_live_folder_has_none() {
    let t = tempfile::tempdir().unwrap();
    let live = t.path().join("live");
    write(&live.join("shop.toml"), "shop", 0o644);
    let staged = t.path().join("staged");
    std::fs::create_dir(&staged).unwrap();
    stage(&live, &m(), b"first auth", &staged).unwrap();
    assert_eq!(std::fs::read(staged.join("auth.toml")).unwrap(), b"first auth");
}

#[test]
fn stage_refuses_unreadable_huge_or_too_many_files() {
    let t = tempfile::tempdir().unwrap();
    let mk = |name: &str| {
        let live = t.path().join(name).join("live");
        std::fs::create_dir_all(&live).unwrap();
        let staged = t.path().join(name).join("staged");
        std::fs::create_dir(&staged).unwrap();
        (live, staged)
    };
    let (live, staged) = mk("private");
    write(&live.join("secret.toml"), "x", 0o600);
    assert!(stage(&live, &m(), b"a", &staged).is_err(), "not world-readable");
    let (live, staged) = mk("huge");
    write(&live.join("big.toml"), &"x".repeat(MAX_BYTES as usize + 1), 0o644);
    assert!(stage(&live, &m(), b"a", &staged).is_err(), "too big");
    let (live, staged) = mk("many");
    for i in 0..MAX_FILES {
        write(&live.join(format!("m{i}.toml")), "x", 0o644);
    }
    assert!(stage(&live, &m(), b"a", &staged).is_err(), "64 others plus the module is 65");
    let (live, staged) = mk("just");
    for i in 0..MAX_FILES - 1 {
        write(&live.join(format!("m{i}.toml")), "x", 0o644);
    }
    assert!(stage(&live, &m(), b"a", &staged).is_ok(), "63 others plus the module is 64");
    let (live, staged) = mk("replace");
    write(&live.join("auth.toml"), "old", 0o644);
    for i in 0..MAX_FILES - 1 {
        write(&live.join(format!("m{i}.toml")), "x", 0o644);
    }
    assert!(stage(&live, &m(), b"a", &staged).is_ok(), "auth.toml replaced, 63 others: 64");
}

// --- check_argv -----------------------------------------------------------------------

#[test]
fn the_check_is_exactly_doctor_on_the_staged_folder_in_the_sandbox() {
    let a = check_argv("mon1-auth-module", &m(), Path::new("/run/gshank-apply/mon1-auth-module-7/staged"), true).unwrap();
    let tail = ["--", "/usr/local/bin/mon", "-c", "/etc/mon/mon.toml", "doctor", "--modules-dir", "/run/gshank-apply/mon1-auth-module-7/staged", "--only-module", "auth", "--json"];
    assert_eq!(&a[a.len() - tail.len()..], tail);
    assert_eq!(a[0], "/usr/bin/systemd-run");
    for must in [
        "--wait",
        "--pipe",
        "--collect",
        "--quiet",
        "--service-type=exec",
        "--unit=gshank-modcheck-mon1-auth-module",
        "--property=DynamicUser=yes",
        "--working-directory=/",
        "--property=RuntimeMaxSec=120",
        "--property=IPAddressDeny=any",
        "--property=IPAddressAllow=localhost",
        "--property=IPAddressAllow=192.0.2.18",
        "--property=InaccessiblePaths=-/run/mon",
        "--property=TemporaryFileSystem=/services:ro",
    ] {
        assert!(a.iter().any(|x| x == must), "missing {must}");
    }
    for p in gshank_receive::hookcmd::sandbox_properties() {
        assert!(a.contains(&format!("--property={p}")), "missing sandbox {p}");
    }
    assert!(!a.iter().any(|x| x.starts_with("--property=User=") || x.starts_with("--uid=")), "a fresh dynamic user, never a named one");
    assert!(!a.iter().any(|x| x.starts_with("--setenv")), "no environment from anywhere");
    // The whole-folder run has no --only-module.
    let w = check_argv("mon1-auth-module", &m(), Path::new("/run/gshank-apply/mon1-auth-module-7/staged"), false).unwrap();
    assert!(!w.iter().any(|x| x == "--only-module"));
    assert_eq!(w.last().unwrap(), "--json");
}

#[test]
fn check_net_can_only_name_addresses() {
    for bad in ["1.2.3.4 any", "any", "0.0.0.0/0", "1.2.3.4/8", "::1", "localhost", ""] {
        let mut b = m();
        b.check_net = vec![bad.into()];
        assert!(check_argv("mon1", &b, Path::new("/run/x"), true).is_err(), "{bad:?}");
    }
}

#[test]
fn the_check_refuses_odd_names_and_paths() {
    assert!(check_argv("Mon1", &m(), Path::new("/run/x/staged"), true).is_err());
    assert!(check_argv("a b", &m(), Path::new("/run/x/staged"), true).is_err());
    assert!(check_argv("mon1", &m(), Path::new("run/x"), true).is_err());
    assert!(check_argv("mon1", &m(), Path::new("/run/x y"), true).is_err());
    assert!(check_argv("mon1", &m(), Path::new("/run/../x"), true).is_err());
    let mut b = m();
    b.program = PathBuf::from("/usr/local/bin/cur lew");
    assert!(check_argv("mon1", &b, Path::new("/run/x"), true).is_err());
}

// --- judge and new_fails ---------------------------------------------------------------

fn doctor(ok: bool, lines: &[(&str, &str, &str)]) -> Vec<u8> {
    // Real lines also carry a module name: other fields are allowed.
    let l: Vec<serde_json::Value> = lines.iter().map(|(level, key, text)| serde_json::json!({"level": level, "key": key, "text": text, "module": "auth"})).collect();
    serde_json::to_vec(&serde_json::json!({"ok": ok, "lines": l})).unwrap()
}

#[test]
fn judge_passes_only_a_clean_run() {
    judge(0, &doctor(true, &[("ok", "backend", "fine"), ("warn", "budget", "close"), ("ignored", "rule:shop:x", "other module")]), b"").unwrap();
    for (status, out, err, why) in [
        (1, b"".to_vec(), b"Error: modules.d/auth.toml: unknown field `x`\n".to_vec(), "a load error"),
        (0, doctor(false, &[]), vec![], "ok false"),
        (1, doctor(false, &[("FAIL", "rule:auth:up", "returned no sample")]), vec![], "a FAIL"),
        (0, doctor(true, &[("FAIL", "rule:auth:up", "returned no sample")]), vec![], "a FAIL even with ok true"),
        (0, b"not json".to_vec(), vec![], "not JSON"),
        (0, [doctor(true, &[]), doctor(true, &[])].concat(), vec![], "two objects"),
        (0, b"{\"ok\": true}".to_vec(), vec![], "no lines"),
        (0, [doctor(true, &[]), vec![b' '; MAX_BYTES as usize]].concat(), vec![], "over the limit"),
    ] {
        let e = judge(status, &out, &err).expect_err(why).0;
        assert!(!e.is_empty(), "{why}");
    }
    let e = judge(1, b"", b"warming up\nError: modules.d/auth.toml: unknown field `x`\n").unwrap_err().0;
    assert!(e.contains("unknown field"), "the load error is shown: {e}");
    // The program puts the cause on the lines after `Error:`.
    let e = judge(1, b"", b"Error: x.toml: TOML parse error at line 3, column 1\n  |\n3 | bogus = 1\nunknown field `bogus`, expected one of `name`\n").unwrap_err().0;
    assert!(e.contains("TOML parse error") && e.contains("unknown field `bogus`"), "{e}");
    // No Error: line: the last thing it said, or a guess when there's nothing at all.
    let e = judge(1, b"", b"Unknown assignment: Bogus=1\n").unwrap_err().0;
    assert!(e.contains("Unknown assignment"), "{e}");
    let e = judge(1, b"partial", b"").unwrap_err().0;
    assert!(e.contains("no report"), "{e}");
}

#[test]
fn judge_shows_at_most_twenty_fail_lines() {
    let many: Vec<(String, String)> = (0..30).map(|i| (format!("rule:auth:r{i}"), format!("rule {i} failed"))).collect();
    let lines: Vec<(&str, &str, &str)> = many.iter().map(|(k, t)| ("FAIL", k.as_str(), t.as_str())).collect();
    let e = judge(1, &doctor(false, &lines), b"").unwrap_err().0;
    assert!(e.contains("rule 19 failed") && !e.contains("rule 20 failed"), "{e}");
}

#[test]
fn parse_report_reads_ok_and_the_fails() {
    let (ok, v) = parse_report(&doctor(false, &[("ok", "a", "fine"), ("FAIL", "other", "x broke"), ("ignored", "b", "t"), ("FAIL", "other", "y broke")])).unwrap();
    assert!(!ok);
    assert_eq!(v.fails, [("other".to_string(), "x broke".to_string()), ("other".to_string(), "y broke".to_string())]);
    for bad in [
        &b"{\"ok\": true, \"lines\": [{\"level\": \"FAIL\", \"level\": \"ok\", \"key\": \"k\", \"text\": \"t\"}]}"[..],
        b"{\"ok\": true, \"lines\": [{\"level\": \"ok\", \"key\": 5, \"text\": \"t\"}]}",
        b"{\"ok\": true, \"lines\": [{\"level\": \"maybe\", \"key\": \"k\", \"text\": \"t\"}]}",
    ] {
        assert!(parse_report(bad).is_err(), "{}", String::from_utf8_lossy(bad));
    }
}

#[test]
fn new_fails_are_other_modules_fails_the_new_module_caused() {
    let v = |f: &[(&str, &str)], o: &[(&str, &str)]| Verdict {
        fails: f.iter().map(|(k, t)| (k.to_string(), t.to_string())).collect(),
        others: o.iter().map(|(k, t)| (k.to_string(), t.to_string())).collect(),
    };
    // live: a whole-folder run; staged: the --only-module run, other modules' FAILs as others.
    let live = v(&[("other", "shop x broke")], &[]);
    let staged = v(&[], &[("other", "shop x broke"), ("other", "shop y broke"), ("budget", "over")]);
    assert_eq!(new_fails(&live, &staged), ["other: shop y broke", "budget: over"]);
    // Each live FAIL cancels one matching staged one, not all.
    assert_eq!(new_fails(&v(&[("k", "t")], &[]), &v(&[], &[("k", "t"), ("k", "t")])), ["k: t"]);
    // Ages and timings change between the two runs: digits don't count.
    assert!(
        new_fails(&v(&[("shop:stale", "shop: produced 61 s ago, older than stale_grace")], &[]), &v(&[], &[("shop:stale", "shop: produced 63 s ago, older than stale_grace")]))
            .is_empty()
    );
    // The staged run's own FAILs are judge's business, not this.
    assert!(new_fails(&v(&[], &[]), &v(&[("auth:x", "t")], &[])).is_empty());
}

#[test]
fn clean_strips_control_and_format_characters_and_caps_length() {
    assert_eq!(clean("a\u{1b}[2Jb\nc\u{202e}d\u{7}"), "a[2Jbcd");
    assert_eq!(clean(&"x".repeat(MAX_SHOWN + 50)).chars().count(), MAX_SHOWN);
}

// --- mon.toml and the env file -----------------------------------------------------

#[test]
fn modules_dir_is_read_from_mon_toml() {
    assert_eq!(
        configured_modules_dir("bind = \"0.0.0.0:8787\"\nmodules_dir = \"/etc/mon/modules.d\"\n[backends]\nlogs = \"http://web1:9428\"\n").unwrap(),
        Some(PathBuf::from("/etc/mon/modules.d"))
    );
    assert_eq!(configured_modules_dir("bind = \"0.0.0.0:8787\"\n").unwrap(), None);
    assert_eq!(configured_modules_dir("[backends]\nmodules_dir = \"/x\"\n").unwrap(), None, "only the top-level key");
    assert!(configured_modules_dir("modules_dir = ").is_err());
    assert!(configured_modules_dir("modules_dir = 5\n").is_err(), "not a string");
}

#[test]
fn env_file_names_are_read_and_values_never() {
    let text = "# comment\nMON_PUSHOVER_TOKEN=secret\n\nexport MON_BIND=0.0.0.0:9\nMON_METRICS_URL=\"http://x\"\n  MON_DATA_DIR = /x\nNOT_MON_PUBLIC_URL=y\n";
    let mut k = env_only_keys_set(text, &keys());
    k.sort();
    assert_eq!(k, ["MON_BIND", "MON_DATA_DIR", "MON_METRICS_URL"]);
    assert!(env_only_keys_set("MON_PUSHOVER_TOKEN=MON_BIND=x\n", &keys()).is_empty(), "a value naming a key is a value");
    assert_eq!(env_only_keys_set("\tMON_BIND\t=1\n", &keys()), ["MON_BIND"]);
}

// --- from code review round 1 ----------------------------------------------------------

#[test]
fn reports_with_escapes_parse_and_duplicates_anywhere_are_refused() {
    // The program writes `{:?}` into its texts: quotes and \u escapes are ordinary.
    let real = br#"{"ok":false,"lines":[{"level":"FAIL","key":"rule:auth:\"up\"","text":"rule \"x\" ok \u00e9","module":"auth"}]}"#;
    let (ok, v) = parse_report(real).unwrap();
    assert!(!ok);
    assert_eq!(v.fails, [("rule:auth:\"up\"".to_string(), "rule \"x\" ok é".to_string())]);
    for bad in
        [&br#"{"ok":false,"lines":[],"ok":true}"#[..], br#"{"ok":true,"lines":[{"level":"FAIL","key":"k","text":"t","level":"ok"}]}"#, br#"{"ok":true,"lines":[],"lines":[]}"#]
    {
        assert!(parse_report(bad).is_err(), "{}", String::from_utf8_lossy(bad));
    }
}

#[test]
fn the_release_folder_itself_is_never_a_link_or_a_fifo() {
    let t = tempfile::tempdir().unwrap();
    let real = t.path().join("real");
    write(&real.join("mon/auth.toml"), "x", 0o644);
    symlink(&real, t.path().join("link")).unwrap();
    assert!(copy_once(&t.path().join("link"), &m(), &t.path().join("d1")).is_err(), "a link");
    assert!(std::process::Command::new("mkfifo").arg(t.path().join("fifo")).status().unwrap().success());
    let started = std::time::Instant::now();
    assert!(copy_once(&t.path().join("fifo"), &m(), &t.path().join("d2")).is_err(), "a fifo");
    assert!(started.elapsed() < std::time::Duration::from_secs(2), "never blocks");
    // The live modules folder too.
    symlink(&real, t.path().join("live-link")).unwrap();
    let staged = t.path().join("staged");
    std::fs::create_dir(&staged).unwrap();
    assert!(stage(&t.path().join("live-link"), &m(), b"a", &staged).is_err());
}

#[test]
fn env_files_end_lines_at_cr_too_and_export_takes_any_space() {
    assert_eq!(env_only_keys_set("FOO=1\rMON_BIND=x\n", &keys()), ["MON_BIND"]);
    assert_eq!(env_only_keys_set("export\tMON_BIND=x\n", &keys()), ["MON_BIND"]);
    assert!(env_only_keys_set("exportMON_BIND=x\n", &keys()).is_empty(), "not an export");
}

#[test]
fn clean_drops_invisible_tag_and_separator_characters() {
    assert_eq!(clean("a\u{2028}b\u{2029}c\u{E0001}\u{E0041}d\u{1D173}e"), "abcde");
}

/// With the program deployed by Greenshank, the check runs the live release's binary, and only
/// the program's releases folder is visible under the hidden /services.
#[test]
fn check_argv_with_runs_the_live_release_and_binds_only_the_releases_folder() {
    use gshank_receive::modulecheck::{LiveProgram, check_argv_with};
    let live = LiveProgram { bin: PathBuf::from("/services/mon/releases/v1-4/bin/mon"), bind: Some(PathBuf::from("/services/mon/releases")) };
    let a = check_argv_with("mon1-auth-module", &m(), &live, Path::new("/run/gshank-apply/x/staged"), true).unwrap();
    let tmp = a.iter().position(|x| x == "--property=TemporaryFileSystem=/services:ro").unwrap();
    let bind = a.iter().position(|x| x == "--property=BindReadOnlyPaths=/services/mon/releases").unwrap();
    let dashes = a.iter().position(|x| x == "--").unwrap();
    assert!(tmp < bind && bind < dashes);
    assert_eq!(a[dashes + 1], "/services/mon/releases/v1-4/bin/mon");
    assert_eq!(a.iter().filter(|x| x.starts_with("--property=BindReadOnlyPaths=")).count(), 1);
    // The plain check binds nothing and runs `mon`.
    let p = check_argv("mon1-auth-module", &m(), Path::new("/run/gshank-apply/x/staged"), true).unwrap();
    assert!(!p.iter().any(|x| x.starts_with("--property=BindReadOnlyPaths=")));
    for bad in ["/services/mon/releases/v 1/bin/mon", "relative/mon", "/services/mon/releases/../x/bin/mon"] {
        let l = LiveProgram { bin: PathBuf::from(bad), bind: None };
        assert!(check_argv_with("mon1", &m(), &l, Path::new("/run/x"), true).is_err(), "{bad}");
    }
    let l = LiveProgram { bin: live.bin.clone(), bind: Some(PathBuf::from("/services/x y")) };
    assert!(check_argv_with("mon1", &m(), &l, Path::new("/run/x"), true).is_err());
}
