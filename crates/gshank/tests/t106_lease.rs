//! With `[machine] lock = "lease"` each build and test
//! step of a check runs under the lease program's `run`, so the pool counts it; light steps don't, and
//! Greenshank's lock file isn't taken. Driven by a fake lease program, `memlease`, that records its arguments
//! and, told to admit, runs the step. Needs the user manager (`systemd-run --user`), as on the build host.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_gshank");

struct World {
    tmp: tempfile::TempDir,
    home: PathBuf,
    cfg: PathBuf,
    repo: PathBuf,
    fake: PathBuf,
}

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git").args(["-c", "user.name=t", "-c", "user.email=t@t", "-C"]).arg(dir).args(args).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}

/// A sandbox hides the user manager these tests need, by design: there they say so and stop.
fn skip() -> bool {
    let inside = std::env::var("GSHANK_SANDBOXED").as_deref() == Ok("1");
    if inside {
        eprintln!("SKIPPED: the lease tests need the user manager, which a sandbox hides");
    }
    inside
}

/// A tiny crate checked by `cargo build` then a `run` step, and a fake lease program that
/// records its arguments in `args`, then either admits (code 0: runs the step after `--`) or
/// exits `code` as the lease program does when it never admits.
fn world(code: i32) -> World {
    let tmp = tempfile::tempdir().unwrap();
    let (home, cfg, repo) = (tmp.path().join("store"), tmp.path().join("cfg"), tmp.path().join("leased"));
    std::fs::create_dir_all(&cfg).unwrap();
    std::fs::create_dir_all(repo.join("src")).unwrap();
    let fake = tmp.path().join("memlease");
    let admit = if code == 0 {
        "echo 'memlease: admitted memlease-t.scope (2.0G)' >&2\nwhile [ \"$1\" != -- ]; do shift; done\nshift\nexec \"$@\"".to_string()
    } else {
        format!("exit {code}")
    };
    std::fs::write(&fake, format!("#!/bin/sh\nprintf '%s\\n' \"$@\" >> {:?}\necho 'memlease: queued, place 1' >&2\n{admit}\n", tmp.path().join("args").display().to_string()))
        .unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(cfg.join("config.toml"), format!("[machine]\nlock = \"lease\"\n\n[lease]\nprogram = {:?}\nmem = \"2G\"\nmax_wait = \"60s\"\n", fake.display().to_string()))
        .unwrap();
    std::fs::write(repo.join("Cargo.toml"), "[package]\nname = \"leased\"\nversion = \"0.1.0\"\nedition = \"2021\"\n").unwrap();
    std::fs::write(repo.join("src/lib.rs"), "").unwrap();
    std::fs::write(repo.join("gshank.toml"), "[build]\nsteps = [{ cargo = \"build\" }, { run = \"true\" }]\n").unwrap();
    let lock = Command::new("cargo").args(["generate-lockfile", "--offline"]).current_dir(&repo).output().unwrap();
    assert!(lock.status.success(), "{}", String::from_utf8_lossy(&lock.stderr));
    git(&repo, &["init", "-q", "-b", "main"]);
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-q", "-m", "init"]);
    World { tmp, home, cfg, repo, fake }
}

/// The user manager's runtime folder: a check's own unit has no `XDG_RUNTIME_DIR`, so these
/// tests, when they run inside one, name it for the `gshank` they start.
fn runtime_dir() -> String {
    std::env::var("XDG_RUNTIME_DIR").unwrap_or_else(|_| format!("/run/user/{}", unsafe { libc::getuid() }))
}

/// `gshank` in a scope of its own: these tests usually run under a memory lease (the
/// cargo rule), and a check started inside one rightly asks for no other.
fn gshank(w: &World, args: &[&str]) -> Command {
    let mut c = Command::new("systemd-run");
    c.args(["--user", "--scope", "--quiet", "--collect", "--", BIN])
        .args(args)
        .current_dir(&w.repo)
        .env("GSHANK_HOME", &w.home)
        .env("GSHANK_SOCKET", w.tmp.path().join("sock"))
        .env("GSHANK_CONFIG_DIR", &w.cfg)
        .env("XDG_RUNTIME_DIR", runtime_dir())
        .env_remove("SSH_AUTH_SOCK");
    c
}

fn checked(w: &World) -> (Output, serde_json::Value) {
    let out = gshank(w, &["check", "--wait", "--timeout", "120", "--json"]).output().unwrap();
    let json = serde_json::from_slice(&out.stdout).unwrap_or(serde_json::Value::Null);
    (out, json)
}

fn record(w: &World, id: &str) -> serde_json::Value {
    serde_json::from_slice(&std::fs::read(w.home.join("runs").join(id).join("run.json")).unwrap()).unwrap()
}

#[test]
#[cfg_attr(not(feature = "host-tests"), ignore = "needs the user manager (systemd-run --user), which the release build's account has none of; gshank check turns on host-tests")]
fn the_build_step_runs_under_a_lease_and_the_lock_file_is_not_taken() {
    if skip() {
        return;
    }
    let w = world(0);
    let (out, json) = checked(&w);
    assert_eq!(json["verdict"], "passed", "{json}\n{}", String::from_utf8_lossy(&out.stderr));
    let args = std::fs::read_to_string(w.tmp.path().join("args")).unwrap();
    let want = [
        "run",
        "--class",
        "build",
        "--mem",
        "2G",
        "--key",
        "leased/check",
        "--max-wait",
        "60s",
        "--",
        "/usr/bin/env",
        "-u",
        "XDG_RUNTIME_DIR",
        "-u",
        "DBUS_SESSION_BUS_ADDRESS",
        "-u",
        "INVOCATION_ID",
        "cargo",
        "build",
        "--locked",
        "--message-format=json",
    ];
    assert_eq!(args.lines().collect::<Vec<_>>(), want, "one lease, for the build step only");
    assert!(!w.home.join("runs/.machine.lock").exists(), "the lock file is not taken with a lease");
    assert_eq!(record(&w, json["id"].as_str().unwrap())["machine"], "lease build 2G");
}

#[test]
#[cfg_attr(not(feature = "host-tests"), ignore = "needs the user manager (systemd-run --user), which the release build's account has none of; gshank check turns on host-tests")]
fn a_lease_that_never_comes_fails_the_step_saying_why_not_as_a_failed_build() {
    if skip() {
        return;
    }
    for (code, want) in [(79, "no room for 60s"), (76, "refused the lease"), (75, "isn't answering"), (78, "usage or config")] {
        let w = world(code);
        let (_, json) = checked(&w);
        assert_eq!(json["verdict"], "failed", "exit {code}: {json}");
        let why = json["narrative"].as_str().unwrap_or_default();
        assert!(why.contains("could not start") && why.contains(want), "exit {code}: {why}");
        assert_eq!(json["steps_run"], 1, "nothing after the build step ran: {json}");
    }
}

#[test]
#[cfg_attr(not(feature = "host-tests"), ignore = "needs the user manager (systemd-run --user), which the release build's account has none of; gshank check turns on host-tests")]
fn a_lease_program_that_cannot_be_started_fails_the_step_and_nothing_runs_unleased() {
    if skip() {
        return;
    }
    let w = world(0);
    std::fs::remove_file(&w.fake).unwrap();
    let (_, json) = checked(&w);
    assert_eq!(json["verdict"], "failed", "{json}");
    assert!(json["narrative"].as_str().unwrap_or_default().contains("could not start"), "{json}");
    assert_eq!(json["steps_run"], 1, "{json}");
}

#[test]
#[cfg_attr(not(feature = "host-tests"), ignore = "needs the user manager (systemd-run --user), which the release build's account has none of; gshank check turns on host-tests")]
fn a_check_queued_from_inside_a_lease_asks_for_no_second_one() {
    if skip() {
        return;
    }
    // A real scope named as the lease program names its leases; the check's own unit is outside it.
    let w = world(79);
    let scope = format!("memlease-t106-{}", std::process::id());
    let mut c = Command::new("systemd-run");
    c.args(["--user", "--scope", "--quiet", "--collect", &format!("--unit={scope}"), "--", BIN, "check", "--wait", "--timeout", "120", "--json"]);
    c.current_dir(&w.repo)
        .env("GSHANK_HOME", &w.home)
        .env("GSHANK_SOCKET", w.tmp.path().join("sock"))
        .env("GSHANK_CONFIG_DIR", &w.cfg)
        .env("XDG_RUNTIME_DIR", runtime_dir())
        .env_remove("SSH_AUTH_SOCK");
    let out = c.output().unwrap();
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or(serde_json::Value::Null);
    // The fake would refuse (79) any step it was asked for: it was asked for none.
    assert_eq!(json["verdict"], "passed", "{json}\n{}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stderr).contains("already inside a lease from memlease"), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(!w.tmp.path().join("args").exists(), "no second lease was asked for");
}

#[test]
#[cfg_attr(not(feature = "host-tests"), ignore = "needs the user manager (systemd-run --user), which the release build's account has none of; gshank check turns on host-tests")]
fn a_bad_setting_refuses_the_check_naming_it() {
    if skip() {
        return;
    }
    let w = world(0);
    std::fs::write(w.cfg.join("config.toml"), "[machine]\nlock = \"lease\"\n[lease]\nprogram = \"/opt/pool/bin/memlease\"\nmem = \"64G\"\n").unwrap();
    let out = gshank(&w, &["check"]).output().unwrap();
    assert_eq!(out.status.code(), Some(2), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stderr).contains("20G cap"));
}

#[test]
#[cfg_attr(not(feature = "host-tests"), ignore = "needs the user manager (systemd-run --user), which the release build's account has none of; gshank check turns on host-tests")]
fn with_no_setting_the_check_takes_the_lock_file_as_before() {
    if skip() {
        return;
    }
    let w = world(0);
    std::fs::remove_file(w.cfg.join("config.toml")).unwrap();
    let (_, json) = checked(&w);
    assert_eq!(json["verdict"], "passed", "{json}");
    assert!(w.home.join("runs/.machine.lock").exists());
    assert!(!w.tmp.path().join("args").exists(), "the lease program was never asked");
    assert_eq!(record(&w, json["id"].as_str().unwrap())["machine"], "own");
}
