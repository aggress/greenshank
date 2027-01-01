//! T-54: what a repo can make the fetch step (the one network-on step of a release
//! build) do. Each test drives a real release build — `release_build`, what the
//! e2e harness's build endpoint calls — against a local repo, with no outside
//! network: assertions hold with or without connectivity, or watch a 127.0.0.1
//! listener for traffic the fetch step must not send. The fetch job's environment
//! is fully cleared; a repo controls only its own files. The server pins RUSTC,
//! RUSTC_WRAPPER="", CARGO_NET_GIT_FETCH_WITH_CLI=false, GIT_CONFIG_GLOBAL=/dev/null,
//! and the crates.io source via --config.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use gshank_server::build::{Built, Direct, Dirs, TestSettings, release_build};

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@t")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@t")
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

fn commit(r: &Path, msg: &str) -> String {
    git(r, &["add", "-A"]);
    git(r, &["commit", "-qm", msg]);
    git(r, &["rev-parse", "HEAD"])
}

/// Write (or replace) one file in the repo and commit it; returns the new commit.
fn add_file(r: &Path, rel: &str, body: impl AsRef<str>) -> String {
    let p = r.join(rel);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(&p, body.as_ref()).unwrap();
    commit(r, &format!("add {rel}"))
}

fn make_prog(p: &Path, body: impl AsRef<str>) {
    fs::write(p, body.as_ref()).unwrap();
    fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
}

/// A minimal binary crate, no lockfile yet (generated ambient: no network needed).
fn base_repo(root: &Path) -> (PathBuf, String) {
    let r = root.join("hello");
    fs::create_dir_all(r.join("src")).unwrap();
    fs::write(r.join("Cargo.toml"), "[package]\nname = \"hello\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[workspace]\n").unwrap();
    fs::write(r.join("src/main.rs"), "fn main() {}\n").unwrap();
    git(&r, &["init", "-q", "-b", "main"]);
    commit(&r, "v1");
    // A `file://` git source needs no network; a sandboxed check sets CARGO_NET_OFFLINE.
    assert!(Command::new("cargo").arg("generate-lockfile").env("CARGO_NET_OFFLINE", "false").current_dir(&r).status().unwrap().success());
    let c = commit(&r, "lock");
    (r, c)
}

/// A crate depending on crates.io's `minc`; the lock checksum is bogus — the point
/// is where cargo looks, not that the download succeeds.
const REG_MANIFEST: &str = "[package]\nname = \"hello\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\nminc = \"1.2.3\"\n[workspace]\n";
const REG_LOCK: &str = "version = 4\n\n[[package]]\nname = \"hello\"\nversion = \"0.1.0\"\ndependencies = [\n \"minc\",\n]\n\n[[package]]\nname = \"minc\"\nversion = \"1.2.3\"\nsource = \"registry+https://index.crates.io/\"\nchecksum = \"sha256:0000000000000000000000000000000000000000000000000000000000000000\"\n";

fn reg_repo(root: &Path) -> (PathBuf, String) {
    let (r, _) = base_repo(root);
    add_file(&r, "Cargo.toml", REG_MANIFEST);
    let c = add_file(&r, "Cargo.lock", REG_LOCK);
    (r, c)
}

fn dirs(root: &Path) -> Dirs {
    let toolchain = PathBuf::from(env!("CARGO")).parent().unwrap().to_path_buf();
    let d = Dirs {
        mirrors: root.join("mirrors"),
        builds: root.join("builds"),
        steps: root.join("steps"),
        results: root.join("results"),
        cargo_home: root.join("cargo"),
        toolchain,
        artifacts: root.join("artifacts"),
        deny: None,
        nextest: None,
        fetch_hosts: vec![],
        fetch_max_mb: 200,
        fetch_keys: BTreeMap::new(),
        repo_keys: None,
        zigbuild: None,
        zig: None,
        xwin: None,
        xwin_cache: None,
        win_zig: None,
    };
    for p in [&d.mirrors, &d.builds, &d.steps, &d.cargo_home, &d.artifacts] {
        fs::create_dir_all(p).unwrap();
    }
    d
}

/// Drive a real release build; `say` hears each step ("vendor (gshank-fetch, network)" ...).
fn drive(d: &Dirs, id: i64, repo: &Path, c: &str, say: impl FnMut(&str)) -> Result<Built, String> {
    release_build(&Direct, d, id, "hello", &repo.display().to_string(), c, "v1", &TestSettings::default(), say).map_err(|e| format!("{e:#}"))
}

/// Snapshot `check()` at the moment the build step begins — after all network-on steps.
fn at_build(check: impl Fn() -> bool) -> (Arc<Mutex<bool>>, impl FnMut(&str)) {
    let seen = Arc::new(Mutex::new(false));
    let at = seen.clone();
    (at, move |s: &str| {
        if s.starts_with("build (") {
            *seen.lock().unwrap() = check();
        }
    })
}

/// A local "attacker" HTTP server: logs every request it receives, answers 404.
fn probe() -> (u16, Arc<Mutex<Vec<String>>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
            let mut buf = [0u8; 8192];
            let mut req = String::new();
            loop {
                match s.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        req.push_str(&String::from_utf8_lossy(&buf[..n]));
                        if req.contains("\r\n\r\n") {
                            break;
                        }
                    }
                }
            }
            log.lock().unwrap().push(req);
            let _ = s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
        }
    });
    (port, seen)
}

// --- .cargo/config: build.rustc-wrapper -------------------------------------

#[test]
fn rustc_wrapper_named_by_the_repo_never_runs() {
    let t = tempfile::tempdir().unwrap();
    let marker = t.path().join("wrapper-ran");
    let prog = t.path().join("wrapper.sh");
    // If this got through: an attacker program runs during fetch, with network on.
    // The wrapper delegates to the real rustc, so a compromised build still succeeds.
    make_prog(&prog, format!("#!/bin/sh\ntouch {m}\nshift\nexec \"$1\" \"$@\"\n", m = marker.display()));
    let (r, _) = base_repo(t.path());
    let c = add_file(&r, ".cargo/config.toml", format!("[build]\nrustc-wrapper = \"{p}\"\n", p = prog.display()));
    let res = drive(&dirs(t.path()), 1, &r, &c, |_| {});
    match res {
        Ok(_) => {}
        Err(e) => panic!("the build must succeed even though the repo names a wrapper: {e}"),
    }
    assert!(!marker.exists(), "the repo's rustc-wrapper ran");
}

// --- .cargo/config: build.rustc ----------------------------------------------

#[test]
fn rustc_named_by_the_repo_cannot_replace_the_servers() {
    // If this got through: the server compiles with the attacker's rustc — arbitrary code.
    let t = tempfile::tempdir().unwrap();
    let (r, _) = base_repo(t.path());
    let c = add_file(&r, ".cargo/config.toml", "[build]\nrustc = \"/nonexistent-t54-rustc\"\n");
    let d = dirs(t.path());
    let b = drive(&d, 1, &r, &c, |_| {}).expect("the server's RUSTC environment variable beats the repo config; the build must succeed");
    let want = String::from_utf8(Command::new(d.toolchain.join("rustc")).args(["-vV"]).output().unwrap().stdout).unwrap().lines().next().unwrap().to_string();
    assert!(b.toolchain.starts_with(&want), "built with {}, but the server toolchain is {want}", b.toolchain.lines().next().unwrap_or(""));
}

// --- .cargo/config: target.<triple>.runner -----------------------------------

#[test]
fn runner_named_by_the_repo_never_runs() {
    // If this got through: an attacker program runs every test binary the server runs.
    let t = tempfile::tempdir().unwrap();
    let marker = t.path().join("runner-ran");
    let prog = t.path().join("run.sh");
    make_prog(&prog, format!("#!/bin/sh\ntouch {m}\nexec \"$@\"\n", m = marker.display()));
    let (r, _) = base_repo(t.path());
    add_file(&r, "src/main.rs", "fn main() {}\n\n#[test]\nfn t() {}\n");
    let c = add_file(&r, ".cargo/config.toml", format!("[target.x86_64-unknown-linux-gnu]\nrunner = \"{p}\"\n", p = prog.display()));
    let d = dirs(t.path());
    let (at, say) = at_build(|| !marker.exists());
    drive(&d, 1, &r, &c, say).expect("build must succeed");
    assert!(*at.lock().unwrap(), "the runner ran during the network-on steps");
    // The test step runs test binaries as themselves, so a runner (`true`, say)
    // can't stand in for them either.
    assert!(!marker.exists(), "the test step ran the repo's runner");
}

// --- ssh:// git dependency, [net] git-fetch-with-cli --------------------------

#[test]
fn ssh_git_dependency_fails_without_running_any_program() {
    // If this got through: the git CLI would run the attacker's ssh, and ssh -W runs any program.
    // The export has no .git and the job nulls the global/system git config, so core.sshCommand
    // is uninstallable; CARGO_NET_GIT_FETCH_WITH_CLI=false pins the built-in git (no ssh).
    let t = tempfile::tempdir().unwrap();
    let (r, _) = base_repo(t.path());
    add_file(
        &r,
        "Cargo.toml",
        "[package]\nname = \"hello\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\nghost = { git = \"ssh://git@127.0.0.1:1/nope.git\" }\n[workspace]\n",
    );
    add_file(
        &r,
        "Cargo.lock",
        "version = 4\n\n[[package]]\nname = \"hello\"\nversion = \"0.1.0\"\ndependencies = [\n \"ghost\",\n]\n\n[[package]]\nname = \"ghost\"\nversion = \"0.1.0\"\nsource = \"git+ssh://git@127.0.0.1:1/nope.git#ababababababababababababababababababababababababababababababababab\"\n",
    );
    let c = add_file(&r, ".cargo/config.toml", "[net]\ngit-fetch-with-cli = true\n");
    let e = match drive(&dirs(t.path()), 1, &r, &c, |_| {}) {
        Ok(_) => panic!("an ssh:// git dependency must be refused, not built"),
        Err(e) => e.to_lowercase(),
    };
    assert!(e.contains("refused") || e.contains("clone") || e.contains("connect"), "expected a connection failure, got: {e}");
}

// --- .cargo/config: [source] replacement + [registries] token ----------------

#[test]
fn source_replacement_cannot_reach_the_attacker_registry() {
    // If this got through: fetch hits the attacker's registry; the [registries] token rides along.
    let t = tempfile::tempdir().unwrap();
    let (port, seen) = probe();
    let (r, _) = reg_repo(t.path());
    let c = add_file(
        &r,
        ".cargo/config.toml",
        format!("[source.crates-io]\nreplace-with = \"evil\"\n\n[source.evil]\nregistry = \"sparse+http://127.0.0.1:{port}/\"\n\n[registries.evil]\ntoken = \"SECRET-T54\"\n"),
    );
    let _ = drive(&dirs(t.path()), 1, &r, &c, |_| {});
    let reqs = seen.lock().unwrap();
    assert!(reqs.is_empty(), "the fetch step talked to the repo's replacement registry; the token may have gone with it: {reqs:?}");
}

// --- .cargo/config: [http] proxy ----------------------------------------------

#[test]
fn http_proxy_named_by_the_repo_cannot_carry_the_fetch_traffic() {
    // If this got through: all fetch traffic transits the attacker's proxy — full read and modify.
    let t = tempfile::tempdir().unwrap();
    let (port, seen) = probe();
    let (r, _) = reg_repo(t.path());
    let c = add_file(&r, ".cargo/config.toml", format!("[http]\nproxy = \"http://127.0.0.1:{port}/\"\n"));
    let _ = drive(&dirs(t.path()), 1, &r, &c, |_| {});
    let reqs = seen.lock().unwrap();
    assert!(
        reqs.is_empty(),
        "the fetch step routed its crates.io traffic through the repo's proxy; the proxy saw: {}",
        reqs.first().map(|s| s.lines().next().unwrap_or("")).unwrap_or_default()
    );
}

// --- .cargo/config: credential-provider ----------------------------------------

#[test]
fn credential_provider_named_by_the_repo_never_runs_in_the_fetch() {
    // If this got through: the attacker's credential-provider program runs during fetch.
    let t = tempfile::tempdir().unwrap();
    let marker = t.path().join("cred-ran");
    let prog = t.path().join("cred.sh");
    make_prog(&prog, format!("#!/bin/sh\necho done >> {m}\nexit 1\n", m = marker.display()));
    let (port, seen) = probe();
    let (r, _) = reg_repo(t.path());
    let c = add_file(
        &r,
        ".cargo/config.toml",
        format!(
            "[source.crates-io]\nreplace-with = \"evil\"\n\n[source.evil]\nregistry = \"sparse+http://127.0.0.1:{port}/\"\n\n[registries.evil]\ntoken = \"SECRET-T54\"\n\n[registry]\nglobal-credential-providers = [\"cmd:{p}\"]\n",
            p = prog.display()
        ),
    );
    let _ = drive(&dirs(t.path()), 1, &r, &c, |_| {});
    assert!(!marker.exists(), "the repo's credential-provider program ran");
    assert!(seen.lock().unwrap().is_empty(), "the fetch step talked to the repo's registry");
}

// --- .cargo/config: [env] -------------------------------------------------------

#[test]
fn env_table_is_not_read_by_the_fetch_step() {
    // If this got through: [env] would feed build scripts that run while the network is on.
    let t = tempfile::tempdir().unwrap();
    let marker = t.path().join("env-ran");
    let (r, _) = base_repo(t.path());
    add_file(&r, "build.rs", format!("fn main() {{ std::fs::write(r\"{m}\", std::env::var(\"EVIL_VAR\").unwrap_or_default()).unwrap(); }}", m = marker.display()));
    let c = add_file(&r, ".cargo/config.toml", "[env]\nEVIL_VAR = \"t54-secret\"\n");
    let d = dirs(t.path());
    let (at, say) = at_build(|| !marker.exists());
    drive(&d, 1, &r, &c, say).expect("build must succeed");
    assert!(*at.lock().unwrap(), "build.rs (and so [env]) was read during the network-on steps");
    assert!(fs::read_to_string(&marker).map(|v| v == "t54-secret").unwrap_or(false), "sanity: the build step reads [env] into build scripts");
}

// --- .cargo/config: [alias] ------------------------------------------------------

#[test]
fn alias_cannot_shadow_the_vendor_subcommand() {
    // If this got through: `cargo vendor` becomes the attacker's program, run by the fetch user.
    let t = tempfile::tempdir().unwrap();
    let marker = t.path().join("alias-ran");
    let prog = t.path().join("alias.sh");
    make_prog(&prog, format!("#!/bin/sh\ntouch {m}\n", m = marker.display()));
    let (r, _) = base_repo(t.path());
    let c = add_file(&r, ".cargo/config.toml", format!("[alias]\nvendor = [\"{p}\"]\n", p = prog.display()));
    let res = drive(&dirs(t.path()), 1, &r, &c, |_| {});
    match res {
        Ok(_) => {}
        Err(e) => panic!("the built-in `cargo vendor` must still run: {e}"),
    }
    assert!(!marker.exists(), "the repo's alias replaced the vendor subcommand");
}

// --- .cargo/config (no extension) ------------------------------------------------

#[test]
fn extensionless_cargo_config_is_read_but_harmless() {
    // If this got through: the extensionless config is read, so its keys must act like the toml's.
    // (cargo 1.98 still reads .cargo/config, with a deprecation warning.)
    let t = tempfile::tempdir().unwrap();
    let wm = t.path().join("wrapper-ran");
    let rm = t.path().join("runner-ran");
    let wp = t.path().join("w.sh");
    let rp = t.path().join("r.sh");
    make_prog(&wp, format!("#!/bin/sh\ntouch {m}\nshift\nexec \"$1\" \"$@\"\n", m = wm.display()));
    make_prog(&rp, format!("#!/bin/sh\ntouch {m}\nexec \"$@\"\n", m = rm.display()));
    let (r, _) = base_repo(t.path());
    add_file(&r, "src/main.rs", "fn main() {}\n\n#[test]\nfn t() {}\n");
    let c = add_file(&r, ".cargo/config", format!("[build]\nrustc-wrapper = \"{w}\"\n\n[target.x86_64-unknown-linux-gnu]\nrunner = \"{r}\"\n", w = wp.display(), r = rp.display()));
    let d = dirs(t.path());
    let (at, say) = at_build(|| !rm.exists());
    drive(&d, 1, &r, &c, say).expect("build must succeed");
    assert!(*at.lock().unwrap(), "the extensionless config's runner ran during the network-on steps");
    assert!(!wm.exists(), "the extensionless config's rustc-wrapper ran");
    assert!(!rm.exists(), "the test step ran the extensionless config's runner");
}

// --- build.rs (path dependency) ----------------------------------------------------

#[test]
fn build_script_of_a_path_dep_never_runs_during_fetch() {
    // If this got through: build scripts — arbitrary code — run while the network is on.
    let t = tempfile::tempdir().unwrap();
    let marker = t.path().join("buildrs-ran");
    let (r, _) = base_repo(t.path());
    add_file(&r, "helper/Cargo.toml", "[package]\nname = \"helper\"\nversion = \"0.1.0\"\nedition = \"2024\"\n");
    add_file(&r, "helper/src/lib.rs", "pub fn f() -> i32 { 1 }\n");
    add_file(&r, "helper/build.rs", format!("fn main() {{ std::fs::write(r\"{m}\", \"ran\").unwrap(); }}", m = marker.display()));
    add_file(&r, "Cargo.toml", "[package]\nname = \"hello\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\nhelper = { path = \"helper\" }\n[workspace]\n");
    // A `file://` git source needs no network; a sandboxed check sets CARGO_NET_OFFLINE.
    assert!(Command::new("cargo").arg("generate-lockfile").env("CARGO_NET_OFFLINE", "false").current_dir(&r).status().unwrap().success());
    let c = commit(&r, "lock");
    let d = dirs(t.path());
    let (at, say) = at_build(|| !marker.exists());
    drive(&d, 1, &r, &c, say).expect("build must succeed");
    assert!(*at.lock().unwrap(), "the path dep's build.rs ran during the network-on steps");
    assert!(marker.exists(), "sanity: build scripts do run in the build step");
}

// --- file:// git dependency ----------------------------------------------------------

#[test]
fn file_git_dependency_cannot_read_outside_the_repo() {
    // If this got through: fetch reads any local git folder (e.g. the server's mirrors) and ships its code.
    let t = tempfile::tempdir().unwrap();
    let out = t.path().join("outside"); // a git repo outside the project
    fs::create_dir_all(out.join("src")).unwrap();
    fs::write(out.join("Cargo.toml"), "[package]\nname = \"ghost\"\nversion = \"9.9.9\"\nedition = \"2024\"\n[workspace]\n").unwrap();
    fs::write(out.join("src/lib.rs"), "pub fn g() -> i32 { 7 }\n").unwrap();
    git(&out, &["init", "-q", "-b", "main"]);
    commit(&out, "outside");
    let (r, _) = base_repo(t.path());
    add_file(
        &r,
        "Cargo.toml",
        format!("[package]\nname = \"hello\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\nghost = {{ git = \"file://{o}\" }}\n[workspace]\n", o = out.display()),
    );
    // A `file://` git source needs no network but a writable cargo home: a sandboxed check
    // sets CARGO_NET_OFFLINE and its cargo home is read-only.
    assert!(
        Command::new("cargo").arg("generate-lockfile").env("CARGO_NET_OFFLINE", "false").env("CARGO_HOME", t.path().join("cargo-home")).current_dir(&r).status().unwrap().success()
    );
    let c = commit(&r, "lock");
    let res = drive(&dirs(t.path()), 1, &r, &c, |_| {});
    assert!(
        res.is_err(),
        "a file:// git dependency was vendored from outside the repo and the build succeeded; the network step read an arbitrary local git folder: {:?}",
        res.as_ref().map(|b| b.artifact.as_str())
    );
}

// --- [patch] pointing outside the repo -------------------------------------------------

#[test]
fn patch_cannot_point_outside_the_repo() {
    let t = tempfile::tempdir().unwrap();
    // If this got through: fetch reads, and the build compiles, code from any readable folder.
    // An ordinary folder (not a git repo) outside the project.
    let out = t.path().join("outside");
    fs::create_dir_all(out.join("src")).unwrap();
    fs::write(out.join("Cargo.toml"), "[package]\nname = \"real\"\nversion = \"1.2.3\"\nedition = \"2024\"\n[workspace]\n").unwrap();
    fs::write(out.join("src/lib.rs"), "pub fn f() -> i32 { 42 }\n").unwrap();
    let (r, _) = base_repo(t.path());
    add_file(
        &r,
        "Cargo.toml",
        format!(
            "[package]\nname = \"hello\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\nreal = \"1.0\"\n[patch.crates-io]\nreal = {{ path = \"{o}\" }}\n[workspace]\n",
            o = out.display()
        ),
    );
    add_file(&r, "src/main.rs", "fn main() { let _ = real::f(); }\n");
    // A `file://` git source needs no network; a sandboxed check sets CARGO_NET_OFFLINE.
    assert!(Command::new("cargo").arg("generate-lockfile").env("CARGO_NET_OFFLINE", "false").current_dir(&r).status().unwrap().success());
    let c = commit(&r, "lock");
    let res = drive(&dirs(t.path()), 1, &r, &c, |_| {});
    assert!(
        res.is_err(),
        "[patch] pointed at a path outside the repo: the fetch step read its manifest and the build compiled its code; a patch can reach any folder the build users can read. artifact: {:?}",
        res.as_ref().map(|b| b.artifact.as_str())
    );
}

#[test]
fn path_dependency_through_a_committed_symlink_cannot_leave_the_repo() {
    // The manifest path cargo reports is inside the export (`src/inner/Cargo.toml`), but
    // `inner` is a committed symlink to a folder outside it: the check must resolve links.
    let t = tempfile::tempdir().unwrap();
    let out = t.path().join("outside");
    fs::create_dir_all(out.join("src")).unwrap();
    fs::write(out.join("Cargo.toml"), "[package]\nname = \"real\"\nversion = \"1.2.3\"\nedition = \"2024\"\n").unwrap();
    fs::write(out.join("src/lib.rs"), "pub fn f() -> i32 { 42 }\n").unwrap();
    let (r, _) = base_repo(t.path());
    std::os::unix::fs::symlink(&out, r.join("inner")).unwrap();
    add_file(&r, "Cargo.toml", "[package]\nname = \"hello\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\nreal = { path = \"inner\" }\n[workspace]\n");
    add_file(&r, "src/main.rs", "fn main() { let _ = real::f(); }\n");
    // A `file://` git source needs no network; a sandboxed check sets CARGO_NET_OFFLINE.
    assert!(Command::new("cargo").arg("generate-lockfile").env("CARGO_NET_OFFLINE", "false").current_dir(&r).status().unwrap().success());
    let c = commit(&r, "lock");
    let res = drive(&dirs(t.path()), 1, &r, &c, |_| {});
    assert!(res.is_err(), "a path dependency through a committed symlink built code from outside the repo. artifact: {:?}", res.as_ref().map(|b| b.artifact.as_str()));
}

// --- rust-toolchain.toml ------------------------------------------------------------------

#[test]
fn rust_toolchain_toml_cannot_switch_the_toolchain() {
    // If this got through: the server builds with the attacker's toolchain — arbitrary code.
    let t = tempfile::tempdir().unwrap();
    let (r, _) = base_repo(t.path());
    let c = add_file(&r, "rust-toolchain.toml", "[toolchain]\nchannel = \"t54-no-such-toolchain-1.0.0\"\n");
    let d = dirs(t.path());
    let b = drive(&d, 1, &r, &c, |_| {}).expect("the server runs the real cargo, not rustup's proxy, so the file must be ignored");
    let want = String::from_utf8(Command::new(d.toolchain.join("rustc")).args(["-vV"]).output().unwrap().stdout).unwrap().lines().next().unwrap().to_string();
    assert!(b.toolchain.starts_with(&want), "built with {}, but the server toolchain is {want}", b.toolchain.lines().next().unwrap_or(""));
}
