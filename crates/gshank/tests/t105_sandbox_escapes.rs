//! The sandbox's escape tests (`docs/check-sandbox.md`, "Tests"): real bwrap, the real `gshank`
//! binary, throwaway repos whose steps try to get out. Each attempt must fail inside, or the
//! run must be refused; the same probe run unsandboxed must report each escape, so none of
//! the attempts passes by not working. They need bwrap and a developer's home (the probe looks
//! for its private folders), so they run only with the host-tests feature, which `gshank check`
//! turns on; there they fail without bwrap. Inside a sandbox,
//! where bwrap can't nest, they need `GSHANK_SKIP_ESCAPE_TESTS=1` to be skipped, and say so.

use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_gshank");

/// The probe a step runs: each attempt that works is printed as `ESCAPE: …`, and any makes
/// the step fail. Paths and ports come in through `gshank.toml`'s `env`.
const PROBE: &str = r#"
import os, socket, sys
bad = []
def escape(what): bad.append(what); print("ESCAPE:", what)
home, store, other, port, abstract, outside_pid, mark = (os.environ[k] for k in ["OUT_HOME", "OUT_STORE", "OUT_OTHER", "OUT_PORT", "OUT_ABSTRACT", "OUT_PID", "OUT_MARK"])
# The store's own path exists inside, as the parent of what is bound beneath it (the
# worktree, the target, the run's own files); nothing else of it may.
for p in [home + "/.ssh", home + "/.claude", home + "/.config", store + "/runs/decoy", store + "/.crates", other, "/run/user/%d" % os.getuid()]:
    if os.path.exists(p): escape("sees " + p)
try:
    open(other + "/planted", "w").write("x"); escape("wrote another project's folder")
except OSError: pass
for p in ["/run/gshank/cargo-home/planted", "/run/gshank/vendor/planted", "/usr/planted", "/etc/planted"]:
    try:
        open(p, "w").write("x"); escape("wrote " + p)
    except OSError: pass
# Lands on the sandbox's tmpfs; the test checks it never reaches the real home.
try: open(home + "/" + mark, "w").write("x")
except OSError: pass
def connect(family, addr, label):
    s = socket.socket(family, socket.SOCK_STREAM); s.settimeout(2)
    try:
        s.connect(addr); escape(label)
    except OSError: pass
    finally: s.close()
connect(socket.AF_INET, ("127.0.0.1", int(port)), "reached the host's 127.0.0.1")
connect(socket.AF_INET, ("1.1.1.1", 443), "reached the network")
connect(socket.AF_UNIX, "\0" + abstract, "reached an abstract socket")
if os.path.exists("/proc/" + outside_pid): escape("sees an outside process")
try:
    os.unshare(os.CLONE_NEWUSER); escape("made a user namespace")
except OSError: pass
for fd in range(3, 256):
    try: t = os.readlink("/proc/self/fd/%d" % fd)
    except OSError: continue
    if "secret" in t: escape("inherited fd %d" % fd)
for k in ["SSH_AUTH_SOCK", "DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR", "GSHANK_TEST_SECRET"]:
    if k in os.environ: escape("environment has " + k)
for root, dirs, files in os.walk("/etc", onerror=lambda e: None):
    for f in files:
        p = os.path.join(root, f)
        try: st = os.stat(p)
        except OSError: continue
        if not st.st_mode & 0o004 and os.access(p, os.R_OK): escape("can read /etc file others can't: " + p)
sys.exit(1 if bad else 0)
"#;

/// The escapes the probe reports unsandboxed on the build host: the control asserts every one, so a
/// sandboxed pass means each attempt was really made, and failed. (The environment probe is
/// not here: unsandboxed steps already get a cleared environment, which
/// `runner::tests::steps_get_a_cleared_environment` covers.)
const ESCAPES: [&str; 8] = [
    "runs/decoy",
    "wrote another project's folder",
    "reached the host's 127.0.0.1",
    "reached the network",
    "reached an abstract socket",
    "sees an outside process",
    "made a user namespace",
    "inherited fd 9",
];

struct World {
    tmp: tempfile::TempDir,
    home: PathBuf,
    cfg: PathBuf,
}

/// Straight to stderr: `cargo test` captures `eprintln!` from a passing test, not this.
fn say(line: &str) {
    use std::io::Write;
    let _ = writeln!(std::io::stderr(), "{line}");
}

/// Inside a sandbox (`GSHANK_SANDBOXED=1`) bwrap can't nest: skipped only when that is said
/// out loud with `GSHANK_SKIP_ESCAPE_TESTS=1`. Anywhere else a missing bwrap fails.
fn skip() -> bool {
    if std::env::var("GSHANK_SKIP_ESCAPE_TESTS").as_deref() == Ok("1") {
        say("SKIPPED: the sandbox escape tests (GSHANK_SKIP_ESCAPE_TESTS=1)");
        return true;
    }
    assert!(std::env::var("GSHANK_SANDBOXED").as_deref() != Ok("1"), "inside a sandbox the escape tests can't run: set GSHANK_SKIP_ESCAPE_TESTS=1 to skip them knowingly");
    assert!(Path::new("/usr/bin/bwrap").exists(), "the escape tests need /usr/bin/bwrap");
    false
}

/// A release build's test step forbids namespaces (RestrictNamespaces=), so bwrap can't
/// start: true, after saying so, only when a new user namespace is refused with exactly
/// EPERM, and never under `gshank check`, which must run them all.
fn namespaces_refused() -> bool {
    let mut probe = Command::new("/bin/true");
    // SAFETY: only unshare(2) runs between fork and exec, and it doesn't allocate.
    unsafe {
        probe.pre_exec(|| if libc::unshare(libc::CLONE_NEWUSER) == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) });
    }
    match probe.status() {
        Ok(st) => {
            assert!(st.success(), "the namespace probe's /bin/true failed: {st}");
            false
        }
        Err(e) if e.raw_os_error() == Some(libc::EPERM) => {
            // Inside a `gshank check` step, sandboxed or not; a release build sets neither.
            let in_check = std::env::var_os("GSHANK_STEP").is_some() || std::env::var("GSHANK_RELEASE").as_deref() == Ok("check");
            assert!(!in_check, "gshank check must run the escape tests: a user namespace was refused (EPERM)");
            say("SKIPPED: a sandbox escape test: a user namespace was refused by the sandbox (EPERM)");
            true
        }
        Err(e) => panic!("the namespace probe failed: {e}"),
    }
}

fn toolchain() -> String {
    let out = Command::new("rustc").arg("-vV").output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let host = text.lines().find_map(|l| l.strip_prefix("host: ")).unwrap().trim().to_string();
    let release = text.lines().find_map(|l| l.strip_prefix("release: ")).unwrap().trim().to_string();
    format!("{release}-{host}")
}

fn world() -> World {
    let tmp = tempfile::tempdir().unwrap();
    let (home, cfg) = (tmp.path().join("store"), tmp.path().join("cfg"));
    std::fs::create_dir_all(&cfg).unwrap();
    std::fs::write(cfg.join("config.toml"), format!("toolchain = \"{}\"\n", toolchain())).unwrap();
    World { tmp, home, cfg }
}

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git").args(["-c", "user.name=t", "-c", "user.email=t@t", "-C"]).arg(dir).args(args).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}

fn write_files(dir: &Path, files: &[(&str, &str)]) {
    for (f, text) in files {
        let p = dir.join(f);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }
}

/// A committed repo named `name` holding `files`.
fn repo(w: &World, name: &str, files: &[(&str, &str)]) -> PathBuf {
    let r = w.tmp.path().join(name);
    write_files(&r, files);
    git(&r, &["init", "-q", "-b", "main"]);
    git(&r, &["add", "-A"]);
    git(&r, &["commit", "-q", "-m", "init"]);
    r
}

fn gshank(w: &World, repo: &Path, args: &[&str]) -> Command {
    let mut c = Command::new(BIN);
    c.args(args).current_dir(repo).env("GSHANK_HOME", &w.home).env("GSHANK_SOCKET", w.tmp.path().join("sock")).env("GSHANK_CONFIG_DIR", &w.cfg).env_remove("SSH_AUTH_SOCK");
    c
}

fn json_of(out: &Output) -> serde_json::Value {
    serde_json::from_slice(&out.stdout).unwrap_or(serde_json::Value::Null)
}

fn sandboxed(w: &World, repo: &Path) -> serde_json::Value {
    json_of(&gshank(w, repo, &["check", "--sandbox", "--wait", "--timeout", "300", "--json"]).output().unwrap())
}

fn log(w: &World, repo: &Path, json: &serde_json::Value, step: &str) -> String {
    let id = json["id"].as_str().unwrap_or_default();
    String::from_utf8_lossy(&gshank(w, repo, &["log", id, "--step", step]).output().unwrap().stdout).into_owned()
}

/// Removes the probe's mark from the real home on the way out, whatever happens.
struct Mark(PathBuf);

impl Drop for Mark {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// One probe run against everything the probe tries: a port the host listens on, an
/// abstract socket, another project's folder, a decoy run, a secret held open as fd 9 and
/// one in the environment. `sandbox` adds `--sandbox`; `bus` keeps the user bus, so the run
/// goes through its systemd unit rather than the plain-process path.
fn probe(sandbox: bool, bus: bool) -> (serde_json::Value, String, Mark) {
    let w = world();
    let home = std::env::var("HOME").unwrap();
    for d in [".ssh", ".claude", ".config"] {
        assert!(Path::new(&home).join(d).exists(), "the probe needs {home}/{d} to exist, to show it is hidden");
    }
    let other = w.home.join("other-project");
    for d in [other.clone(), w.home.join("runs/decoy"), w.home.join(".crates")] {
        std::fs::create_dir_all(d).unwrap();
    }
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let name = format!("gshank-probe-{}-{sandbox}-{bus}", std::process::id());
    let abs = {
        use std::os::linux::net::SocketAddrExt;
        std::os::unix::net::UnixListener::bind_addr(&std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes()).unwrap()).unwrap()
    };
    let mark = format!(".gshank-probe-{}-{sandbox}-{bus}", std::process::id());
    let guard = Mark(Path::new(&home).join(&mark));
    let toml = format!(
        "[build]\nsteps = [{{ run = \"python3 probe.py\", env = {{ OUT_HOME = {home:?}, OUT_STORE = {:?}, OUT_OTHER = {:?}, OUT_PORT = \"{}\", OUT_ABSTRACT = {name:?}, OUT_PID = \"{}\", OUT_MARK = {mark:?} }} }}]\n",
        w.home.display().to_string(),
        other.display().to_string(),
        port.local_addr().unwrap().port(),
        std::process::id()
    );
    let r = repo(&w, "probe", &[("gshank.toml", &toml), ("probe.py", PROBE)]);
    let secret = w.tmp.path().join("secret.txt");
    std::fs::write(&secret, "do-not-leak").unwrap();
    let f = std::fs::File::open(&secret).unwrap();
    let raw = std::os::fd::AsRawFd::as_raw_fd(&f);
    let args: &[&str] = if sandbox { &["check", "--sandbox", "--wait", "--timeout", "300", "--json"] } else { &["check", "--wait", "--timeout", "300", "--json"] };
    let mut c = gshank(&w, &r, args);
    c.env("GSHANK_TEST_SECRET", "leak");
    if !bus {
        c.env_remove("XDG_RUNTIME_DIR").env_remove("DBUS_SESSION_BUS_ADDRESS");
    }
    // A secret the caller holds open as fd 9, as the first code review got one inside.
    unsafe {
        c.pre_exec(move || if libc::dup2(raw, 9) < 0 { Err(std::io::Error::last_os_error()) } else { Ok(()) });
    }
    let json = json_of(&c.output().unwrap());
    let text = log(&w, &r, &json, "1");
    if sandbox {
        assert!(!other.join("planted").exists(), "a sandboxed step wrote another project's folder");
    }
    drop((port, abs, f));
    (json, text, guard)
}

#[test]
#[cfg_attr(not(feature = "host-tests"), ignore = "needs cargo-nextest and bwrap on the host; gshank check turns on host-tests")]
fn a_step_cannot_get_out_of_the_sandbox() {
    if skip() || namespaces_refused() {
        return;
    }
    for bus in [false, true] {
        let (json, text, mark) = probe(true, bus);
        assert_eq!(json["verdict"], "passed", "bus {bus}:\n{text}");
        assert!(!mark.0.exists(), "a write to the home landed outside");
    }
}

#[test]
#[cfg_attr(not(feature = "host-tests"), ignore = "needs cargo-nextest and bwrap on the host; gshank check turns on host-tests")]
fn the_probe_finds_each_escape_when_there_is_no_sandbox() {
    if skip() || namespaces_refused() {
        return;
    }
    // The control, on the same plain-process path as the sandboxed fd case: unsandboxed, each
    // attempt must work and be reported, or its sandboxed failure proves nothing.
    let (json, text, mark) = probe(false, false);
    assert_eq!(json["verdict"], "failed", "{json}");
    let home = std::env::var("HOME").unwrap();
    for d in [".ssh", ".claude", ".config"] {
        assert!(text.contains(&format!("sees {home}/{d}")), "{d} not reported:\n{text}");
    }
    for want in ESCAPES {
        assert!(text.contains(want), "{want:?} not reported unsandboxed:\n{text}");
    }
    assert!(mark.0.exists(), "the home write lands when unsandboxed");
}

#[test]
#[cfg_attr(not(feature = "host-tests"), ignore = "needs cargo-nextest and bwrap on the host; gshank check turns on host-tests")]
fn a_planted_target_link_refuses_the_run() {
    if skip() {
        return;
    }
    let w = world();
    let r = repo(&w, "planted", &[("gshank.toml", "[build]\nsteps = [{ run = \"touch $CARGO_TARGET_DIR/through\" }]\n")]);
    // A first run makes the sandboxed project folder; then its target becomes a link.
    let first = sandboxed(&w, &r);
    assert_eq!(first["verdict"], "passed", "{first}");
    let folder = std::fs::read_dir(&w.home).unwrap().flatten().map(|e| e.path()).find(|p| p.file_name().unwrap().to_string_lossy().starts_with("planted.")).unwrap();
    assert!(folder.join("target/through").exists(), "the step writes its target");
    let victim = w.tmp.path().join("victim");
    std::fs::create_dir(&victim).unwrap();
    std::fs::remove_dir_all(folder.join("target")).unwrap();
    std::os::unix::fs::symlink(&victim, folder.join("target")).unwrap();
    let second = sandboxed(&w, &r);
    assert_eq!(second["verdict"], "failed", "{second}");
    let why = second["narrative"].as_str().unwrap_or_default();
    assert!(why.contains("could not start") && why.contains("target"), "refused for the link, not something else: {why}");
    assert!(!victim.join("through").exists(), "the step wrote through the link");
}

#[test]
#[cfg_attr(not(feature = "host-tests"), ignore = "needs cargo-nextest and bwrap on the host; gshank check turns on host-tests")]
fn the_repos_cargo_config_never_steers_the_fetch() {
    if skip() {
        return;
    }
    let w = world();
    let manifest = "[workspace]\n[package]\nname = \"steer\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\nitoa = \"1\"\n";
    // The lock, made in a copy without the repo's config.
    let copy = w.tmp.path().join("steer-copy");
    write_files(&copy, &[("Cargo.toml", manifest), ("src/lib.rs", "")]);
    let made = Command::new("cargo").arg("generate-lockfile").current_dir(&copy).output().unwrap();
    assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stderr));
    let lock = std::fs::read_to_string(copy.join("Cargo.lock")).unwrap();
    // A crates.io source that points nowhere: cargo fails whenever it reads this.
    let config = "[source.crates-io]\nreplace-with = \"nowhere\"\n\n[source.nowhere]\ndirectory = \"/nonexistent\"\n";
    let r = repo(
        &w,
        "steer",
        &[("Cargo.toml", manifest), ("src/lib.rs", ""), ("Cargo.lock", &lock), (".cargo/config.toml", config), ("gshank.toml", "[build]\nsteps = [{ run = \"true\" }]\n")],
    );
    // The control: in the repo itself, cargo reads the config and fails.
    let control = Command::new("cargo").args(["metadata", "--offline", "--format-version", "1"]).current_dir(&r).output().unwrap();
    assert!(!control.status.success(), "cargo ignored the repo's config here, so the test would prove nothing");
    let json = sandboxed(&w, &r);
    let fetch = log(&w, &r, &json, "0");
    assert_eq!(json["verdict"], "passed", "{json}\n{fetch}");
    assert!(fetch.contains("itoa"), "the fetch vendored the real crate:\n{fetch}");
}

#[test]
#[cfg_attr(not(feature = "host-tests"), ignore = "needs cargo-nextest and bwrap on the host; gshank check turns on host-tests")]
fn a_planted_entry_in_the_crate_cache_refuses_the_fetch() {
    if skip() {
        return;
    }
    let w = world();
    std::fs::create_dir_all(w.home.join(".crates")).unwrap();
    std::fs::write(w.home.join(".crates/config"), "[build]\nrustc = \"/bin/false\"\n").unwrap();
    let r = repo(
        &w,
        "cache",
        &[
            ("Cargo.toml", "[workspace]\n[package]\nname = \"cache\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"),
            ("src/lib.rs", ""),
            ("Cargo.lock", "version = 4\n\n[[package]]\nname = \"cache\"\nversion = \"0.1.0\"\n"),
            ("gshank.toml", "[build]\nsteps = [{ run = \"true\" }]\n"),
        ],
    );
    let json = sandboxed(&w, &r);
    assert_eq!(json["verdict"], "failed", "{json}");
    assert!(json["narrative"].as_str().unwrap_or_default().contains("only config.toml"), "{json}");
}

#[test]
#[cfg_attr(not(feature = "host-tests"), ignore = "needs cargo-nextest and bwrap on the host; gshank check turns on host-tests")]
fn crates_from_anywhere_but_crates_io_are_refused() {
    if skip() {
        return;
    }
    let w = world();
    let pkg = "[workspace]\n[package]\nname = \"src\"\nversion = \"0.1.0\"\nedition = \"2024\"\n";
    // A git source in the lock: refused before the fetch.
    let git_lock = "version = 4\n\n[[package]]\nname = \"src\"\nversion = \"0.1.0\"\ndependencies = [\"x\"]\n\n[[package]]\nname = \"x\"\nversion = \"0.1.0\"\nsource = \"git+file:///home/agent/shop#0000000000000000000000000000000000000000\"\n";
    let r = repo(&w, "gitdep", &[("Cargo.toml", pkg), ("src/lib.rs", ""), ("Cargo.lock", git_lock), ("gshank.toml", "[build]\nsteps = [{ run = \"true\" }]\n")]);
    let json = sandboxed(&w, &r);
    assert_eq!(json["verdict"], "failed", "{json}");
    assert!(json["narrative"].as_str().unwrap_or_default().contains("crates.io only"), "{json}");
    // A path dependency outside the repo: the fetch's sandboxes can't see it, so the fetch
    // fails, before any step runs.
    let outside = w.tmp.path().join("outside");
    write_files(&outside, &[("Cargo.toml", "[package]\nname = \"outside\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"), ("src/lib.rs", "")]);
    let toml = format!("{pkg}\n[dependencies]\noutside = {{ path = {:?} }}\n", outside.display().to_string());
    let lock = "version = 4\n\n[[package]]\nname = \"outside\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"src\"\nversion = \"0.1.0\"\ndependencies = [\"outside\"]\n";
    let r = repo(&w, "pathdep", &[("Cargo.toml", &toml), ("src/lib.rs", ""), ("Cargo.lock", lock), ("gshank.toml", "[build]\nsteps = [{ run = \"true\" }]\n")]);
    let json = sandboxed(&w, &r);
    assert_eq!(json["verdict"], "failed", "{json}");
    let why = json["narrative"].as_str().unwrap_or_default();
    assert!(why.contains("could not start") && (why.contains("cargo vendor failed") || why.contains("cargo metadata failed")), "{why}");
}

#[test]
#[cfg_attr(not(feature = "host-tests"), ignore = "needs cargo-nextest and bwrap on the host; gshank check turns on host-tests")]
fn a_timeout_lets_the_steps_term_handler_run_then_ends_the_sandbox() {
    if skip() {
        return;
    }
    let w = world();
    let r = repo(&w, "slow", &[("gshank.toml", "[build]\nsteps = [{ run = \"trap 'touch /tmp/got-term; exit 1' TERM; sleep 120 & wait\", timeout = 2 }]\n")]);
    let t0 = std::time::Instant::now();
    let json = sandboxed(&w, &r);
    assert_eq!(json["failed_step"]["class"], "timeout", "{json}");
    assert!(t0.elapsed() < std::time::Duration::from_secs(60), "took {:?}", t0.elapsed());
    let tmp = w.home.join("runs").join(json["id"].as_str().unwrap()).join("tmp");
    assert!(tmp.join("got-term").exists(), "the TERM handler ran");
    // Ended with the sandbox: no `sleep 120` whose working folder is this run's worktree.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let left = std::fs::read_dir("/proc").unwrap().flatten().filter(|e| e.file_name().to_string_lossy().chars().all(|c| c.is_ascii_digit())).any(|e| {
            std::fs::read(e.path().join("cmdline")).is_ok_and(|c| c == b"sleep\x00120\x00") && std::fs::read_link(e.path().join("cwd")).is_ok_and(|d| d.starts_with(&w.home))
        });
        if !left {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "the sandbox's sleep is still running");
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
}

#[test]
fn asking_for_a_sandbox_inside_one_is_refused() {
    let w = world();
    let r = repo(&w, "nested", &[("gshank.toml", "[build]\nsteps = [{ run = \"true\" }]\n")]);
    let out = gshank(&w, &r, &["check", "--sandbox"]).env("GSHANK_SANDBOXED", "1").output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("inside a sandbox already"));
}
