//! A sandboxed run, end to end (`docs/check-sandbox.md` "Wiring into the runner"):
//! the reads beneath the worktree, the crate cache, the fetch's sandboxes, and starting each
//! step's sandbox. The plans come from `sandbox.rs`; the checked descriptors and the bwrap
//! spawn from `sandbox_run.rs`.

use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::time::{Duration, Instant};

use gshank_core::{Step, StepKind};

use crate::sandbox::{self, Mount, Plan, Policy, RunPaths, VENDOR};
use crate::sandbox_run::{self, Kind, Spawn};

/// Read caps for repo files gshank reads outside the sandbox.
const MAX_REPO_FILE: u64 = 4 << 20;
/// `cargo metadata`'s output, as the server caps it.
const MAX_METADATA: u64 = 16 << 20;
/// Each fetch command's time limit.
const FETCH_LIMIT: Duration = Duration::from_secs(600);
/// How long bwrap gets to report the step's pid.
const INFO_LIMIT: Duration = Duration::from_secs(10);
/// The advisory databases are refreshed at most this often, and used offline while the last
/// good refresh is younger than the server's limit.
const REFRESH_EVERY: Duration = Duration::from_secs(6 * 3600);
const ADVISORIES_MAX_AGE: Duration = Duration::from_secs(7 * 24 * 3600);

/// The variables a sandboxed step takes from gshank's own environment (design, "Wiring",
/// step 5); `PATH`, `HOME` and the cargo variables come from the plan.
const PASSED_ENV: [&str; 6] = ["LANG", "LC_ALL", "LC_CTYPE", "TZ", "USER", "LOGNAME"];

/// Everything a sandboxed run's steps need, prepared once per run.
pub struct Sandbox {
    pub paths: RunPaths,
    pub policy: Policy,
    pub commit: String,
}

/// A started step: bwrap, and the step's own pid inside it (pid 1 of the sandbox, which
/// leads the step's process group).
pub struct Started {
    pub child: Child,
    pub inner: u32,
}

/// `name` in the worktree, read beneath it without following any link: `None` when the commit
/// has no such file; refused when it is a link, not a regular file, or over 4 MB.
pub fn read_repo_file(worktree: &Path, name: &str) -> Result<Option<String>, String> {
    if std::fs::symlink_metadata(worktree.join(name)).is_err() {
        return Ok(None);
    }
    let dir = gshank_core::fsutil::open_base_dir(worktree).map_err(|e| format!("{e:#}"))?;
    let bytes = gshank_core::fsutil::read_beneath(&dir, Path::new(name), MAX_REPO_FILE)
        .map_err(|e| format!("{name} in this commit can't be read safely (a link, not a regular file, or too big): {e:#}"))?;
    String::from_utf8(bytes).map(Some).map_err(|_| format!("{name} in this commit is not UTF-8"))
}

/// The owner a bind source must have (design, "Wiring", step 5): root for the system and the
/// policy's `read` extras (other than the two named caches under `agent`'s home),
/// `systemd-resolve` for `stub-resolv.conf`, and `agent` (this uid) for everything else.
/// [`open_binds`] also lets the toolchain be root's.
fn owner_for(src: &Path, policy: &Policy, home: &Path) -> Result<u32, String> {
    let me = unsafe { libc::getuid() };
    if src == Path::new("/run/systemd/resolve/stub-resolv.conf") {
        return uid_of("systemd-resolve");
    }
    if ["/usr", "/etc", "/sys"].iter().any(|s| src == Path::new(s)) {
        return Ok(0);
    }
    if policy.read.iter().any(|r| r == src) {
        let named = src == home.join(".cache/ms-playwright") || src == home.join(".duckdb/extensions");
        return Ok(if named { me } else { 0 });
    }
    Ok(me)
}

fn uid_of(name: &str) -> Result<u32, String> {
    let c = std::ffi::CString::new(name).map_err(|_| format!("bad user name {name}"))?;
    // SAFETY: getpwnam reads a static buffer; the uid is copied out at once, on this thread.
    let pw = unsafe { libc::getpwnam(c.as_ptr()) };
    if pw.is_null() {
        return Err(format!("there is no {name} user"));
    }
    Ok(unsafe { (*pw).pw_uid })
}

/// Open every bind source of `plan` as a checked descriptor, by mount index. A read-only
/// toolchain (a folder right under `toolchains`) may be agent's or root's: the build host's
/// is `/opt/rust`, owned by root (v0.3.0 builds 44-45). Root is trusted; another user is not.
fn open_binds(plan: &Plan, policy: &Policy, home: &Path, toolchains: &Path) -> Result<Vec<(usize, OwnedFd)>, String> {
    let mut fds = vec![];
    for (i, m) in plan.mounts.iter().enumerate() {
        let (Mount::Ro { src, .. } | Mount::Rw { src, .. }) = m else { continue };
        let kind = match std::fs::symlink_metadata(src) {
            Ok(meta) if meta.is_file() => Kind::File,
            _ => Kind::Dir,
        };
        let owner = owner_for(src, policy, home)?;
        let toolchain = matches!(m, Mount::Ro { .. }) && src.parent() == Some(toolchains);
        let owners: &[u32] = if toolchain && owner != 0 { &[owner, 0] } else { &[owner] };
        fds.push((i, sandbox_run::open_checked_by(src, kind, owners)?));
    }
    Ok(fds)
}

/// A pipe for `--info-fd`, both ends close-on-exec (only bwrap gets the write end).
fn info_pipe() -> std::io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0; 2];
    // SAFETY: fds has room for the two descriptors pipe2 writes.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: both are fresh descriptors this function owns.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

/// The step's pid from bwrap's `--info-fd` JSON (`"child-pid": N`), read to the end within
/// [`INFO_LIMIT`]. bwrap writes it in several pieces and closes the pipe after the last; a
/// reader that stopped early would leave bwrap writing into a closed pipe, and the SIGPIPE
/// would kill it and the step (challenger, 21 Oct: exit 141 about one run in twelve).
fn read_child_pid(read: OwnedFd) -> std::io::Result<u32> {
    let deadline = Instant::now() + INFO_LIMIT;
    let mut f = std::fs::File::from(read);
    let mut buf = Vec::new();
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::Error::other("bwrap did not report the step's pid in time"));
        }
        let mut p = libc::pollfd { fd: f.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: one valid pollfd for the call.
        let n = unsafe { libc::poll(&mut p, 1, left.as_millis().min(i32::MAX as u128) as i32) };
        if n < 0 {
            return Err(std::io::Error::last_os_error());
        }
        if n == 0 {
            continue;
        }
        let mut chunk = [0u8; 512];
        let got = f.read(&mut chunk)?;
        if got == 0 {
            return child_pid_in(&String::from_utf8_lossy(&buf)).ok_or_else(|| std::io::Error::other("bwrap closed its info pipe without the step's pid"));
        }
        buf.extend_from_slice(&chunk[..got]);
        if buf.len() > 64 << 10 {
            return Err(std::io::Error::other("bwrap's info is too long"));
        }
    }
}

fn child_pid_in(text: &str) -> Option<u32> {
    let rest = &text[text.find("\"child-pid\"")? + "\"child-pid\"".len()..];
    let rest = rest.trim_start().strip_prefix(':')?.trim_start();
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    // The number must be complete: something must follow it.
    if digits.is_empty() || digits.len() == rest.len() {
        return None;
    }
    digits.parse().ok().filter(|p| *p > 1)
}

/// Start `plan` with `argv` inside: the binds opened and checked, bwrap spawned with them and
/// the info pipe, the descriptors dropped, and the step's pid read back.
fn start(plan: &Plan, argv: &[String], policy: &Policy, home: &Path, how: Spawn) -> std::io::Result<Started> {
    let fds = open_binds(plan, policy, home, &toolchains_root()).map_err(std::io::Error::other)?;
    let (read, write) = info_pipe()?;
    let borrowed: Vec<(usize, &OwnedFd)> = fds.iter().map(|(i, f)| (*i, f)).collect();
    let child = sandbox_run::spawn_bwrap(plan, &borrowed, &write, argv, how)?;
    drop(borrowed);
    drop(fds);
    drop(write);
    let mut child = child;
    match read_child_pid(read) {
        Ok(inner) => Ok(Started { child, inner }),
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            Err(e)
        }
    }
}

impl Sandbox {
    /// Start one step in its sandbox (design, "Wiring", step 5).
    pub fn start_step(&self, n: usize, step: &Step, argv: &[String]) -> std::io::Result<Started> {
        let mut allow: Vec<(String, String)> = PASSED_ENV.iter().filter_map(|k| std::env::var(k).ok().map(|v| (k.to_string(), v))).collect();
        // No incremental build in a check (each run is a fresh worktree; it only filled the target folder).
        allow.extend(
            [("CARGO_TERM_COLOR", "never".to_string()), ("CARGO_INCREMENTAL", "0".to_string()), ("NEXTEST_HIDE_PROGRESS_BAR", "1".to_string()), ("GSHANK_STEP", n.to_string())]
                .map(|(k, v)| (k.to_string(), v)),
        );
        let plan = sandbox::step_plan(&self.paths, &self.policy, &allow, &step.env, &self.commit);
        // Made without following a link; a planted one is refused by its checked open.
        {
            use std::os::unix::fs::DirBuilderExt;
            match std::fs::DirBuilder::new().mode(0o700).create(&self.paths.target) {
                Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(e),
                _ => {}
            }
        }
        let how = Spawn { stdin: Stdio::null(), stdout: Stdio::piped(), stderr: Stdio::piped(), new_group: true };
        start(&plan, argv, &self.policy, &home(), how)
    }
}

/// gshank's own config folder (`config.toml`, `sandbox.toml`), hidden from every sandbox:
/// `~/.config/gshank`, or `GSHANK_CONFIG_DIR` (for tests, like `GSHANK_HOME`).
pub fn config_dir() -> PathBuf {
    std::env::var_os("GSHANK_CONFIG_DIR").map(PathBuf::from).unwrap_or_else(|| home().join(".config/gshank"))
}

/// A small config file's text, `None` when it doesn't exist.
pub fn read_config(name: &str) -> Result<Option<String>, String> {
    let path = config_dir().join(name);
    match std::fs::read(&path) {
        Ok(b) if b.len() as u64 > MAX_REPO_FILE => Err(format!("{} is too big", path.display())),
        Ok(b) => String::from_utf8(b).map(Some).map_err(|_| format!("{} is not UTF-8", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("cannot read {}: {e}", path.display())),
    }
}

/// The repo's policy from `sandbox.toml` (the default when there is no file).
pub fn policy(key: &Path) -> Result<Policy, String> {
    sandbox::policy_for(&read_config("sandbox.toml")?.unwrap_or_default(), key, &home())
}

/// gshank's own `config.toml`, parsed (`own_config`).
pub fn own_config() -> Result<crate::own_config::OwnConfig, String> {
    crate::own_config::parse(read_config("config.toml")?.as_deref(), &config_dir().join("config.toml"))
}

/// The configured toolchain from `config.toml`.
pub fn toolchain() -> Result<String, String> {
    sandbox_run::configured_toolchain(read_config("config.toml")?.as_deref(), &config_dir().join("config.toml"))
}

/// The tools a sandboxed step runs: `~/.cargo/bin`'s `cargo-nextest` and `cargo-deny`.
pub fn tools() -> crate::runner::Tools {
    let bin = home().join(".cargo/bin");
    crate::runner::Tools { nextest: bin.join("cargo-nextest"), deny: bin.join("cargo-deny") }
}

/// `$RUSTUP_HOME/toolchains/<tc>` (default `~/.rustup`).
pub fn toolchain_dir(tc: &str) -> PathBuf {
    toolchains_root().join(tc)
}

fn toolchains_root() -> PathBuf {
    std::env::var_os("RUSTUP_HOME").map(PathBuf::from).unwrap_or_else(|| home().join(".rustup")).join("toolchains")
}

/// `$HOME`, or this uid's home from the password file; `/nonexistent` if neither says.
fn home() -> PathBuf {
    std::env::home_dir().unwrap_or_else(|| PathBuf::from("/nonexistent"))
}

/// End a sandbox at its deadline: `TERM` to the step's group, `KILL` to its pid 1 after the
/// grace (which ends the whole sandbox), then bwrap itself.
pub fn stop(s: &mut Started, grace: Duration) -> std::io::Result<std::process::ExitStatus> {
    signal_group(s.inner, libc::SIGTERM);
    let until = Instant::now() + grace;
    loop {
        if let Some(st) = s.child.try_wait()? {
            return Ok(st);
        }
        if Instant::now() >= until {
            // SAFETY: plain kill(2) on a pid we started.
            unsafe { libc::kill(s.inner as i32, libc::SIGKILL) };
            let _ = s.child.kill();
            return s.child.wait();
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn signal_group(pid: u32, sig: i32) {
    // SAFETY: plain kill(2) on the group a sandbox's pid 1 leads.
    unsafe { libc::kill(-(pid as i32), sig) };
}

/// Run one fetch command to completion in its sandbox, its stderr (and stdout, unless
/// `stdout` names a file) appended to `log`.
fn run_fetch(plan: &Plan, argv: &[String], policy: &Policy, log: &std::fs::File, stdout: Option<&Path>) -> Result<bool, String> {
    let err = log.try_clone().map_err(|e| format!("cannot open the fetch log: {e}"))?;
    let out: Stdio = match stdout {
        Some(p) => std::fs::OpenOptions::new().write(true).create_new(true).open(p).map_err(|e| format!("cannot create {}: {e}", p.display()))?.into(),
        None => log.try_clone().map_err(|e| format!("cannot open the fetch log: {e}"))?.into(),
    };
    let how = Spawn { stdin: Stdio::null(), stdout: out, stderr: err.into(), new_group: true };
    let mut s = start(plan, argv, policy, &home(), how).map_err(|e| format!("could not start {}: {e}", argv.first().map(String::as_str).unwrap_or("?")))?;
    let deadline = Instant::now() + FETCH_LIMIT;
    loop {
        if let Some(st) = s.child.try_wait().map_err(|e| e.to_string())? {
            return Ok(st.success());
        }
        if Instant::now() >= deadline {
            let _ = stop(&mut s, Duration::from_secs(5));
            return Err(format!("{} took longer than {} s and was stopped", argv.get(1).map(String::as_str).unwrap_or("the fetch"), FETCH_LIMIT.as_secs()));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// gshank's crate cache before a fetch (design, step 3): made if missing, checked, its
/// `.crate` files rechecked against `cargo_lock`, `registry/src` removed and `config.toml`
/// rewritten by rename. Returns the lines for the fetch log.
pub fn prepare_crates(crates: &Path, cargo_lock: &str, run_dir: &Path) -> Result<Vec<String>, String> {
    use std::os::unix::fs::DirBuilderExt;
    match std::fs::DirBuilder::new().mode(0o700).create(crates) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(format!("cannot create {}: {e}", crates.display())),
    }
    drop(sandbox_run::open_checked(crates, Kind::Dir, unsafe { libc::getuid() })?);
    sandbox_run::check_crates_dir(crates)?;
    let deleted = sandbox_run::recheck_crates(crates, cargo_lock)?;
    let src = crates.join("registry/src");
    if std::fs::symlink_metadata(&src).is_ok() {
        std::fs::remove_dir_all(&src).map_err(|e| format!("cannot remove {}: {e}", src.display()))?;
    }
    // Written in the run dir (the same file system), so a crash never leaves a stray entry
    // that refuses every later fetch.
    let tmp = run_dir.join("crates-config.toml.tmp");
    let _ = std::fs::remove_file(&tmp);
    write_new(&tmp, "# Written by gshank check before each fetch.\n[net]\ngit-fetch-with-cli = false\n")?;
    std::fs::rename(&tmp, crates.join("config.toml")).map_err(|e| format!("cannot replace {}/config.toml: {e}", crates.display()))?;
    let adv = crates.join("advisory-dbs");
    match std::fs::DirBuilder::new().mode(0o700).create(&adv) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(format!("cannot create {}: {e}", adv.display())),
    }
    Ok(deleted.iter().map(|p| format!("gshank: removed a cached crate that didn't match Cargo.lock: {}", p.display())).collect())
}

fn write_new(path: &Path, text: &str) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).map_err(|e| format!("cannot create {}: {e}", path.display()))?;
    f.write_all(text.as_bytes()).map_err(|e| format!("cannot write {}: {e}", path.display()))
}

/// The fetch (design, step 4): `cargo vendor` (offline first), the dependency graph and its
/// check, and, with a `deny` step, the advisory databases when due. Everything goes to
/// `fetch.log` in the run dir.
pub fn fetch(p: &RunPaths, policy: &Policy, run_dir: &Path, deny: bool, log_line: &mut dyn FnMut(&str)) -> Result<(), String> {
    let log = std::fs::OpenOptions::new().append(true).create(true).open(run_dir.join("fetch.log")).map_err(|e| format!("cannot open the fetch log: {e}"))?;
    // The databases keep their 7-day limit whatever the repo holds.
    if deny {
        refresh_advisories(p, run_dir, &log, log_line)?;
    }
    // A project with no Cargo.toml (`run` steps only) has no crates to fetch.
    if std::fs::symlink_metadata(p.worktree.join("Cargo.toml")).is_err() {
        log_line("gshank: no Cargo.toml in this commit; nothing to fetch");
        return Ok(());
    }
    let (plan, argv) = sandbox::fetch_plan(p);
    let mut offline = argv.clone();
    offline.insert(2, "--offline".into());
    if !run_fetch(&plan, &offline, policy, &log, None)? {
        log_line("gshank: the offline vendor missed some crates; fetching them");
        if !run_fetch(&plan, &argv, policy, &log, None)? {
            return Err("cargo vendor failed (see `gshank log <id> --step 0`)".into());
        }
    }
    let (plan, argv) = sandbox::metadata_plan(p);
    let json = run_dir.join("metadata.json");
    if !run_fetch(&plan, &argv, policy, &log, Some(&json))? {
        return Err("cargo metadata failed (see `gshank log <id> --step 0`)".into());
    }
    let dir = gshank_core::fsutil::open_base_dir(run_dir).map_err(|e| format!("{e:#}"))?;
    let bytes = gshank_core::fsutil::read_beneath(&dir, Path::new("metadata.json"), MAX_METADATA).map_err(|e| format!("the dependency graph: {e:#}"))?;
    gshank_core::sources::check_manifest_paths(&bytes, &p.worktree, &p.vendor, Some(Path::new(VENDOR))).map_err(|e| format!("{e:#}"))
}

/// The advisory databases, at most every 6 hours, as the server does it (design, step 4).
fn refresh_advisories(p: &RunPaths, run_dir: &Path, log: &std::fs::File, log_line: &mut dyn FnMut(&str)) -> Result<(), String> {
    let adv = p.crates.join("advisory-dbs");
    let mark = adv.join(".refreshed");
    let age = refreshed_age(&mark);
    if age.is_some_and(|a| a < REFRESH_EVERY) {
        return Ok(());
    }
    let deny = p.cargo_deny.as_ref().ok_or("a deny step needs cargo-deny")?;
    let stub = run_dir.join("deny-stub");
    std::fs::create_dir(&stub).map_err(|e| format!("cannot create {}: {e}", stub.display()))?;
    std::fs::create_dir(stub.join("src")).map_err(|e| format!("cannot create {}/src: {e}", stub.display()))?;
    write_new(&stub.join("Cargo.toml"), "[workspace]\n[package]\nname = \"gshank-deny-stub\"\nversion = \"0.0.0\"\nedition = \"2024\"\n")?;
    write_new(&stub.join("src/lib.rs"), "")?;
    write_new(&stub.join("deny.toml"), &format!("[advisories]\ndb-path = {}\n", toml_str(&adv.display().to_string())))?;
    let (plan, argv) = sandbox::deny_fetch_plan(&p.home, &stub, deny, &adv);
    let ok = run_fetch(&plan, &argv, &Policy::default(), log, None).unwrap_or_else(|e| {
        log_line(&format!("gshank: {e}"));
        false
    });
    if ok {
        let tmp = adv.join(format!(".refreshed.tmp-{}", std::process::id()));
        let _ = std::fs::remove_file(&tmp);
        write_new(&tmp, &gshank_core::time::now_ms().to_string())?;
        std::fs::rename(&tmp, &mark).map_err(|e| format!("cannot write {}: {e}", mark.display()))?;
        return Ok(());
    }
    match age {
        Some(a) if a < ADVISORIES_MAX_AGE => {
            log_line(&format!("gshank: the advisory databases could not be refreshed; using the copy from {} hours ago", a.as_secs() / 3600));
            Ok(())
        }
        _ => Err("the advisory databases could not be fetched, and there is no copy under 7 days old (see `gshank log <id> --step 0`)".into()),
    }
}

/// How long ago the mark says the databases were last refreshed: `None` with no readable mark.
fn refreshed_age(mark: &Path) -> Option<Duration> {
    let meta = std::fs::symlink_metadata(mark).ok().filter(|m| m.is_file() && m.len() < 64)?;
    let _ = meta;
    let ms: u64 = std::fs::read_to_string(mark).ok()?.trim().parse().ok()?;
    Some(Duration::from_millis(gshank_core::time::now_ms().saturating_sub(ms)))
}

/// The advisory databases a step binds: each real `advisory-db-*` folder (never a link).
pub fn advisory_dbs(crates: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(crates.join("advisory-dbs")) else { return vec![] };
    let mut dbs: Vec<PathBuf> =
        entries.flatten().filter(|e| e.file_type().is_ok_and(|t| t.is_dir()) && e.file_name().to_str().is_some_and(|n| n.starts_with("advisory-db-"))).map(|e| e.path()).collect();
    dbs.sort();
    dbs
}

/// The gitconfig a sandboxed run's tests get as `GIT_CONFIG_GLOBAL`.
const GITCONFIG: &str = "[user]\n\tname = gshank check\n\temail = check@gshank.invalid\n";

/// Steps 1 to 4 of a sandboxed run (design, "Wiring"), after the worktree is added: the key,
/// toolchain and policy checked again, the repo's files read safely, the run's folders and
/// the crate cache made, and the fetch. A refusal is the run's failure, named.
pub fn prepare(rec: &gshank_core::RunRecord, crates: &Path, run_dir: &Path, worktree: &Path, target: &Path) -> Result<Sandbox, String> {
    let key = rec.repo_key.as_deref().ok_or("the run is sandboxed but has no repo key")?;
    let now = sandbox::repo_key(&rec.repo_path)?;
    if now != key {
        return Err(format!("the repo key changed since the check was queued ({} then, {} now)", key.display(), now.display()));
    }
    let tc = toolchain()?;
    let steps: Vec<Step> = rec.steps.iter().map(|s| s.step.clone()).collect();
    if gshank_core::config::sandbox_cache_hash(&steps, &tc) != rec.steps_hash {
        return Err("the configured toolchain changed since the check was queued".into());
    }
    sandbox_run::toolchain_matches(read_repo_file(worktree, "rust-toolchain.toml")?.as_deref(), &tc)?;
    let lock = read_repo_file(worktree, "Cargo.lock")?.unwrap_or_default();
    gshank_core::sources::check_lock_sources(&lock).map_err(|e| format!("{e:#}"))?;
    let policy = policy(key)?;
    if !policy.sandbox {
        return Err("sandbox.toml now says sandbox = false for this repo; check again".into());
    }
    let dirs = sandbox_run::make_run_dirs(run_dir, GITCONFIG, crate::runner::NEXTEST_TOOL_CONFIG)?;
    let mut notes = prepare_crates(crates, &lock, run_dir)?;
    let deny = has_deny(&steps);
    let tools = tools();
    let mut paths = RunPaths {
        home: home(),
        worktree: worktree.to_path_buf(),
        target: target.to_path_buf(),
        tmp: dirs.tmp,
        vendor: dirs.vendor,
        cargo_home: dirs.cargo_home,
        crates: crates.to_path_buf(),
        nextest_toml: dirs.nextest_toml,
        toolchain: toolchain_dir(&tc),
        cargo_nextest: tools.nextest,
        gitconfig: dirs.gitconfig,
        cargo_deny: deny.then_some(tools.deny),
        advisory_dbs: vec![],
    };
    let mut log_line = |l: &str| notes.push(l.to_string());
    let fetched = fetch(&paths, &policy, run_dir, deny, &mut log_line);
    if let Ok(mut f) = std::fs::OpenOptions::new().append(true).create(true).open(run_dir.join("fetch.log")) {
        for n in &notes {
            let _ = writeln!(f, "{n}");
        }
    }
    fetched.map_err(|e| e.replace("<id>", &rec.id))?;
    if deny {
        paths.advisory_dbs = advisory_dbs(crates);
    }
    Ok(Sandbox { paths, policy, commit: rec.snapshot.commit.clone() })
}

/// Whether any of the steps is a `deny` step.
pub fn has_deny(steps: &[Step]) -> bool {
    steps.iter().any(|s| matches!(s.kind, StepKind::Deny))
}

fn toml_str(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_child_pid_is_read_only_once_it_is_complete() {
        assert_eq!(child_pid_in("{\n    \"child-pid\": 4242\n}\n"), Some(4242));
        assert_eq!(child_pid_in("{\"child-pid\":17,"), Some(17));
        assert_eq!(child_pid_in("{\n    \"child-pid\": 42"), None, "the number may still be arriving");
        assert_eq!(child_pid_in("{\"child-pid\": 1}"), None, "never pid 1 of the host");
        assert_eq!(child_pid_in("{\"cgroup-namespace\": 4}"), None);
    }

    #[test]
    fn a_repo_file_that_is_a_link_is_refused_and_a_missing_one_is_none() {
        let t = tempfile::tempdir().unwrap();
        std::fs::write(t.path().join("secret"), "token").unwrap();
        let wt = t.path().join("wt");
        std::fs::create_dir(&wt).unwrap();
        assert_eq!(read_repo_file(&wt, "Cargo.lock").unwrap(), None);
        std::os::unix::fs::symlink(t.path().join("secret"), wt.join("Cargo.lock")).unwrap();
        let e = read_repo_file(&wt, "Cargo.lock").unwrap_err();
        assert!(!e.contains("token"), "{e}");
        std::fs::remove_file(wt.join("Cargo.lock")).unwrap();
        std::fs::write(wt.join("Cargo.lock"), "version = 4\n").unwrap();
        assert_eq!(read_repo_file(&wt, "Cargo.lock").unwrap().as_deref(), Some("version = 4\n"));
    }

    #[test]
    fn owners_follow_the_design() {
        let home = Path::new("/home/agent");
        let me = unsafe { libc::getuid() };
        let pol = Policy { read: vec!["/opt/ms-playwright".into(), home.join(".cache/ms-playwright")], ..Default::default() };
        assert_eq!(owner_for(Path::new("/usr"), &pol, home), Ok(0));
        assert_eq!(owner_for(Path::new("/opt/ms-playwright"), &pol, home), Ok(0));
        assert_eq!(owner_for(&home.join(".cache/ms-playwright"), &pol, home), Ok(me));
        assert_eq!(owner_for(Path::new("/services/greenshank/local/p/target"), &pol, home), Ok(me));
    }

    #[test]
    fn only_a_read_only_toolchain_may_be_roots() {
        // /usr/share is root's; owner_for expects agent's. Taken as a toolchain under /usr.
        let plan = |m: Mount| Plan { flags: vec![], mounts: vec![m], env: vec![], chdir: "/".into() };
        let ro = plan(Mount::Ro { src: "/usr/share".into(), dst: "/x".into() });
        let rw = plan(Mount::Rw { src: "/usr/share".into(), dst: "/x".into() });
        let (pol, home) = (Policy::default(), Path::new("/home/agent"));
        if unsafe { libc::getuid() } == 0 || std::fs::metadata("/usr/share").map(|m| std::os::unix::fs::MetadataExt::uid(&m)).ok() != Some(0) {
            return;
        }
        assert!(open_binds(&ro, &pol, home, Path::new("/usr")).is_ok(), "a root-owned toolchain");
        let e = open_binds(&rw, &pol, home, Path::new("/usr")).unwrap_err();
        assert!(e.contains("owned by uid 0"), "read-write stays strict: {e}");
        let e = open_binds(&ro, &pol, home, Path::new("/opt/none")).unwrap_err();
        assert!(e.contains("owned by uid 0"), "a root-owned bind that isn't the toolchain: {e}");
    }

    #[test]
    fn the_crate_cache_is_made_checked_and_its_config_replaced() {
        let t = tempfile::tempdir().unwrap();
        let crates = t.path().join(".crates");
        prepare_crates(&crates, "", t.path()).unwrap();
        assert!(crates.join("advisory-dbs").is_dir());
        assert!(std::fs::read_to_string(crates.join("config.toml")).unwrap().contains("git-fetch-with-cli = false"));
        // A hard link planted at config.toml is replaced, never written through.
        let outside = t.path().join("outside");
        std::fs::write(&outside, "keep").unwrap();
        std::fs::remove_file(crates.join("config.toml")).unwrap();
        std::fs::hard_link(&outside, crates.join("config.toml")).unwrap();
        std::fs::create_dir_all(crates.join("registry/src/x")).unwrap();
        prepare_crates(&crates, "", t.path()).unwrap();
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "keep");
        assert!(!crates.join("registry/src").exists());
        // A planted entry refuses the fetch.
        std::fs::write(crates.join("config"), "").unwrap();
        assert!(prepare_crates(&crates, "", t.path()).is_err());
    }

    #[test]
    fn the_refresh_mark_says_how_old_the_databases_are() {
        let t = tempfile::tempdir().unwrap();
        let mark = t.path().join(".refreshed");
        assert_eq!(refreshed_age(&mark), None);
        std::fs::write(&mark, (gshank_core::time::now_ms() - 3_600_000).to_string()).unwrap();
        let a = refreshed_age(&mark).unwrap();
        assert!(a >= Duration::from_secs(3590) && a < REFRESH_EVERY, "{a:?}");
        std::fs::write(&mark, "garbage").unwrap();
        assert_eq!(refreshed_age(&mark), None);
    }

    #[test]
    fn the_child_pid_number_must_be_a_complete_pid_over_one() {
        assert_eq!(child_pid_in(r#"{ "child-pid" : 7 }"#), Some(7), "spaces around the colon");
        assert_eq!(child_pid_in(r#"{ "child-pid": 0042 }"#), Some(42), "leading zeros");
        assert_eq!(child_pid_in(r#"{ "child-pid": 42, "x": 1 }"#), Some(42));
        assert_eq!(child_pid_in(r#"{ "child-pid": 3, "child-pid": 7 }"#), Some(3), "the first occurrence wins");
        assert_eq!(child_pid_in(r#"{ "child-pid": 0 }"#), None, "pid 0");
        assert_eq!(child_pid_in(r#"{ "child-pid": -5 }"#), None, "no minus");
        assert_eq!(child_pid_in(r#"{ "child-pid": 999999999999 }"#), None, "beyond u32");
        assert_eq!(child_pid_in(r#"{ "child-pid": }"#), None, "nothing after the colon");
    }

    #[test]
    fn a_refresh_mark_that_is_a_link_or_too_long_says_nothing() {
        let t = tempfile::tempdir().unwrap();
        let mark = t.path().join(".refreshed");
        // A link to a real mark is not a mark: it could be swapped for anything.
        let real = t.path().join("real");
        std::fs::write(&real, "1000").unwrap();
        std::os::unix::fs::symlink(&real, &mark).unwrap();
        assert_eq!(refreshed_age(&mark), None, "a link");
        std::fs::remove_file(&mark).unwrap();
        // A mark over 64 bytes is not a timestamp.
        std::fs::write(&mark, "123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890").unwrap();
        assert_eq!(refreshed_age(&mark), None, "too long");
        // A future timestamp (a target clock a moment ahead) is an age of zero, not an error.
        std::fs::write(&mark, (gshank_core::time::now_ms() + 60_000).to_string()).unwrap();
        assert_eq!(refreshed_age(&mark), Some(Duration::ZERO));
    }

    #[test]
    fn only_real_advisory_database_folders_are_bound() {
        let t = tempfile::tempdir().unwrap();
        let crates = t.path().join(".crates");
        let adv = crates.join("advisory-dbs");
        std::fs::create_dir_all(adv.join("advisory-db-b")).unwrap();
        std::fs::create_dir_all(adv.join("advisory-db-a")).unwrap();
        std::fs::write(adv.join("advisory-db-a/db.json"), "{}").unwrap();
        // The things that must not be bound: a link (to a real db), a file, and a folder
        // that is not a database.
        std::os::unix::fs::symlink(adv.join("advisory-db-a"), adv.join("advisory-db-z")).unwrap();
        std::fs::write(adv.join("advisory-db-file"), "x").unwrap();
        std::fs::create_dir(adv.join("other")).unwrap();
        let dbs = advisory_dbs(&crates);
        let names: Vec<String> = dbs.iter().map(|p| p.file_name().unwrap().to_str().unwrap().to_string()).collect();
        assert_eq!(names, vec!["advisory-db-a".to_string(), "advisory-db-b".to_string()], "{names:?}");
        // No advisory-dbs folder at all: nothing to bind.
        assert!(advisory_dbs(&crates.join("elsewhere")).is_empty());
    }

    #[test]
    fn a_planted_link_or_file_where_the_crate_cache_should_be_is_refused() {
        let t = tempfile::tempdir().unwrap();
        // A link where the cache should be: even if it makes a directory appear, the
        // checked open follows no link.
        let link = t.path().join("crates-link");
        std::os::unix::fs::symlink(t.path().join("crates-target"), &link).unwrap();
        let e = prepare_crates(&link, "", t.path()).unwrap_err();
        assert!(!e.is_empty(), "a link was refused: {e}");
        std::fs::remove_file(&link).unwrap();
        // A plain file where the cache should be.
        let file = t.path().join("crates-file");
        std::fs::write(&file, "not a folder").unwrap();
        let e = prepare_crates(&file, "", t.path()).unwrap_err();
        assert!(!e.is_empty(), "a file was refused: {e}");
    }

    #[test]
    fn a_repo_file_at_the_cap_is_read_and_one_over_it_is_not() {
        let t = tempfile::tempdir().unwrap();
        let wt = t.path().join("wt");
        std::fs::create_dir(&wt).unwrap();
        let f = wt.join("Cargo.lock");
        std::fs::write(&f, vec![b'x'; MAX_REPO_FILE as usize]).unwrap();
        assert!(read_repo_file(&wt, "Cargo.lock").unwrap().is_some(), "exactly the cap is read");
        std::fs::OpenOptions::new().append(true).open(&f).unwrap().write_all(b"y").unwrap();
        let e = read_repo_file(&wt, "Cargo.lock").unwrap_err();
        assert!(e.contains("too big"), "{e}");
        // Bytes that are not text are refused on their own.
        std::fs::write(&f, [0xffu8, 0xfe]).unwrap();
        let e = read_repo_file(&wt, "Cargo.lock").unwrap_err();
        assert!(e.contains("not UTF-8"), "{e}");
    }

    #[test]
    fn a_fifo_or_folder_at_the_repo_file_name_is_refused_without_hanging() {
        let t = tempfile::tempdir().unwrap();
        let wt = t.path().join("wt");
        std::fs::create_dir(&wt).unwrap();

        // A FIFO at the name is refused before it is opened, so nothing blocks on it.
        // (mkfifo runs as a child: in this sandbox a direct mkfifo(2) gets a
        // corrupted path when the test harness captures output.)
        let pipe = wt.join("pipe.txt");
        let o = std::process::Command::new("mkfifo").arg(&pipe).output().unwrap();
        assert!(o.status.success(), "mkfifo: {}", String::from_utf8_lossy(&o.stderr));
        let e = read_repo_file(&wt, "pipe.txt").unwrap_err();
        assert!(e.contains("can't be read safely"), "{e}");

        // A folder at the name is refused.
        std::fs::create_dir(wt.join("dir.txt")).unwrap();
        let e = read_repo_file(&wt, "dir.txt").unwrap_err();
        assert!(e.contains("can't be read safely"), "{e}");
    }

    #[test]
    fn a_deny_step_is_found_among_the_others() {
        let mk = |k: gshank_core::StepKind| Step { kind: k, args: vec![], timeout_s: 600, env: std::collections::BTreeMap::new() };
        let steps = [mk(StepKind::Cargo("build".into())), mk(StepKind::Test("nextest".into())), mk(StepKind::Deny)];
        assert!(has_deny(&steps));
        let steps = [mk(StepKind::Cargo("build".into())), mk(StepKind::Fmt), mk(StepKind::Test("nextest".into()))];
        assert!(!has_deny(&steps));
        assert!(!has_deny(&[]));
    }
}
