//! Runs a check's steps in the snapshot worktree: one process group per step,
//! a per-step log, a timeout, and the diagnostics and test results it produced.

use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use gshank_core::summary::{MAX_DIAGNOSTICS, MAX_TAIL_LINES};
use gshank_core::{Diagnostic, Step, StepKind, Tests};
use gshank_parse::{CargoLine, is_lockfile_stale, parse_cargo_line, parse_junit};

/// nextest profile Greenshank defines in its own tool config. The `tool:` prefix keeps
/// it apart from any profile a repo defines.
pub const NEXTEST_PROFILE: &str = "tool:gshank";
/// How big a JUnit report Greenshank will bring back into memory.
const MAX_JUNIT_BYTES: u64 = 64 * 1024 * 1024;

/// Where nextest may leave its JUnit report: a folder, and the report's path beneath it.
/// nextest's store dir defaults to `target/nextest` under the workspace root and does not
/// follow CARGO_TARGET_DIR, so the worktree comes first, then the shared target dir.
fn junit_places<'a>(worktree: &'a Path, target_dir: &'a Path) -> [(&'a Path, PathBuf); 2] {
    let rel = Path::new("nextest").join(NEXTEST_PROFILE).join("junit.xml");
    [(worktree, Path::new("target").join(&rel)), (target_dir, rel)]
}

/// nextest's JUnit report, read without following any link: the step that wrote it ran
/// commands with the user's rights and could have planted one.
fn junit_report(worktree: &Path, target_dir: &Path) -> Option<Vec<u8>> {
    junit_places(worktree, target_dir).into_iter().find_map(|(base, rel)| {
        let dir = gshank_core::fsutil::open_base_dir(base).ok()?;
        gshank_core::fsutil::read_beneath(&dir, &rel, MAX_JUNIT_BYTES).ok()
    })
}

pub const NEXTEST_TOOL_CONFIG: &str = r#"# Written by gshank check. Greenshank's own nextest profile.
[profile."tool:gshank"]
retries = 2
fail-fast = false
failure-output = "final"
success-output = "never"
status-level = "fail"
final-status-level = "flaky"

[profile."tool:gshank".junit]
path = "junit.xml"
store-success-output = false
store-failure-output = true
"#;

/// The real tools a sandboxed step runs by absolute path, never looked up by cargo.
#[derive(Debug, Clone)]
pub struct Tools {
    pub nextest: PathBuf,
    pub deny: PathBuf,
}

/// Everything a step needs to know about where it runs.
pub struct StepContext<'a> {
    pub worktree: &'a Path,
    pub target_dir: &'a Path,
    pub run_dir: &'a Path,
    /// A sandboxed run's tools (for the command line).
    pub tools: Option<&'a Tools>,
    /// A sandboxed run: each step starts in its own bwrap sandbox.
    pub sandbox: Option<&'a crate::sandbox_exec::Sandbox>,
    /// The lease for each build and test step, from the lease program.
    pub lease: Option<&'a Lease>,
}

/// What a build or test step asks the lease program for: `program run --class … -- <step>`.
#[derive(Debug, Clone)]
pub struct Lease {
    pub program: PathBuf,
    /// The program's file name: it prints `<name>: admitted` and runs steps in `<name>-….scope`.
    pub name: String,
    pub class: String,
    pub mem: String,
    pub key: String,
    pub max_wait: String,
}

impl Lease {
    fn prefix(&self) -> Vec<String> {
        let mut v = vec![self.program.display().to_string(), "run".into()];
        for (flag, val) in [("--class", &self.class), ("--mem", &self.mem), ("--key", &self.key), ("--max-wait", &self.max_wait)] {
            v.push(flag.into());
            v.push(val.clone());
        }
        // The lease program reaches the user manager through these two; the step itself doesn't get
        // them (STEP_ENV_ALLOWLIST), so they are taken off again inside the scope, with the
        // INVOCATION_ID systemd adds there (cargo tests that see it misbehave; house rule).
        v.extend(["--", "/usr/bin/env", "-u", "XDG_RUNTIME_DIR", "-u", "DBUS_SESSION_BUS_ADDRESS", "-u", "INVOCATION_ID"].map(String::from));
        v
    }

    /// How long the lease program may queue the step (`max_wait`: whole seconds or ms, as parsed).
    fn wait(&self) -> Duration {
        let n = |v: &str| v.parse::<u64>().unwrap_or(0);
        match self.max_wait.strip_suffix("ms") {
            Some(ms) => Duration::from_millis(n(ms)),
            None => Duration::from_secs(n(self.max_wait.trim_end_matches('s'))),
        }
    }

    /// What the lease program's `run` needs to reach the user manager: ours, else the usual places.
    fn manager_env() -> [(&'static str, String); 2] {
        let dir = std::env::var("XDG_RUNTIME_DIR").unwrap_or_else(|_| format!("/run/user/{}", unsafe { libc::getuid() }));
        let bus = std::env::var("DBUS_SESSION_BUS_ADDRESS").unwrap_or_else(|_| format!("unix:path={dir}/bus"));
        [("XDG_RUNTIME_DIR", dir), ("DBUS_SESSION_BUS_ADDRESS", bus)]
    }

    /// The lease program's own exits (75 down, 76 refused, 79 waited too long, 64 usage, 78
    /// config): the step never ran, so it isn't a failure of the code. `None` for any other
    /// code, which is the step's own.
    fn refused(&self, code: i32) -> Option<String> {
        let n = &self.name;
        match code {
            79 => Some(format!("the lease pool ({n}) had no room for {}; nothing in the code failed: push again later", self.max_wait)),
            76 => Some(format!(
                "{n} refused the lease ({} {} for {}): this user may not be one of its callers, or the size is over its limit; ask the machine's admin",
                self.class, self.mem, self.key
            )),
            75 => Some(format!("{n} isn't answering (its coordinator is down); ask the machine's admin. The step did not run without a lease")),
            64 | 78 => Some(format!("{n} says its usage or config is wrong; ask the machine's admin")),
            _ => None,
        }
    }
}

/// A step that ended by SIGKILL we didn't send: its own exit is 137 (a shell's 128 + 9; other
/// signals come as 128 + n too, so `None` is rare), or cargo reports a compiler or test binary
/// "(signal: 9, SIGKILL: kill)", or nextest a test "aborted with signal 9".
/// Our timeout's kill and a lease that never admitted the step are told apart elsewhere.
fn sigkilled(exit: Option<i32>, timed_out: bool, pool: bool, tail: &std::collections::VecDeque<String>) -> bool {
    if timed_out || pool || exit == Some(0) {
        return false;
    }
    matches!(exit, Some(137) | None) || tail.iter().any(|l| l.contains("SIGKILL: kill") || l.contains("aborted with signal 9"))
}

/// Set by `check` on the unit of a check queued from inside a lease (see `in_lease`).
pub const NO_LEASE: &str = "GSHANK_NO_LEASE";

/// This process already holds a lease from the program called `name` (it runs in a
/// `<name>-….scope`): a step must not wait for a second one, which could never come while the
/// first is held.
pub fn in_lease(name: &str) -> bool {
    std::fs::read_to_string("/proc/self/cgroup").is_ok_and(|c| leased_cgroup(&c, name))
}

fn leased_cgroup(cgroup: &str, name: &str) -> bool {
    let prefix = format!("{name}-");
    cgroup.lines().filter_map(|l| l.strip_prefix("0::")).any(|p| p.split('/').any(|c| c.starts_with(&prefix) && c.ends_with(".scope")))
}

#[derive(Debug, Default)]
pub struct StepOutcome {
    pub exit: Option<i32>,
    pub timed_out: bool,
    pub duration_ms: u64,
    pub diagnostics: Vec<Diagnostic>,
    pub diagnostics_dropped: usize,
    pub lockfile_stale: bool,
    pub tail: Vec<String>,
    pub tests: Option<Tests>,
    pub spawn_error: Option<String>,
    /// A failed fmt step: the files `cargo fmt --check` named, in order.
    pub fmt_files: Vec<String>,
    /// A failed deny step: the checks cargo-deny failed, with each one's first error line.
    pub deny_checks: Vec<(String, String)>,
    /// The step, or a compiler or test it ran, was killed with SIGKILL and not by our own timeout:
    /// what we know of why (a lease's memory size), so the summary says "killed, most likely for
    /// memory" instead of "failed with exit code 137" or "0 errors".
    pub killed: Option<String>,
}

impl StepOutcome {
    pub fn passed(&self) -> bool {
        self.spawn_error.is_none() && !self.timed_out && self.exit == Some(0)
    }
}

/// The program and arguments for a step.
pub fn command_line(step: &Step, ctx: &StepContext<'_>) -> Vec<String> {
    let mut v: Vec<String> = match &step.kind {
        StepKind::Cargo(sub) => vec!["cargo".into(), sub.clone(), "--locked".into(), "--message-format=json".into()],
        StepKind::Fmt => vec!["cargo".into(), "fmt".into(), "--all".into(), "--check".into()],
        StepKind::Deny => match ctx.tools {
            Some(t) => vec![t.deny.display().to_string(), "--offline".into(), "--locked".into(), "check".into()],
            None => vec!["cargo".into(), "deny".into(), "--locked".into(), "check".into()],
        },
        StepKind::Test(_) => [
            match ctx.tools {
                Some(t) => vec![t.nextest.display().to_string(), "nextest".into()],
                None => vec!["cargo".into(), "nextest".into()],
            },
            vec![
                "run".into(),
                "--locked".into(),
                "--tool-config-file".into(),
                format!("gshank:{}", ctx.run_dir.join("nextest.toml").display()),
                "--profile".into(),
                NEXTEST_PROFILE.into(),
                "--cargo-message-format".into(),
                "json".into(),
                "--no-tests=warn".into(),
            ],
        ]
        .concat(),
        StepKind::Run(cmd) => vec!["sh".into(), "-c".into(), cmd.clone()],
    };
    v.extend(step.args.iter().cloned());
    v
}

/// The command as a person would type it (for logs and summaries).
pub fn display_command(argv: &[String]) -> String {
    argv.iter()
        .map(|a| if a.is_empty() || a.chars().any(|c| c.is_whitespace() || "\"'$`\\|&;<>()*?[]{}".contains(c)) { format!("'{}'", a.replace('\'', "'\\''")) } else { a.clone() })
        .collect::<Vec<_>>()
        .join(" ")
}

struct Collector {
    log: std::fs::File,
    tail: VecDeque<String>,
    diagnostics: Vec<Diagnostic>,
    dropped: usize,
    lockfile_stale: bool,
    /// When the lease program said it admitted a leased step: its own time starts there.
    admitted_at: Option<Instant>,
    /// The line that says so (`<name>: admitted`), for a leased step.
    admitted_line: Option<String>,
}

impl Collector {
    fn line(&mut self, line: &str) {
        let _ = writeln!(self.log, "{line}");
        if self.tail.len() == MAX_TAIL_LINES {
            self.tail.pop_front();
        }
        self.tail.push_back(line.to_string());
    }

    fn diagnostic(&mut self, d: Diagnostic) {
        // Keep errors ahead of warnings when the list is full.
        if self.diagnostics.len() < MAX_DIAGNOSTICS {
            self.diagnostics.push(d);
        } else if d.level == "error"
            && let Some(i) = self.diagnostics.iter().rposition(|x| x.level != "error")
        {
            self.diagnostics.remove(i);
            self.diagnostics.push(d);
            self.dropped += 1;
        } else {
            self.dropped += 1;
        }
    }
}

/// Run one step to completion (or timeout). Never returns an error for the step
/// failing; only for Greenshank being unable to set it up.
/// The cargo jobs a build or test step runs with: at most eight, as every pool build runs (house
/// rule), leased or not. At the build host's 16, a cold bundled-DuckDB compile passed a 12G
/// lease, and an unleased check linked 14 test binaries at 2G each (shop, 23 Nov). A lower
/// value in gshank.toml's `env` is kept.
fn capped_jobs(set: Option<&String>) -> String {
    set.and_then(|j| j.parse::<u32>().ok()).filter(|j| (1..8).contains(j)).unwrap_or(8).to_string()
}

pub fn run_step(n: usize, step: &Step, ctx: &StepContext<'_>, log_path: &Path) -> Result<StepOutcome> {
    let mut capped = step.clone();
    if matches!(step.kind, StepKind::Cargo(_) | StepKind::Test(_)) {
        capped.env.insert("CARGO_BUILD_JOBS".into(), capped_jobs(step.env.get("CARGO_BUILD_JOBS")));
    }
    let step = &capped;
    // Only the build and test steps take the lease: fetch, fmt and deny are light.
    let lease = ctx.lease.filter(|_| matches!(step.kind, StepKind::Cargo(_) | StepKind::Test(_)) && ctx.sandbox.is_none());
    let argv = match lease {
        Some(l) => [l.prefix(), command_line(step, ctx)].concat(),
        None => command_line(step, ctx),
    };
    let mut log = std::fs::File::create(log_path).with_context(|| format!("cannot create {}", log_path.display()))?;
    writeln!(log, "$ {}", display_command(&argv))?;

    let is_cargo_json = matches!(step.kind, StepKind::Cargo(_) | StepKind::Test(_));
    let is_test = matches!(step.kind, StepKind::Test(_));

    // nextest: Greenshank's profile and a fresh JUnit file. (The project lock, held by
    // run_local for the whole run, keeps other checks of this project out of the target dir.)
    if is_test {
        // A sandboxed run's nextest.toml was made new with the run's folders.
        if ctx.sandbox.is_none() {
            std::fs::write(ctx.run_dir.join("nextest.toml"), NEXTEST_TOOL_CONFIG)?;
        }
        // The previous step's report is removed without following a link it may have left.
        for (base, rel) in junit_places(ctx.worktree, ctx.target_dir) {
            if let Ok(dir) = gshank_core::fsutil::open_base_dir(base) {
                let _ = gshank_core::fsutil::remove_beneath(&dir, &rel);
            }
        }
    }

    let collector = Arc::new(Mutex::new(Collector {
        log,
        tail: VecDeque::new(),
        diagnostics: vec![],
        dropped: 0,
        lockfile_stale: false,
        admitted_at: None,
        admitted_line: lease.map(|l| format!("{}: admitted", l.name)),
    }));

    let mut cmd = Command::new(&argv[0]);
    cmd.args(&argv[1..]).current_dir(ctx.worktree).env_clear();
    // Steps get a small, known environment: no agent sockets, session bus, runtime dir or
    // tokens from whoever started the check. gshank.toml's `env` is added on top.
    for var in STEP_ENV_ALLOWLIST {
        if let Some(v) = std::env::var_os(var) {
            cmd.env(var, v);
        }
    }
    cmd.env("CARGO_TARGET_DIR", ctx.target_dir)
        .env("CARGO_TERM_COLOR", "never")
        // No incremental build in a check; gshank.toml's env may still turn it on.
        .env("CARGO_INCREMENTAL", "0")
        .env("NEXTEST_HIDE_PROGRESS_BAR", "1")
        .env("GSHANK_STEP", n.to_string())
        .envs(&step.env)
        .envs(if lease.is_some() { Lease::manager_env().to_vec() } else { vec![] })
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);

    let started = Instant::now();
    // A sandboxed step's own process group is led by its pid 1 inside the sandbox; a plain
    // step leads its own.
    let spawned = match ctx.sandbox {
        Some(sb) => sb.start_step(n, step, &argv).map(|s| {
            let group = s.inner;
            (s.child, group)
        }),
        None => cmd.spawn().map(|c| {
            let group = c.id();
            (c, group)
        }),
    };
    let (mut child, group) = match spawned {
        Ok(c) => c,
        Err(e) => {
            let msg = match lease {
                Some(l) => format!("could not start the lease program ({}): {e}; ask the machine's admin. The step did not run without a lease", l.program.display()),
                None => format!("could not start {}: {e}", argv[0]),
            };
            collector.lock().expect("collector lock poisoned only if a holder panicked").line(&msg);
            let c = collector.lock().expect("collector lock poisoned only if a holder panicked");
            return Ok(StepOutcome { spawn_error: Some(msg), tail: c.tail.iter().cloned().collect(), duration_ms: started.elapsed().as_millis() as u64, ..StepOutcome::default() });
        }
    };

    let out = child.stdout.take().expect("stdout was set to piped at spawn");
    let err = child.stderr.take().expect("stderr was set to piped at spawn");
    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
    let (c1, tx1) = (collector.clone(), done_tx.clone());
    std::thread::spawn(move || {
        read_stream(out, &c1, is_cargo_json, false);
        let _ = tx1.send(());
    });
    let (c2, tx2) = (collector.clone(), done_tx);
    std::thread::spawn(move || {
        read_stream(err, &c2, false, true);
        let _ = tx2.send(());
    });

    // A leased step's `timeout` is its own run time, from when the lease program admits it; until
    // then the queue's wait (at most max_wait) comes on top, so a full pool never reads as a
    // step that timed out.
    let timeout = Duration::from_secs(step.timeout_s);
    let deadline = || match (lease, collector.lock().expect("collector lock poisoned only if a holder panicked").admitted_at) {
        (Some(_), Some(at)) => at + timeout,
        (Some(l), None) => started + l.wait() + timeout,
        (None, _) => started + timeout,
    };
    let (exit, timed_out) = wait_with_deadline(&mut child, group, deadline)?;
    // The step's main process is done. Anything it left behind in its group (a server, a
    // `cmd &`) would hold the output pipes open forever: stop it, then stop anything that
    // escaped the group but is still in this run's cgroup.
    kill_group(group, "KILL");
    kill_group(child.id(), "KILL");
    kill_cgroup_strays();
    // Give the readers a moment to drain; a process outside our reach may still hold a pipe.
    let drain_until = Instant::now() + Duration::from_secs(5);
    for _ in 0..2 {
        let left = drain_until.saturating_duration_since(Instant::now());
        if done_rx.recv_timeout(left).is_err() {
            collector.lock().expect("collector lock poisoned only if a holder panicked").line("gshank: output still open after the step ended; stopped reading it");
            break;
        }
    }
    let duration_ms = started.elapsed().as_millis() as u64;

    let tests = if is_test {
        match junit_report(ctx.worktree, ctx.target_dir) {
            Some(bytes) => match parse_junit(&String::from_utf8_lossy(&bytes)) {
                Ok(r) => Some(r.tests),
                Err(e) => {
                    collector.lock().expect("collector lock poisoned only if a holder panicked").line(&format!("gshank: could not read nextest's JUnit report: {e}"));
                    None
                }
            },
            None => None, // build failed before tests ran
        }
    } else {
        None
    };

    let mut c = collector.lock().expect("collector lock poisoned only if a holder panicked");
    let admitted = c.admitted_at.is_some();
    if timed_out && (lease.is_none() || admitted) {
        let msg = format!("gshank: step timed out after {} s and was stopped", step.timeout_s);
        c.line(&msg);
    }
    let _ = c.log.flush();
    // A step the lease program never admitted (no "admitted" line) and that ended on one of its own
    // codes didn't run: say so, rather than let it read as a failed build or test.
    let pool = match (lease, exit, timed_out) {
        (Some(_), _, true) if !admitted => Some(format!(
            "the lease pool ({}) never admitted it in {} s; nothing in the code failed: push again later",
            lease.map_or("", |l| l.name.as_str()),
            started.elapsed().as_secs()
        )),
        (Some(l), Some(code), false) if !admitted => l.refused(code),
        _ => None,
    };
    if let Some(m) = &pool {
        c.line(&format!("gshank: {m}"));
    }
    let killed = sigkilled(exit, timed_out, pool.is_some(), &c.tail).then(|| match lease {
        Some(l) => format!("it ran in a {} memory lease ({}), and SIGKILL is what the kernel sends when a cgroup runs out of memory", l.mem, l.name),
        None => "SIGKILL is what the kernel sends when memory runs out".to_string(),
    });
    if let Some(k) = &killed {
        c.line(&format!("gshank: the step was killed (SIGKILL), most likely for memory: {k}"));
    }
    let (fmt_files, deny_checks) = match &step.kind {
        // cargo fmt names files by absolute path; the worktree is gone once the run ends.
        StepKind::Fmt => (
            fmt_files(&std::fs::read_to_string(log_path).unwrap_or_default())
                .into_iter()
                .map(|f| Path::new(&f).strip_prefix(ctx.worktree).map(|p| p.display().to_string()).unwrap_or(f))
                .collect(),
            vec![],
        ),
        StepKind::Deny => (vec![], deny_checks(&std::fs::read_to_string(log_path).unwrap_or_default())),
        _ => (vec![], vec![]),
    };
    Ok(StepOutcome {
        exit,
        timed_out,
        duration_ms,
        diagnostics: std::mem::take(&mut c.diagnostics),
        diagnostics_dropped: c.dropped,
        lockfile_stale: c.lockfile_stale,
        tail: c.tail.iter().cloned().collect(),
        tests,
        spawn_error: pool,
        killed,
        fmt_files,
        deny_checks,
    })
}

/// The files a `cargo fmt --check` run found unformatted, in order, once each: the
/// `Diff in <path>:line:` lines, with the line and column off.
pub fn fmt_files(out: &str) -> Vec<String> {
    let mut files: Vec<String> = vec![];
    for line in out.lines() {
        // `Diff in <path>:<line>:` (or `:<line>:<col>:`); a path may hold colons of its own.
        let Some(mut path) = line.strip_prefix("Diff in ").map(|p| p.trim_end().trim_end_matches(':')) else {
            continue;
        };
        let mut numbers = 0;
        while numbers < 2
            && let Some((head, n)) = path.rsplit_once(':')
            && !n.is_empty()
            && n.bytes().all(|b| b.is_ascii_digit())
        {
            path = head;
            numbers += 1;
        }
        if numbers == 0 {
            continue;
        }
        let path = path.trim();
        if !path.is_empty() && !files.iter().any(|f| f == path) {
            files.push(path.to_string());
        }
    }
    files
}

/// The checks a `cargo deny check` run failed, in deny's order, each with its first
/// `error[...]` line. Which checks failed comes from deny's last line
/// (`bans FAILED, licenses FAILED, sources ok`); the error lines are matched by their code.
pub fn deny_checks(out: &str) -> Vec<(String, String)> {
    let Some(verdict) = out.lines().rev().find(|l| l.contains(" FAILED") || l.ends_with(" ok")) else { return vec![] };
    verdict
        .split(", ")
        .filter_map(|part| part.trim().rsplit_once(' ').filter(|(_, st)| *st == "FAILED").map(|(name, _)| name.to_string()))
        .map(|check| {
            let first = out.lines().find_map(|l| l.strip_prefix("error[")?.split_once("]: ").filter(|(code, _)| deny_check_of(code) == check).map(|(_, msg)| msg.to_string()));
            (check, first.unwrap_or_default())
        })
        .collect()
}

/// The check a cargo-deny error code belongs to.
fn deny_check_of(code: &str) -> &'static str {
    match code {
        "vulnerability" | "unmaintained" | "unsound" | "notice" | "yanked" | "advisory-not-detected" => "advisories",
        "rejected" | "unlicensed" | "license-not-encountered" | "license-exception-not-encountered" => "licenses",
        c if c.starts_with("source") || c.contains("registry") || c.contains("git") => "sources",
        _ => "bans",
    }
}

fn read_stream<R: Read>(r: R, c: &Mutex<Collector>, cargo_json: bool, stderr: bool) {
    let reader = BufReader::new(r);
    for line in reader.split(b'\n') {
        let Ok(bytes) = line else { break };
        let line = String::from_utf8_lossy(&bytes);
        let line = line.trim_end_matches('\r');
        let mut c = c.lock().expect("collector lock poisoned only if a holder panicked");
        if stderr && c.admitted_at.is_none() && c.admitted_line.as_deref().is_some_and(|a| line.starts_with(a)) {
            c.admitted_at = Some(Instant::now());
        }
        if stderr && line.starts_with("error:") && is_lockfile_stale(line) {
            c.lockfile_stale = true;
        }
        if cargo_json && line.starts_with('{') {
            match parse_cargo_line(line) {
                CargoLine::Message { diagnostic, rendered } => {
                    for l in rendered.as_deref().unwrap_or(&diagnostic.message).trim_end().lines() {
                        c.line(l);
                    }
                    c.diagnostic(diagnostic);
                }
                // Artifacts, build-script output and the final status are noise in a log.
                CargoLine::Finished { .. } | CargoLine::Other => {}
            }
        } else {
            c.line(line);
        }
    }
}

/// Wait for the step; at the deadline `TERM` its group (`group`: the step's own, or a
/// sandbox's pid 1, whose `KILL` ends the whole sandbox), then `KILL` after the grace.
fn wait_with_deadline(child: &mut Child, group: u32, deadline: impl Fn() -> Instant) -> Result<(Option<i32>, bool)> {
    loop {
        if let Some(st) = child.try_wait()? {
            return Ok((st.code().or_else(|| signal_code(&st)), false));
        }
        if Instant::now() >= deadline() {
            kill_group(group, "TERM");
            // Longer than nextest's own grace period, so it can stop its tests itself.
            let grace = Instant::now() + Duration::from_secs(15);
            loop {
                if let Some(st) = child.try_wait()? {
                    return Ok((st.code().or_else(|| signal_code(&st)), true));
                }
                if Instant::now() >= grace {
                    kill_group(group, "KILL");
                    kill_group(child.id(), "KILL");
                    let st = child.wait()?;
                    return Ok((st.code().or_else(|| signal_code(&st)), true));
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn signal_code(st: &std::process::ExitStatus) -> Option<i32> {
    use std::os::unix::process::ExitStatusExt;
    st.signal().map(|s| 128 + s)
}

/// Signal the whole process group (cargo, rustc, test binaries), not just the leader.
fn kill_group(pgid: u32, sig: &str) {
    let _ = Command::new("kill").arg(format!("-{sig}")).arg("--").arg(format!("-{pgid}")).stdout(Stdio::null()).stderr(Stdio::null()).status();
}

/// Variables a step may inherit. Everything else is dropped.
pub const STEP_ENV_ALLOWLIST: &[&str] = &["PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "TMPDIR", "CARGO_HOME", "RUSTUP_HOME", "RUSTUP_TOOLCHAIN"];

/// When running in this run's own unit (the normal case), kill every process left in the
/// unit's cgroup except this one: that catches processes that left the step's group
/// (`setsid`, nextest's per-test groups). Anywhere else this does nothing.
///
/// Only when `GSHANK_UNIT` (set by `start_detached`) names a `gshank-check-…` unit **and**
/// this process's cgroup is exactly that unit. `INVOCATION_ID` alone is not enough: a shell
/// under `machinectl shell` inherits it, and its cgroup is the whole login session (on
/// 15 Oct a `cargo test` in a herdr pane killed herdr and every session in it, twice).
fn kill_cgroup_strays() {
    let Some(path) = own_check_cgroup(std::env::var("GSHANK_UNIT").ok().as_deref(), &std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default()) else { return };
    let procs = format!("/sys/fs/cgroup{path}/cgroup.procs");
    let Ok(list) = std::fs::read_to_string(&procs) else { return };
    let me = std::process::id().to_string();
    let others: Vec<&str> = list.lines().map(str::trim).filter(|p| !p.is_empty() && *p != me).collect();
    if others.is_empty() {
        return;
    }
    let _ = Command::new("kill").arg("-KILL").arg("--").args(&others).stdout(Stdio::null()).stderr(Stdio::null()).status();
}

/// The cgroup path to clear, only if `unit` is a check unit's name and `cgroup` (the text
/// of `/proc/self/cgroup`) puts this process exactly in it.
fn own_check_cgroup(unit: Option<&str>, cgroup: &str) -> Option<String> {
    let unit = unit?;
    let id = unit.strip_prefix("gshank-check-")?;
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return None;
    }
    let path = cgroup.lines().find_map(|l| l.strip_prefix("0::"))?.trim();
    (path.rsplit('/').next() == Some(&format!("{unit}.service"))).then(|| path.to_string())
}

/// For tests and doctor: is `cargo nextest` installed?
pub fn nextest_version() -> Option<String> {
    let out = Command::new("cargo").args(["nextest", "--version"]).output().ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8_lossy(&out.stdout).lines().next().and_then(|l| l.split_whitespace().nth(1)).map(str::to_string)
}

#[allow(dead_code)]
fn _assert_paths(_: PathBuf) {}

#[cfg(test)]
mod tests {
    #[test]
    fn a_sigkill_we_didnt_send_reads_as_memory_but_our_timeout_and_the_pool_dont() {
        let none = std::collections::VecDeque::new();
        let cargo: std::collections::VecDeque<String> =
            ["error: could not compile `x` (lib)", "Caused by: process didn't exit successfully: `rustc …` (signal: 9, SIGKILL: kill)"].map(String::from).into();
        assert!(sigkilled(Some(137), false, false, &none));
        assert!(sigkilled(None, false, false, &none));
        assert!(sigkilled(Some(101), false, false, &cargo));
        let nextest: std::collections::VecDeque<String> = ["        SIGKILL [   0.024s] (1/1) k dies", "(test aborted with signal 9: SIGKILL)"].map(String::from).into();
        assert!(sigkilled(Some(100), false, false, &nextest), "nextest's own words");
        assert!(!sigkilled(Some(101), false, false, &none));
        assert!(!sigkilled(None, true, false, &none), "our own timeout");
        assert!(!sigkilled(Some(137), false, true, &none), "the pool never admitted it");
        assert!(!sigkilled(Some(0), false, false, &cargo));
    }

    #[test]
    fn a_junit_report_that_is_a_link_is_not_read() {
        let t = tempfile::tempdir().unwrap();
        let outside = t.path().join("outside.xml");
        std::fs::write(&outside, b"<testsuites></testsuites>").unwrap();
        let wt = t.path().join("wt");
        let wt_report = wt.join("target/nextest/tool:gshank/junit.xml");
        std::fs::create_dir_all(wt_report.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&outside, &wt_report).unwrap();
        let td = t.path().join("td");
        std::fs::create_dir_all(&td).unwrap();
        assert!(junit_report(&wt, &td).is_none(), "a symlinked report is not read");
        assert!(outside.exists(), "the target of the link is untouched");
        // a real report in the shared target dir is found
        let td_report = td.join("nextest/tool:gshank/junit.xml");
        std::fs::create_dir_all(td_report.parent().unwrap()).unwrap();
        std::fs::write(&td_report, b"<testsuites></testsuites>").unwrap();
        assert!(junit_report(&wt, &td).is_some());
    }

    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn strays_are_killed_only_inside_the_runs_own_unit() {
        let session = "0::/user.slice/user-1001.slice/session-308.scope\n";
        let unit = "0::/user.slice/user-1001.slice/user@1001.service/app.slice/gshank-check-c-1-a.service\n";
        // A pane's shell (INVOCATION_ID set, cgroup = the login session): never.
        assert_eq!(own_check_cgroup(None, session), None);
        assert_eq!(own_check_cgroup(Some("gshank-check-c-1-a"), session), None);
        // Another unit, or a name that isn't a check's: never.
        assert_eq!(own_check_cgroup(Some("gshank-check-c-2-b"), unit), None);
        assert_eq!(own_check_cgroup(Some("herdr"), "0::/x/herdr.service\n"), None);
        assert_eq!(own_check_cgroup(Some("gshank-check-../x"), unit), None);
        // Its own unit: yes.
        assert_eq!(own_check_cgroup(Some("gshank-check-c-1-a"), unit).as_deref(), Some("/user.slice/user-1001.slice/user@1001.service/app.slice/gshank-check-c-1-a.service"));
    }

    fn run_step_in(kind: StepKind, timeout_s: u64) -> (StepOutcome, String) {
        let d = tempfile::tempdir().unwrap();
        let ctx = StepContext { worktree: d.path(), target_dir: &d.path().join("target"), run_dir: d.path(), tools: None, sandbox: None, lease: None };
        let step = Step { kind, args: vec![], timeout_s, env: BTreeMap::new() };
        let log = d.path().join("1.log");
        let o = run_step(1, &step, &ctx, &log).unwrap();
        let text = std::fs::read_to_string(&log).unwrap();
        (o, text)
    }

    /// A build step run under a fake lease program (`memlease`) that does `body` (sh) instead of the step.
    fn leased_step(kind: StepKind, body: &str, timeout_s: u64) -> (StepOutcome, String) {
        // A 1 s step gets a 1 s queue too, so its timeout comes within the test.
        let max_wait = if timeout_s == 1 { "1s" } else { "1800s" };
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let fake = d.path().join("memlease");
        std::fs::write(&fake, format!("#!/bin/sh\necho \"$*\" > {0}/argv\necho \"$XDG_RUNTIME_DIR\" > {0}/rundir\n{body}\n", d.path().display())).unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        let lease = Lease { program: fake, name: "memlease".into(), class: "build".into(), mem: "12G".into(), key: "greenshank/check".into(), max_wait: max_wait.into() };
        let ctx = StepContext { worktree: d.path(), target_dir: &d.path().join("target"), run_dir: d.path(), tools: None, sandbox: None, lease: Some(&lease) };
        let step = Step { kind, args: vec![], timeout_s, env: BTreeMap::new() };
        let o = run_step(1, &step, &ctx, &d.path().join("1.log")).unwrap();
        let rundir = std::fs::read_to_string(d.path().join("rundir")).unwrap_or_default();
        assert!(rundir.is_empty() || rundir.starts_with('/'), "the lease program is given the user manager's folder: {rundir:?}");
        (o, std::fs::read_to_string(d.path().join("argv")).unwrap_or_default())
    }

    #[test]
    fn build_and_test_steps_wait_for_a_lease_and_a_full_pool_is_not_a_failed_build() {
        // A full pool: the lease program gives up after max_wait (79) without admitting the step.
        let (o, argv) = leased_step(StepKind::Cargo("build".into()), "echo 'memlease: queued, place 1' >&2; exit 79", 10);
        assert_eq!(
            argv.trim(),
            "run --class build --mem 12G --key greenshank/check --max-wait 1800s -- /usr/bin/env -u XDG_RUNTIME_DIR -u DBUS_SESSION_BUS_ADDRESS -u INVOCATION_ID cargo build --locked --message-format=json"
        );
        assert!(o.spawn_error.as_deref().is_some_and(|e| e.contains("no room for 1800s") && e.contains("push again")), "{o:?}");
        assert!(!o.passed());
        // An unlisted user (76) and a coordinator that's down (75) are named too.
        let (o, _) = leased_step(StepKind::Test("nextest".into()), "exit 76", 10);
        assert!(o.spawn_error.as_deref().is_some_and(|e| e.contains("memlease refused the lease") && e.contains("machine's admin")), "{o:?}");
        let (o, _) = leased_step(StepKind::Cargo("clippy".into()), "exit 75", 10);
        assert!(o.spawn_error.as_deref().is_some_and(|e| e.contains("isn't answering")), "{o:?}");
        // Admitted, the exit is the step's own, whatever its number.
        let (o, _) = leased_step(StepKind::Cargo("build".into()), "echo 'memlease: admitted memlease-1.scope (12.0G)' >&2; exit 79", 10);
        assert_eq!((o.spawn_error.as_deref(), o.exit), (None, Some(79)));
        let (o, _) = leased_step(StepKind::Cargo("build".into()), "echo 'memlease: admitted x' >&2; exit 0", 10);
        assert!(o.passed(), "{o:?}");
        // The step's timeout still stops a leased step and what it started.
        let t0 = Instant::now();
        let (o, _) = leased_step(StepKind::Cargo("build".into()), "echo 'memlease: admitted x' >&2; sleep 30 & sleep 30", 1);
        assert!(o.timed_out && o.spawn_error.is_none() && t0.elapsed() < Duration::from_secs(15), "{o:?}");
    }

    #[test]
    fn time_in_the_queue_is_not_the_steps_and_a_step_never_admitted_is_not_a_timeout() {
        // max_wait comes on top of the step's own timeout.
        let l = |w: &str| Lease { program: "s".into(), name: "s".into(), class: "build".into(), mem: "1G".into(), key: "k".into(), max_wait: w.into() };
        assert_eq!((l("1800s").wait(), l("500ms").wait()), (Duration::from_secs(1800), Duration::from_millis(500)));
        // Queued past timeout + max_wait without being admitted: the pool, not a timeout of the build.
        let d = tempfile::tempdir().unwrap();
        let fake = d.path().join("memlease");
        std::fs::write(&fake, "#!/bin/sh\necho 'memlease: queued, place 1' >&2\nsleep 30\n").unwrap();
        std::fs::set_permissions(&fake, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        let lease = Lease { program: fake, max_wait: "1s".into(), ..l("1s") };
        let ctx = StepContext { worktree: d.path(), target_dir: &d.path().join("target"), run_dir: d.path(), tools: None, sandbox: None, lease: Some(&lease) };
        let step = Step { kind: StepKind::Cargo("build".into()), args: vec![], timeout_s: 1, env: BTreeMap::new() };
        let t0 = Instant::now();
        let o = run_step(1, &step, &ctx, &d.path().join("1.log")).unwrap();
        assert!(t0.elapsed() >= Duration::from_secs(2), "the wait came on top of the timeout");
        assert!(o.timed_out && o.spawn_error.as_deref().is_some_and(|e| e.contains("never admitted") && e.contains("push again")), "{o:?}");
    }

    #[test]
    fn light_steps_take_no_lease() {
        // The fake would fail any step it wrapped; a `run` step never reaches it.
        let (o, argv) = leased_step(StepKind::Run("true".into()), "exit 79", 10);
        assert!(o.passed() && argv.is_empty(), "{o:?} {argv}");
    }

    #[test]
    fn a_process_already_in_a_lease_scope_is_seen_as_leased() {
        let m = "memlease";
        assert!(leased_cgroup("0::/user.slice/user-1007.slice/user@1007.service/app.slice/memlease-c1913106.scope\n", m));
        assert!(!leased_cgroup("0::/user.slice/user-1007.slice/user@1007.service/app.slice/memlease-c1913106.scope\n", "other"), "another program's scope");
        assert!(!leased_cgroup("0::/user.slice/user-1007.slice/user@1007.service/app.slice/gshank-check-c-1-a.service\n", m));
        assert!(!leased_cgroup("0::/user.slice/user-1007.slice/session-3.scope\n", m));
        assert!(!leased_cgroup("1:name=memlease-x.scope:/\n", m), "only the unified hierarchy counts");
    }

    #[test]
    fn a_leased_build_step_sees_the_capped_jobs() {
        // The fake lease program runs in the worktree; it appends what the step would see.
        let (_, seen) = leased_step(StepKind::Cargo("build".into()), "echo \"jobs=$CARGO_BUILD_JOBS\" >> argv", 30);
        assert!(seen.contains("jobs=8"), "{seen}");
    }

    #[test]
    fn a_build_step_gets_at_most_eight_cargo_jobs_and_keeps_a_lower_one() {
        for (set, want) in [(None, "8"), (Some("2"), "2"), (Some("16"), "8"), (Some("0"), "8"), (Some("x"), "8")] {
            let set = set.map(String::from);
            assert_eq!(capped_jobs(set.as_ref()), want, "{set:?}");
        }
    }

    #[test]
    fn run_step_passes_and_logs() {
        let (o, log) = run_step_in(StepKind::Run("echo hello; echo oops >&2".into()), 10);
        assert!(o.passed());
        assert!(log.contains("hello") && log.contains("oops"), "{log}");
        assert_eq!(o.tail.len(), 2);
    }

    #[test]
    fn run_step_failure_exit_code() {
        let (o, _) = run_step_in(StepKind::Run("exit 3".into()), 10);
        assert!(!o.passed());
        assert_eq!(o.exit, Some(3));
    }

    #[test]
    fn timeout_kills_the_whole_group() {
        let t0 = Instant::now();
        let (o, log) = run_step_in(StepKind::Run("sleep 30 & sleep 30; echo $((6*7))".into()), 1);
        assert!(o.timed_out);
        assert!(t0.elapsed() < Duration::from_secs(10), "took {:?}", t0.elapsed());
        assert!(log.contains("timed out"));
        assert!(!log.contains("42"), "the step after the sleep never ran");
    }

    #[test]
    fn steps_do_not_see_the_ssh_agent() {
        // SAFETY: tests in this binary that read SSH_AUTH_SOCK only look at the child.
        unsafe { std::env::set_var("SSH_AUTH_SOCK", "/tmp/should-not-leak") };
        let (o, log) = run_step_in(StepKind::Run("echo sock=${SSH_AUTH_SOCK:-unset}".into()), 10);
        assert!(o.passed());
        assert!(log.contains("sock=unset"), "{log}");
    }

    #[test]
    fn a_background_process_does_not_keep_the_step_running() {
        let t0 = Instant::now();
        let (o, _) = run_step_in(StepKind::Run("(sleep 25 &); echo started".into()), 3);
        assert!(o.passed());
        assert!(t0.elapsed() < Duration::from_secs(10), "took {:?}", t0.elapsed());
    }

    #[test]
    fn steps_get_a_cleared_environment() {
        // SAFETY: only this test reads GSHANK_TEST_SECRET, and only in the child.
        unsafe { std::env::set_var("GSHANK_TEST_SECRET", "leak") };
        let (o, log) = run_step_in(StepKind::Run("echo secret=${GSHANK_TEST_SECRET:-none} dbus=${DBUS_SESSION_BUS_ADDRESS:-none}".into()), 10);
        assert!(o.passed());
        assert!(log.contains("secret=none") && log.contains("dbus=none"), "{log}");
    }

    #[test]
    fn display_command_quotes() {
        assert_eq!(display_command(&["sh".into(), "-c".into(), "echo hi".into()]), "sh -c 'echo hi'");
        assert_eq!(display_command(&["cargo".into(), "build".into()]), "cargo build");
    }

    #[test]
    fn fmt_and_deny_argv_is_exact() {
        let d = tempfile::tempdir().unwrap();
        let ctx = StepContext { worktree: d.path(), target_dir: d.path(), run_dir: d.path(), tools: None, sandbox: None, lease: None };
        let step = |k: StepKind| Step { kind: k, args: vec![], timeout_s: 60, env: BTreeMap::new() };
        assert_eq!(command_line(&step(StepKind::Fmt), &ctx), vec!["cargo", "fmt", "--all", "--check"]);
        assert_eq!(command_line(&step(StepKind::Deny), &ctx), vec!["cargo", "deny", "--locked", "check"]);
    }

    #[test]
    fn fmt_files_lists_the_diff_lines_once_each() {
        let out = "Diff in /x/src/a.rs:5:1:\n-fn a()\n+fn a() {}\nDiff in /x/src/b.rs:1:1:\n+// new\nDiff in /x/src/a.rs:9:1:\n-x\n+y\nDiff in :no path\n";
        assert_eq!(fmt_files(out), vec!["/x/src/a.rs", "/x/src/b.rs"]);
        assert!(fmt_files("no diffs here").is_empty());
    }

    #[test]
    fn fmt_parser_on_captured_sample() {
        let out = std::fs::read_to_string(format!("{}/tests/fixtures/cargo-fmt-check.txt", env!("CARGO_MANIFEST_DIR"))).unwrap();
        assert_eq!(fmt_files(&out), vec!["/repo/src/lib.rs", "/repo/src/main.rs"]);
    }

    #[test]
    fn deny_checks_names_each_failing_check_with_its_first_error() {
        // Captured from cargo-deny 0.20.2 (paths replaced with /repo).
        let out = std::fs::read_to_string(format!("{}/tests/fixtures/cargo-deny-check.txt", env!("CARGO_MANIFEST_DIR"))).unwrap();
        assert_eq!(
            deny_checks(&out),
            vec![("bans".into(), "crate 'anyhow = 1.0.104' is explicitly banned".into()), ("licenses".into(), "failed to satisfy license requirements".into())]
        );
        assert!(deny_checks("advisories ok, bans ok, licenses ok, sources ok\n").is_empty());
        assert!(deny_checks("no summary here").is_empty());
    }

    #[test]
    fn command_line_for_each_kind_with_and_without_tools() {
        let d = tempfile::tempdir().unwrap();
        let run_dir = d.path().join("run");
        std::fs::create_dir_all(&run_dir).unwrap();
        let tools = Tools { nextest: PathBuf::from("/opt/nextest"), deny: PathBuf::from("/opt/deny") };
        let target = d.path().join("t");
        let no_tools = StepContext { worktree: d.path(), target_dir: &target, run_dir: &run_dir, tools: None, sandbox: None, lease: None };
        let with_tools = StepContext { worktree: d.path(), target_dir: &target, run_dir: &run_dir, tools: Some(&tools), sandbox: None, lease: None };
        let step = |k: StepKind| Step { kind: k, args: vec![], timeout_s: 60, env: BTreeMap::new() };
        // Cargo: --locked and json added, tools never touch it.
        let c = step(StepKind::Cargo("clippy".into()));
        let plain = command_line(&c, &no_tools);
        assert_eq!(plain, vec!["cargo", "clippy", "--locked", "--message-format=json"]);
        assert_eq!(command_line(&c, &with_tools), plain, "tools do not touch cargo steps");
        // Fmt: no --locked, no json, tools never touch it.
        assert_eq!(command_line(&step(StepKind::Fmt), &with_tools), vec!["cargo", "fmt", "--all", "--check"]);
        // Run: sh -c, args appended after the command.
        assert_eq!(command_line(&step(StepKind::Run("echo hi".into())), &no_tools), vec!["sh", "-c", "echo hi"]);
        let mut r = step(StepKind::Run("echo".into()));
        r.args = vec!["x".into()];
        assert_eq!(command_line(&r, &no_tools), vec!["sh", "-c", "echo", "x"]);
        // Deny: cargo-deny without tools, the real binary with, and --offline only then.
        assert_eq!(command_line(&step(StepKind::Deny), &no_tools), vec!["cargo", "deny", "--locked", "check"]);
        assert_eq!(command_line(&step(StepKind::Deny), &with_tools), vec!["/opt/deny", "--offline", "--locked", "check"]);
        // Test: via cargo or by absolute path, always with Greenshank's profile and tool config.
        let cfg = format!("gshank:{}", run_dir.join("nextest.toml").display());
        let want = |first: String| {
            let rest = ["run", "--locked", "--tool-config-file", cfg.as_str(), "--profile", NEXTEST_PROFILE, "--cargo-message-format", "json", "--no-tests=warn"];
            let mut v = vec![first, "nextest".to_string()];
            v.extend(rest.iter().map(|x| (*x).to_string()));
            v
        };
        assert_eq!(command_line(&step(StepKind::Test("".into())), &no_tools), want("cargo".into()));
        assert_eq!(command_line(&step(StepKind::Test("".into())), &with_tools), want("/opt/nextest".into()));
    }

    #[test]
    fn display_command_quotes_every_special_character_and_the_empty_arg() {
        for c in [' ', '"', '$', '`', '\\', '|', '&', ';', '<', '>', '(', ')', '*', '?', '[', ']', '{', '}'] {
            let arg = format!("a{c}b");
            assert_eq!(display_command(std::slice::from_ref(&arg)), format!("'{}'", arg), "{arg:?}");
        }
        assert_eq!(display_command(&["it's".into()]), "'it'\\''s'", "a quote closes, escapes, reopens");
        assert_eq!(display_command(&["".into()]), "''", "an empty arg is quoted, not dropped");
        assert_eq!(display_command(&["plain".into(), "a b".into()]), "plain 'a b'", "only the odd args are quoted");
    }

    #[test]
    fn deny_checks_on_odd_input() {
        // A failing check with no error line: the name is kept, the message empty.
        assert_eq!(deny_checks("bans FAILED, licenses ok\n"), vec![("bans".into(), String::new())]);
        // Only the last verdict line counts, not an earlier one.
        let out = "advisories ok, bans FAILED, licenses ok, sources ok\nbans ok, licenses FAILED\n";
        assert_eq!(deny_checks(out), vec![("licenses".into(), String::new())]);
        // error[ lines with no message are skipped; a code no check owns counts as bans.
        let out = "error[source-replace-registry]\nerror[bogus]: a bans line\nbans FAILED, sources FAILED\n";
        assert_eq!(deny_checks(out), vec![("bans".into(), "a bans line".into()), ("sources".into(), String::new())]);
    }

    #[test]
    fn fmt_files_on_odd_input() {
        assert!(fmt_files("").is_empty());
        assert!(fmt_files("Diff in ").is_empty(), "no path at all");
        assert!(fmt_files("Diff in  :1:2:\n").is_empty(), "a blank path is skipped");
        assert_eq!(fmt_files("Diff in /a/b.rs:1:1:\nnoise\nDiff in /a/b.rs:9:9:\nDiff in /c.rs:2:2:\n"), vec!["/a/b.rs", "/c.rs"], "one entry per file, in order of first diff");
    }

    #[test]
    fn fmt_files_with_a_colon_in_the_path() {
        assert_eq!(fmt_files("Diff in /x/a:b.rs:5:1:\n"), vec!["/x/a:b.rs"]);
        assert_eq!(fmt_files("Diff in /x/a:b.rs:5:\n"), vec!["/x/a:b.rs"], "rustfmt's line-only form");
    }
}
