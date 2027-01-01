//! Release builds (design §4.1).
//!
//! **Who does what.** The server (`gshank`) never reads or writes inside a tree a build can
//! write to. The work is done by jobs, each run by a fixed template unit as one of two users:
//!
//! - `gshank-fetch@<tag>` as **gshank-fetch**, with network. It owns the repo mirrors and the
//!   dependency cache. It fetches (branches and tags only), checks the commit is reachable
//!   from one, exports that commit's tree, and vendors its dependencies. No repo code runs:
//!   git hooks, system and global git config, and cargo's rustc wrappers are all switched off.
//! - `gshank-build@<tag>` as **gshank-build**, with no network. It reads the exported source and
//!   vendored crates (owned by gshank-fetch, so it can't change them or the shared cache),
//!   builds into its own folder, and packages the release into the job folder.
//!
//! **One folder per operation** (docs/build-disk.md §3). A release build, a changes
//! read, a tag poll and an audit each get a tag, and the unit instance is the tag: its jobs see
//! only `builds/<tag>` (`work/`, shared by its two users, and `job/`, the current step), never
//! another operation's. Each step runs in a fresh `job/` ([`run_step`]); after its verdict the
//! server moves it to `steps/<tag>/<step>`, out of every job's reach.
//!
//! **Results.** A job's exit is appended by a root-run `ExecStopPost=+` to `results/<tag>`,
//! which neither build user can write, so a job can't fake its result: the Nth start of a tag
//! takes the Nth line. The server then takes the artifact from the package step's folder
//! (created by the server, never through a link), checks every entry, and works out the glibc
//! need itself.
//!
//! Tests use `Direct`, which runs the same jobs in-process as the current user, with the same
//! folders and the same counted verdicts.

use std::collections::BTreeMap;
use std::io::{Read, Seek};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config::MemoryLease;

/// O_NOFOLLOW on Linux.
const O_NOFOLLOW: i32 = 0o400000;
/// O_NONBLOCK on Linux: a FIFO planted where a file should be can't block a read.
const O_NONBLOCK: i32 = 0o4000;
/// The largest artifact accepted from a package job.
pub const MAX_ARTIFACT: u64 = 1 << 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Who {
    /// gshank-fetch, with network.
    Fetch,
    /// gshank-build, without.
    Build,
}

/// What a job does. Built-in actions instead of shell commands, so a job does exactly this.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    /// Run one program (no shell).
    Run { argv: Vec<String>, cwd: PathBuf },
    /// Run `argv` in `cwd` with the repo's cargo config out of the way: `cwd/.cargo`
    /// (the repo's, in the exported source) is moved to `aside` for the command's
    /// duration and restored when it finishes. A network-on fetch step must not be
    /// steered by the repo's config (proxies, source replacement, rustc wrappers —
    /// this covers every key it could set, since the command never sees the file at
    /// all); the no-network build and test steps still read it as before, so it is
    /// restored. The server's own config (its `CARGO_HOME`) and the command-line
    /// `--config` overrides keep working: they are not in `cwd/.cargo`.
    RunShielded { argv: Vec<String>, cwd: PathBuf, aside: PathBuf },
    /// `cargo metadata` as gshank-fetch, shielded from the repo's cargo config like
    /// `RunShielded`, with the stdout (the dependency graph as one JSON line) written
    /// to the job folder as `metadata.json` and stderr to the log. The server reads
    /// the graph back and checks each package's manifest path itself.
    Metadata { argv: Vec<String>, cwd: PathBuf, aside: PathBuf },
    /// Export `commit` from `mirror` into a fresh `dest/src`, readable by the build user,
    /// and write its `[release]` section to the job folder as `release.json`, so the server
    /// never reads inside the exported tree.
    Export { mirror: PathBuf, commit: String, dest: PathBuf },
    /// Package the release from `src` and `target` into `out` (a `.tar.zst`).
    /// `fetched`: downloaded files to add, as (file on disk, path in the release).
    /// `declared`: the release's declarations as JSON, shipped as `package::DECLARED`.
    /// `root`: the root files' repo-relative `src` paths, shipped in order at
    /// `package::root_path(n)`.
    /// `machine`: the ELF machine each binary must declare (wrong-architecture refusal);
    /// `max_glibc`: the newest glibc a binary may need (the cross target's), or none.
    Package {
        src: PathBuf,
        target: PathBuf,
        binaries: Vec<String>,
        include: Vec<String>,
        fetched: Vec<(PathBuf, String)>,
        declared: String,
        root: Vec<String>,
        machine: u16,
        max_glibc: Option<(u32, u32)>,
        out: PathBuf,
    },
    /// Remove everything this job's user owns anywhere in `path` (an operation's `work/`),
    /// never following a link; `path` itself is the server's and stays.
    Clean { path: PathBuf },
    /// `cargo deny` as the build user, offline: copy the advisory database (fetched by
    /// gshank-fetch into `db`) into this job's own CARGO_HOME, point crates.io at the vendored
    /// crates there, then run `argv`.
    /// `ignore`: the advisories the owner accepted for this project (`accepted_advisories`):
    /// the job writes the owner's policy with them added into its own CARGO_HOME and checks
    /// against that copy instead.
    Deny { argv: Vec<String>, cwd: PathBuf, vendor: PathBuf, db: PathBuf, ignore: Vec<String> },
    /// `cargo deny fetch db` as gshank-fetch, never pointed at the repo (cargo deny would read
    /// files from beside the manifest it is given): run from a stub manifest the job writes
    /// into its own CARGO_HOME. `argv` names that stub (`deny_stub`).
    FetchDb { argv: Vec<String> },
    /// What changes between the live commit (if any) and `to`: commits, the `deploy/`
    /// diff and dependency versions, written to the job folder as `changes.json`.
    Changes { mirror: PathBuf, from: Option<String>, to: String },
    /// As `Changes`, for a root step's script alone (`path`, checked with `script_path_ok`):
    /// the commits, and the diff of that one file from `from` (or from nothing) to `to`.
    ScriptDiff { mirror: PathBuf, from: Option<String>, to: String, path: String },
    /// A `git bundle` of `commit` and its history, written to the job folder as `bundle`, for
    /// a root step (docs/root-step.md): the host takes the commit's bytes from it, and git
    /// there hashes every object, so nothing in it needs trusting.
    Bundle { mirror: PathBuf, commit: String },
    /// Where `commit` sits on `main` (docs/cedar-signer-receiver.md §1b), written to the job
    /// folder as `lineage.json`: whether it is on main's first-parent chain, and if so its
    /// first-parent count (`main_gen`, the root commit being 1). A mirror without `main` has
    /// no commit on it.
    Lineage { mirror: PathBuf, commit: String },
    /// For each commit last deployed to an env of the project (`lasts`, sorted, each once:
    /// docs/cedar-signer-receiver.md §1b), what root's build line binds: written to the job
    /// folder as `bases.json` (per commit, whether the mirror knows it and whether it is an
    /// ancestor of `commit`) and, for each known one, `diff-<i>`, `notes-<i>` and `subjects-<i>`
    /// of `<last>..commit`. A file over [`BASE_FILE_MAX`], or past [`BASE_FILES_MAX`] in all,
    /// is left out: the line then says none for it.
    Bases { mirror: PathBuf, commit: String, lasts: Vec<String> },
    /// Download `url` to `dest` (a path the server chose, in the fetch folder outside the
    /// source tree), https only, the host checked against `hosts` before any connection and
    /// again on every redirect, at most `max_bytes`, and its sha256 checked while streaming
    /// (deploy-model §2 "Fetched"). With `signed`, also download the upstream
    /// checksums file and its detached signature, each capped separately: the job only
    /// downloads, the server verifies the signature (the key is the server's, never a key
    /// the repo can point at). It writes no other file — no `records.json` — and only ever
    /// runs after the build, so no repo code can steer a download. With `gunzip`, the
    /// download (checked against `sha256`) goes to `dest.gz`, and its unpacked bytes, capped
    /// at `max_bytes`, must have that sha256 before they are written to `dest`.
    Fetch {
        url: String,
        sha256: String,
        dest: PathBuf,
        max_bytes: u64,
        hosts: Vec<String>,
        signed: Option<SignedFetch>,
        #[serde(default)]
        gunzip: Option<String>,
    },
    /// Copy the checked downloads, `(file, path in the release)`, into `dir`, which must not
    /// exist yet (in the operation's `work/`, where the test step finds it), for the
    /// project's tests (`GSHANK_FETCH_DIR`), as the build user, after the artifact is
    /// staged: the tests may read them, and what they do to the copies can't reach a release.
    Place { files: Vec<(PathBuf, String)>, dir: PathBuf },
}

/// The two auxiliary downloads of a signed fetch entry: upstream's checksums file
/// and its detached signature. The server chose both destinations (beside the file itself,
/// in the fetch folder) and caps each at [`FETCH_AUX_MAX`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedFetch {
    pub checksums_url: String,
    pub sig_url: String,
    pub checksums_dest: PathBuf,
    pub sig_dest: PathBuf,
}

/// The largest auxiliary fetch (a checksums file or its signature), in bytes.
const FETCH_AUX_MAX: u64 = 1 << 20;

/// What an approval page shows about a release, worked out by gshank-fetch from the mirror.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Changes {
    /// (short id, subject), newest first; at most 200.
    pub commits: Vec<(String, String)>,
    pub commits_more: bool,
    /// `git diff` of everything the release ships besides binaries (`deploy/` and its
    /// `include` paths), at most 64 KB.
    pub deploy_diff: String,
    pub deploy_diff_truncated: bool,
    /// Every shipped file that changed: (path, lines added, lines removed). Complete even
    /// when the diff itself is shortened.
    pub deploy_files: Vec<(String, u64, u64)>,
    /// (crate, old version or "", new version or ""), from Cargo.lock; at most 500.
    pub dependencies: Vec<(String, String, String)>,
    pub dependencies_more: usize,
    /// Why dependency changes couldn't be worked out, if they couldn't.
    pub dependencies_unknown: Option<String>,
    /// The mirror's branches that contain the release's commit, as of its last fetch (at most
    /// 20, sorted); `None` from a build host that doesn't say (older than this field). An
    /// approval page marks a release whose commit isn't on `main`.
    #[serde(default)]
    pub branches: Option<Vec<String>>,
}

/// The most bytes kept from one git command; the rest is read and thrown away.
const MAX_GIT_OUTPUT: u64 = 4 << 20;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Job {
    pub who: Who,
    pub action: Action,
    pub env: BTreeMap<String, String>,
    pub timeout_s: u64,
}

/// The runner's verdict about a finished job. It comes from the runner itself — the
/// process's exit for `Direct`, the unit's result for systemd — never from the job's log:
/// the log is the job's, and the job is the repo's code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobResult {
    pub ok: bool,
    pub timed_out: bool,
    /// Fetched files this job produced (empty for every other action): what the approval
    /// page lists and the server compares with the previous release.
    pub records: Vec<gshank_core::FetchRecord>,
}

/// The job's own time limit was reached: `run_job`'s own error (see `Timeout`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timeout {
    pub secs: u64,
}

impl std::fmt::Display for Timeout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "timed out after {} s", self.secs)
    }
}

impl std::error::Error for Timeout {}

/// Runs a job and gives its verdict. Output goes to the job folder's `log`.
pub trait Runner: Send + Sync {
    /// Run `job` in `d.job(tag)` (made by [`run_step`]) as unit instance `tag`, and give the
    /// verdict, the Nth line of `results/<tag>` for the tag's Nth start.
    fn run(&self, d: &Dirs, tag: &str, job: &Job) -> Result<JobResult>;
    /// `run`, for a release build's compile or test step (docs/build-lease.md): with the
    /// memory lease on, its unit first waits for memory, and `say` tells the build's log.
    /// Without the lease, exactly `run`.
    fn run_heavy(&self, d: &Dirs, tag: &str, job: &Job, _say: &mut dyn FnMut(&str)) -> Result<JobResult> {
        self.run(d, tag, job)
    }
    /// Stop anything left running by an earlier server (called at start).
    fn stop_all(&self) {}
    /// Stop the job units whose tags match one of `ids` (systemd's glob, e.g. `[0-9]*` or
    /// `12-*`), both templates: the build host's clean-up of a release build.
    fn stop_jobs(&self, _ids: &[&str]) {}
    /// Both of `tag`'s units at rest (no process of theirs left), or why not: checked before a
    /// sweep moves the tag's `job/`, so no job outlives the folder its bind root was made from.
    fn tag_at_rest(&self, _tag: &str) -> Result<()> {
        Ok(())
    }
    /// Root's signer replaying a build from what root kept (crate::line): `Some` answers the
    /// step from root's copies instead of running it, and nothing is made in `builds/`.
    fn replay(&self, _d: &Dirs, _tag: &str, _step: &str, _job: &Job) -> Option<Result<JobResult>> {
        None
    }
    /// Whether this runner only replays (crate::line): then an operation's end cleans nothing
    /// and asks for no line.
    fn replays(&self) -> bool {
        false
    }
    /// A finished release build's line from root's signer (docs/cedar-signer-receiver.md
    /// §1b), asked for before the build's folders are cleaned: what to tell the build's log,
    /// if anything. No line never fails the build: the release then asks the approver.
    fn sign(&self, _d: &Dirs, _tag: &str, _req: &crate::line::LineRequest) -> Result<Option<Signed>> {
        Ok(None)
    }
}

/// Git must not read config or run hooks from anywhere but the command line.
fn git_env(env: &mut BTreeMap<String, String>) {
    env.insert("GIT_CONFIG_NOSYSTEM".into(), "1".into());
    env.insert("GIT_CONFIG_GLOBAL".into(), "/dev/null".into());
    env.insert("GIT_TERMINAL_PROMPT".into(), "0".into());
}

/// Whether git would reach `repo` over ssh: `ssh://…`, or scp-like `user@host:path`.
fn is_ssh_repo(repo: &str) -> bool {
    if let Some(rest) = repo.strip_prefix("ssh://").or_else(|| repo.strip_prefix("git+ssh://")).or_else(|| repo.strip_prefix("ssh+git://")) {
        return !rest.is_empty();
    }
    // scp-like: a colon before any slash, and no scheme.
    match (repo.find(':'), repo.find('/')) {
        (Some(c), slash) => !repo.contains("://") && slash.is_none_or(|s| c < s) && c > 0,
        _ => false,
    }
}

/// The `GIT_SSH_COMMAND` for fetching a project's repo, or none for a repo not
/// fetched over ssh. Only this project's own key, only pinned host keys, no config files, no
/// agent, never a prompt: a repo the server has no key for fails with ssh's own refusal.
pub fn git_ssh_command(d: &Dirs, project: &str, repo: &str) -> Result<Option<String>> {
    if !is_ssh_repo(repo) {
        return Ok(None);
    }
    // Project names are 1-64 of a-z 0-9 - _ (the API checks), but this is a path: check again.
    if project.is_empty() || project == "known_hosts" || !project.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_') {
        bail!("project name {project:?} can't name a key file");
    }
    let Some(dir) = &d.repo_keys else {
        bail!("{project} is fetched over ssh ({repo}), but server.toml has no [build] repo_keys folder for its deploy key: see the server install README, \"Private repos\"");
    };
    let (key, known) = (dir.join(project), dir.join("known_hosts"));
    Ok(Some(format!(
        "ssh -F none -o BatchMode=yes -o ConnectTimeout=30 -o ServerAliveInterval=15 -o ServerAliveCountMax=2 -o IdentitiesOnly=yes -o IdentityAgent=none -o StrictHostKeyChecking=yes -o UserKnownHostsFile={} -o GlobalKnownHostsFile=/dev/null -i {}",
        known.display(),
        key.display()
    )))
}

fn git(mirror: &Path) -> Vec<String> {
    vec![
        "git".into(),
        "-c".into(),
        "core.hooksPath=/dev/null".into(),
        "-c".into(),
        "protocol.allow=never".into(),
        "-c".into(),
        "protocol.https.allow=always".into(),
        "-c".into(),
        "protocol.ssh.allow=always".into(),
        "-c".into(),
        "protocol.file.allow=always".into(),
        "--git-dir".into(),
        mirror.display().to_string(),
    ]
}

// --- What the units run --------------------------------------------------------------

/// What the template units run (`gshank-server job <dir>`): the job in `<dir>/job.json`, with
/// a cleared environment, in its own process group, killed at its timeout. Its own errors go
/// to the job's log too. Returns the exit code.
/// The exit code `gshank-server job` uses for "this job hit its own time limit", and for
/// nothing else. Under systemd it is the only way the timeout verdict reaches the server.
pub const JOB_TIMEOUT_EXIT: i32 = 124;

/// The process exit code for a finished job: the command's own code, except that a command
/// can never claim [`JOB_TIMEOUT_EXIT`]; a [`Timeout`] gives exactly that; any other error is 1.
pub fn job_exit_code(r: &Result<i32>) -> i32 {
    match r {
        Ok(c) if (0..=255).contains(c) && *c != JOB_TIMEOUT_EXIT => *c,
        // A command claiming the timeout code (or a code that is not an exit code at all)
        // is a plain failure: a timeout is the runner's verdict, not a number a command may
        // choose.
        Ok(_) => 1,
        // The `Timeout` marker anywhere in the error's chain — never the message text.
        Err(e) if e.chain().any(|e| e.downcast_ref::<Timeout>().is_some()) => JOB_TIMEOUT_EXIT,
        Err(_) => 1,
    }
}

/// The verdict in a systemd job's result file, `"<EXIT_STATUS> <SERVICE_RESULT>"` (written by
/// root): `(ok, timed_out)`. Timed out if systemd says `timeout` or the job exited with
/// [`JOB_TIMEOUT_EXIT`]. Anything malformed is a plain failure.
pub fn unit_verdict(text: &str) -> (bool, bool) {
    let f: Vec<&str> = text.split_whitespace().collect();
    let [status, result] = f.as_slice() else { return (false, false) };
    // The status may be a signal name (such as `KILL`) when systemd killed the unit, so it
    // is compared as text and never parsed as a number.
    (*status == "0" && *result == "success", *result == "timeout" || *status == "124")
}

/// A stop (SIGTERM) under PrivatePIDs: PID 1 ignores signals it has no handler for, so without
/// this a command that caught the signal and exited 0 would make a stopped job read as passed.
/// Exiting PID 1 kills the rest of the namespace; the result reads "143 exit-code", a failure.
extern "C" fn on_term(_: libc::c_int) {
    // SAFETY: _exit is async-signal-safe.
    unsafe { libc::_exit(128 + libc::SIGTERM) }
}

pub fn run_job(dir: &Path) -> Result<i32> {
    // SAFETY: getpid has no preconditions; the handler only calls _exit. Commands start with the
    // default disposition again (exec resets handlers).
    if unsafe { libc::getpid() } == 1 {
        unsafe { libc::signal(libc::SIGTERM, on_term as *const () as libc::sighandler_t) };
    }
    let mut log = std::fs::OpenOptions::new().create(true).append(true).custom_flags(O_NOFOLLOW).open(dir.join("log"))?;
    let r = run_job_inner(dir, &log);
    if let Err(e) = &r {
        use std::io::Write;
        let _ = writeln!(log, "gshank job: {e:#}");
    }
    match r {
        // The timeout verdict must reach the caller; it is not an exit code 1.
        Err(e) if e.downcast_ref::<Timeout>().is_some() => Err(e),
        other => other.map_or(Ok(1), Ok),
    }
}

/// Under PrivatePIDs the job runner is PID 1 in its own namespace, so a command's orphaned
/// descendants are re-parented to it: reap every exited one except `child`, whose exit status
/// `try_wait` still has to read. Does nothing outside such a namespace.
fn reap_orphans(child: u32) {
    // SAFETY: getpid has no preconditions.
    if unsafe { libc::getpid() } != 1 {
        return;
    }
    loop {
        // SAFETY: an all-zero siginfo_t is valid; WNOWAIT only peeks, so the child is never reaped here.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        if unsafe { libc::waitid(libc::P_ALL, 0, &mut info, libc::WEXITED | libc::WNOHANG | libc::WNOWAIT) } != 0 {
            return;
        }
        // SAFETY: waitid filled info (si_pid is 0 when nothing has exited).
        let pid = unsafe { info.si_pid() };
        if pid == 0 || pid as u32 == child {
            return;
        }
        // SAFETY: pid is an exited child of ours, not `child`.
        unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) };
    }
}

fn run_job_inner(dir: &Path, log: &std::fs::File) -> Result<i32> {
    use std::os::unix::process::CommandExt;
    let job: Job = serde_json::from_slice(&std::fs::read(dir.join("job.json"))?).context("job.json")?;
    // The step's TMPDIR is in its operation's work/ (docs/build-disk.md §3.1; the private /var/tmp
    // is on the main disk): this user's own folder, made on its first step there.
    if let Some(t) = job.env.get("TMPDIR") {
        own_folder(Path::new(t))?;
    }
    let run = |argv: &[String], cwd: &Path| -> Result<i32> {
        let (prog, args) = argv.split_first().context("job has no command")?;
        let mut c = Command::new(prog);
        c.args(args).current_dir(cwd).env_clear().envs(&job.env).process_group(0);
        c.stdin(Stdio::null()).stdout(log.try_clone()?).stderr(log.try_clone()?);
        let mut child = c.spawn().with_context(|| format!("cannot start {prog}"))?;
        let deadline = Instant::now() + Duration::from_secs(job.timeout_s);
        loop {
            if let Some(st) = child.try_wait()? {
                return Ok(st.code().unwrap_or(128 + 9));
            }
            if Instant::now() >= deadline {
                let _ = Command::new("kill").args(["-KILL", "--", &format!("-{}", child.id())]).status();
                let _ = child.wait();
                // `Timeout` is the marker: the verdict is run_job's own, and a log line
                // the job wrote ("timed out after …") can't forge it.
                bail!(Timeout { secs: job.timeout_s });
            }
            reap_orphans(child.id());
            std::thread::sleep(Duration::from_millis(200));
        }
    };
    // The same run, but stdout is captured (capped at 32 MB; the rest is read and
    // thrown away) and written to `out` once the command finishes: `cargo metadata`
    // writes its graph to stdout, and the server must read it as a file, not out of
    // the job's log (the log is the job's, and the graph is checked by the server).
    let run_capture = |argv: &[String], cwd: &Path, out: &Path| -> Result<i32> {
        const CAP: u64 = 32 * 1024 * 1024;
        let (prog, args) = argv.split_first().context("job has no command")?;
        let mut c = Command::new(prog);
        c.args(args).current_dir(cwd).env_clear().envs(&job.env).process_group(0);
        c.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(log.try_clone()?);
        let mut child = c.spawn().with_context(|| format!("cannot start {prog}"))?;
        let deadline = Instant::now() + Duration::from_secs(job.timeout_s);
        // Drain the pipe on a helper thread (capped at 32 MB by `take`): the pipe can
        // never fill and stall the command, a flood can never fill memory, and the
        // main loop keeps polling the exit status and the job's own time limit.
        let stdout = child.stdout.take().expect("stdout was set to piped at spawn");
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut capped = stdout.take(CAP);
            let mut v = Vec::new();
            let _ = capped.read_to_end(&mut v);
            let _ = tx.send(v);
        });
        loop {
            if let Some(st) = child.try_wait()? {
                // A descendant may still hold stdout open: kill the group, and never wait
                // long for the drain (a cut-off graph fails the server's JSON check).
                let _ = Command::new("kill").args(["-KILL", "--", &format!("-{}", child.id())]).status();
                let kept = rx.recv_timeout(Duration::from_secs(5)).unwrap_or_default();
                std::io::Write::write_all(&mut std::fs::OpenOptions::new().write(true).create_new(true).mode(0o644).custom_flags(O_NOFOLLOW).open(out)?, &kept)?;
                return Ok(st.code().unwrap_or(128 + 9));
            }
            if Instant::now() >= deadline {
                let _ = Command::new("kill").args(["-KILL", "--", &format!("-{}", child.id())]).status();
                let _ = child.wait();
                bail!(Timeout { secs: job.timeout_s });
            }
            reap_orphans(child.id());
            std::thread::sleep(Duration::from_millis(200));
        }
    };
    match &job.action {
        Action::Run { argv, cwd } => run(argv, cwd),
        Action::RunShielded { argv, cwd, aside } => run_shielded(|| run(argv, cwd), cwd, aside),
        Action::Metadata { argv, cwd, aside } => {
            let out = dir.join("metadata.json");
            run_shielded(|| run_capture(argv, cwd, &out), cwd, aside)
        }
        Action::Deny { argv, cwd, vendor, db, ignore } => {
            let home = PathBuf::from(job.env.get("CARGO_HOME").context("no CARGO_HOME")?);
            std::fs::create_dir_all(&home)?;
            // This job's own folders, not ones another build user made first (work/ is shared):
            // the policy written below must be the one cargo deny reads.
            for d in [home.parent().context("CARGO_HOME has no parent")?, home.as_path()] {
                use std::os::unix::fs::MetadataExt;
                let m = std::fs::symlink_metadata(d)?;
                // SAFETY: geteuid has no preconditions.
                if !m.is_dir() || m.uid() != unsafe { libc::geteuid() } {
                    bail!("{} isn't this job's own folder", d.display());
                }
            }
            let config = format!("[source.crates-io]\nreplace-with = \"gshank-vendored\"\n[source.gshank-vendored]\ndirectory = {:?}\n", vendor.display().to_string());
            let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o644).custom_flags(O_NOFOLLOW).open(home.join("config.toml"))?;
            std::io::Write::write_all(&mut f, config.as_bytes())?;
            copy_tree(db, &home.join("advisory-dbs"))?;
            if ignore.is_empty() {
                return run(argv, cwd);
            }
            let at = argv.iter().position(|a| a == "--config").context("the deny command names no policy")? + 1;
            let policy = std::fs::read_to_string(&argv[at]).with_context(|| format!("cannot read the policy {}", argv[at]))?;
            let merged = home.join("deny.toml");
            let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o644).custom_flags(O_NOFOLLOW).open(&merged)?;
            std::io::Write::write_all(&mut f, policy_with_ignores(&policy, ignore)?.as_bytes())?;
            let mut argv = argv.clone();
            argv[at] = merged.display().to_string();
            run(&argv, cwd)
        }
        Action::FetchDb { argv } => {
            let home = PathBuf::from(job.env.get("CARGO_HOME").context("no CARGO_HOME")?);
            let stub = deny_stub(&home);
            std::fs::create_dir_all(stub.join("src"))?;
            for (name, text) in [("Cargo.toml", "[workspace]\n[package]\nname = \"gshank-deny-stub\"\nversion = \"0.0.0\"\nedition = \"2024\"\n"), ("src/lib.rs", "")] {
                let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o644).custom_flags(O_NOFOLLOW).open(stub.join(name))?;
                std::io::Write::write_all(&mut f, text.as_bytes())?;
            }
            run(argv, &stub)
        }
        Action::Export { mirror, commit, dest } => {
            export(mirror, commit, dest, &job.env)?;
            // This job can read the deploy keys: never follow a committed link out of
            // the tree, and refuse one where cargo would follow it.
            for name in ["gshank.toml", "Cargo.toml", "Cargo.lock"] {
                if std::fs::symlink_metadata(dest.join("src").join(name)).is_ok_and(|m| m.file_type().is_symlink()) {
                    bail!("{name} is a symbolic link in this commit: refused");
                }
            }
            let read = |name: &str| -> Result<String> {
                match std::fs::OpenOptions::new().read(true).custom_flags(O_NOFOLLOW).open(dest.join("src").join(name)) {
                    Ok(mut f) => {
                        let mut s = String::new();
                        std::io::Read::read_to_string(&mut std::io::Read::take(&mut f, 4 << 20), &mut s)?;
                        Ok(s)
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
                    Err(e) => bail!("cannot read {name}: {e}"),
                }
            };
            // Crates come from crates.io only: a git source (another project's mirror, say,
            // which this job can read) is refused whether or not cargo deny is set up.
            check_lock_sources(&read("Cargo.lock")?)?;
            let toml = read("gshank.toml")?;
            let config = gshank_core::Config::parse(&toml)?;
            // The fetch list, as written in gshank.toml: only the pinned url, sha256, the
            // place each file ships at, the signature fields and the unpacked sha256. The server decides every
            // download path itself, so nothing here (which the export job's user controls)
            // can steer a write.
            let fetch: Vec<serde_json::Value> = config.release.fetch
                .iter()
                .map(|e| {
                    let mut v = serde_json::json!({ "url": e.url, "sha256": e.sha256, "to": e.to, "checksums_url": e.checksums_url, "checksums_sig_url": e.checksums_sig_url, "signed_by": e.signed_by, "gunzip_sha256": e.gunzip_sha256 });
                    if let Some(w) = &e.when {
                        v["when"] = serde_json::json!(w);
                    }
                    v
                })
                .collect();
            let root: Vec<serde_json::Value> = config.release.root.iter().map(|r| serde_json::json!({ "src": r.src, "dest": r.dest })).collect();
            let mut release = serde_json::json!({
                "binaries": config.release.binaries,
                "include": config.release.include,
                "fetch": fetch,
                "root": root,
                "target": config.release.target,
                "migrations": config.deploy.migrations,
                "notes": config.deploy.notes,
            });
            // What defines passing (docs/cedar-releases.md §2), for the approval policy: the
            // check steps and each script their `run` steps name, as they are in this tree.
            // The check steps themselves, which the release build also runs (§1 "Checks passed").
            release["steps"] = serde_json::json!(config.steps);
            // Read here, where the tree is readable: whether the project has its
            // own deny policy, and which cargo subcommands its cargo config aliases.
            let tree = dest.join("src");
            release["deny_policy"] = serde_json::json!(DENY_POLICIES.iter().any(|f| std::fs::symlink_metadata(tree.join(f)).is_ok_and(|m| m.is_file())));
            release["aliased"] = serde_json::json!(["build", "check", "clippy", "doc", "test"].into_iter().filter(|sub| aliased(&tree, sub).is_some()).collect::<Vec<_>>());
            // None (a link among them) leaves it out: then the release asks.
            if let Some(paths) = check_paths(&dest.join("src"), &config.steps)? {
                release["check_fp"] = serde_json::json!(gshank_core::check_fingerprint(&gshank_core::steps_hash(&config.steps), &paths));
            }
            // A release with no Cargo.toml (a CSS and JS kit, say) builds no Rust: the
            // builder skips vendor, deny, compile and test, and runs only its own `run` checks
            // from [build]. Written only for such a release, so a Rust release's file is unchanged
            // (an older builder refuses a kit's file: unknown fields).
            if std::fs::symlink_metadata(dest.join("src").join("Cargo.toml")).is_err() {
                release["cargo"] = serde_json::json!(false);
                let checks: Vec<serde_json::Value> = config
                    .steps
                    .iter()
                    .filter_map(|st| match &st.kind {
                        gshank_core::config::StepKind::Run(cmd) => Some(serde_json::json!({ "run": cmd, "timeout": st.timeout_s, "env": st.env })),
                        _ => None,
                    })
                    .collect();
                release["skipped"] = serde_json::json!(config.steps.len() - checks.len());
                release["checks"] = serde_json::json!(checks);
            }
            // A Windows release's own commands, only when it has them.
            if !config.release.build.is_empty() {
                release["build"] = serde_json::json!(config.release.build);
            }
            if !config.release.test.is_empty() {
                release["test"] = serde_json::json!(config.release.test);
            }
            let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o644).custom_flags(O_NOFOLLOW).open(dir.join("release.json"))?;
            std::io::Write::write_all(&mut f, release.to_string().as_bytes())?;
            Ok(0)
        }
        Action::Package { src, target, binaries, include, fetched, declared, root, machine, max_glibc, out } => {
            let a = crate::package::package(
                src,
                target,
                &crate::package::Contents { binaries, include, declared: Some(declared.as_bytes()), fetched, root, machine: *machine, max_glibc: *max_glibc },
            )?;
            let tmp = out.with_extension("tmp");
            std::fs::OpenOptions::new().write(true).create_new(true).mode(0o644).open(&tmp)?;
            std::fs::write(&tmp, &a.bytes)?;
            std::fs::rename(&tmp, out)?;
            Ok(0)
        }
        Action::Bundle { mirror, commit } => {
            bundle(mirror, commit, &dir.join("bundle"), &job.env)?;
            Ok(0)
        }
        Action::Lineage { mirror, commit } => {
            let l = lineage(mirror, commit, &job.env)?;
            let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o644).custom_flags(O_NOFOLLOW).open(dir.join("lineage.json"))?;
            std::io::Write::write_all(&mut f, &serde_json::to_vec(&l)?)?;
            Ok(0)
        }
        Action::Bases { mirror, commit, lasts } => {
            let found = bases(mirror, commit, lasts, dir, &job.env)?;
            let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o644).custom_flags(O_NOFOLLOW).open(dir.join("bases.json"))?;
            std::io::Write::write_all(&mut f, &serde_json::to_vec(&found)?)?;
            Ok(0)
        }
        Action::Changes { mirror, from, to } | Action::ScriptDiff { mirror, from, to, .. } => {
            let only = match &job.action {
                Action::ScriptDiff { path, .. } if gshank_statement::script_path_ok(path) => Some(path.as_str()),
                Action::ScriptDiff { .. } => bail!("not a script path"),
                _ => None,
            };
            let c = changes_in(mirror, from.as_deref(), to, only, &job.env)?;
            let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o644).custom_flags(O_NOFOLLOW).open(dir.join("changes.json"))?;
            std::io::Write::write_all(&mut f, &serde_json::to_vec(&c)?)?;
            Ok(0)
        }
        Action::Place { files, dir } => {
            // Fresh, and each folder on the way made here and checked: never through a link.
            std::fs::create_dir(dir).with_context(|| format!("{} must not exist yet", dir.display()))?;
            for (from, to) in files {
                let into = dir.join(to);
                let mut at = dir.clone();
                for part in Path::new(to).parent().into_iter().flat_map(|p| p.components()) {
                    at.push(part);
                    match std::fs::symlink_metadata(&at) {
                        Ok(m) if m.is_dir() => {}
                        Ok(_) => bail!("{} is not a plain folder", at.display()),
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => std::fs::create_dir(&at)?,
                        Err(e) => return Err(e.into()),
                    }
                }
                // Never through a link, and never a FIFO that could hang the step.
                let mut src =
                    std::fs::OpenOptions::new().read(true).custom_flags(O_NOFOLLOW | O_NONBLOCK).open(from).with_context(|| format!("the download for {to} is missing"))?;
                if !src.metadata()?.is_file() {
                    bail!("the download for {to} is not a plain file");
                }
                let mut dst = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o444).custom_flags(O_NOFOLLOW).open(&into)?;
                std::io::copy(&mut src, &mut dst)?;
            }
            Ok(0)
        }
        Action::Fetch { url, sha256, dest, max_bytes, hosts, signed, gunzip } => {
            // The server chose `dest` (in the fetch folder, outside the source tree): this
            // job downloads there and writes nothing else — no `records.json` either, the
            // server checks the file itself and builds the record. A signed entry's
            // checksums file and signature download beside it; verifying them (and the key
            // that is the server's) happens in the server, never in the job.
            let deadline = Instant::now() + Duration::from_secs(job.timeout_s);
            match gunzip {
                None => {
                    fetch_file(url, hosts, sha256, dest, *max_bytes, deadline, job.timeout_s)?;
                }
                Some(unpacked) => {
                    let gz = fetch_aux(dest, ".gz");
                    fetch_file(url, hosts, sha256, &gz, *max_bytes, deadline, job.timeout_s)?;
                    gunzip_checked(&gz, dest, unpacked, *max_bytes)?;
                }
            }
            if let Some(s) = signed {
                fetch_aux_file(&s.checksums_url, hosts, &s.checksums_dest, FETCH_AUX_MAX, deadline, job.timeout_s)?;
                fetch_aux_file(&s.sig_url, hosts, &s.sig_dest, FETCH_AUX_MAX, deadline, job.timeout_s)?;
            }
            Ok(0)
        }
        Action::Clean { path } => {
            // SAFETY: geteuid has no preconditions.
            remove_mine(path, unsafe { libc::geteuid() })?;
            Ok(0)
        }
    }
}

/// A folder of this job's own at `p`: made 0700 if missing, refused if anything else is there
/// (a link, a file, or another user's folder).
fn own_folder(p: &Path) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    match std::fs::DirBuilder::new().mode(0o700).create(p) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let m = std::fs::symlink_metadata(p)?;
            // SAFETY: geteuid has no preconditions.
            if !m.is_dir() || m.uid() != unsafe { libc::geteuid() } {
                bail!("{} isn't this job's own folder", p.display());
            }
            Ok(())
        }
        Err(e) => Err(e).with_context(|| format!("cannot make {}", p.display())),
    }
}

/// Remove everything `me` owns anywhere in `dir`, never following a link: an entry of `me`'s
/// goes whole, and another user's folder is searched for `me`'s entries. The first failure is
/// returned once every other entry has been tried.
fn remove_mine(dir: &Path, me: u32) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e).with_context(|| format!("cannot list {}", dir.display())),
    };
    let mut first = None;
    for e in entries {
        let r = e.map_err(anyhow::Error::from).and_then(|e| {
            let p = e.path();
            let m = std::fs::symlink_metadata(&p)?;
            if m.uid() == me {
                remove_own(&p, m.is_dir())
            } else if m.is_dir() {
                // Another user's folder this user can't read holds nothing it could have made.
                match remove_mine(&p, me) {
                    Err(e) if e.downcast_ref::<std::io::Error>().is_some_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied) => Ok(()),
                    r => r,
                }
            } else {
                Ok(())
            }
        });
        if let Err(e) = r {
            first.get_or_insert(e);
        }
    }
    first.map_or(Ok(()), Err)
}

/// Remove `p`, this user's own (a folder when `dir`), making each of its folders writable
/// first: a build may leave read-only ones.
fn remove_own(p: &Path, dir: bool) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if !dir {
        return std::fs::remove_file(p).with_context(|| format!("cannot remove {}", p.display()));
    }
    let m = std::fs::symlink_metadata(p)?;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(m.permissions().mode() & 0o777 | 0o700))?;
    for e in std::fs::read_dir(p)? {
        let e = e?;
        remove_own(&e.path(), e.file_type()?.is_dir())?;
    }
    std::fs::remove_dir(p).with_context(|| format!("cannot remove {}", p.display()))
}

/// Follow `loc`, a redirect target, from `base`: an absolute URL as given, `//host/…` over
/// https, an absolute path on the base's origin, or a relative path resolved against the
/// base's path. The result is checked by the caller against the same policy as `base`.
fn resolve_location(base: &str, loc: &str) -> String {
    let loc = loc.trim();
    if loc.starts_with("https://") {
        return loc.to_string();
    }
    if let Some(rest) = loc.strip_prefix("//") {
        return format!("https://{rest}");
    }
    let scheme_end = base.find("://").map(|i| i + 3).unwrap_or(0);
    let (origin, path) = match base[scheme_end..].find('/') {
        Some(i) => (&base[..scheme_end + i], &base[scheme_end + i..]),
        None => (base, ""),
    };
    let p = if let Some(abs) = loc.strip_prefix('/') {
        let mut parts: Vec<&str> = abs.split('/').filter(|s| !s.is_empty()).collect();
        while parts.last() == Some(&"..") {
            parts.pop();
        }
        format!("/{}", parts.join("/"))
    } else {
        let mut parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty() && *s != "." && *s != "..").collect();
        for seg in loc.split('/') {
            match seg {
                "" | "." => {}
                ".." => {
                    parts.pop();
                }
                s => parts.push(s),
            }
        }
        format!("/{}", parts.join("/"))
    };
    format!("{origin}{p}")
}

/// A `.part` file mid-download. Armed only once the `create_new` open has succeeded (before
/// that there is no file to clean up); on drop it removes the file unless it was already
/// renamed into place.
struct PartFile {
    path: PathBuf,
    done: bool,
}

impl PartFile {
    fn new(path: PathBuf) -> Self {
        Self { path, done: false }
    }
    /// The file was renamed into place: drop leaves it (and its target) alone.
    fn done(&mut self) {
        self.done = true;
    }
}

impl Drop for PartFile {
    fn drop(&mut self) {
        if !self.done {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Download a signed fetch's auxiliary file — the upstream checksums file or its detached
/// signature: the same download rules as [`fetch_file`] (https, host policy on
/// every redirect, capped stream), except there is no pinned sha256 to check: the trust in
/// these files comes from the signature, which the server verifies itself. `deadline` and
/// `timeout_s` behave exactly as in `fetch_file`.
fn fetch_aux_file(url: &str, hosts: &[String], dest: &Path, max_bytes: u64, deadline: Instant, timeout_s: u64) -> Result<u64> {
    fetch_download(url, hosts, None, dest, max_bytes, deadline, timeout_s)
}

/// Download `url` to `dest` (created fresh, mode 0644): https and the host policy are
/// checked before any connection and again on every redirect (at most 5), the stream is
/// capped at `max_bytes`, and the sha256 is checked while streaming — a mismatch deletes
/// the file. `deadline` is the job's own time limit; passing it is a `Timeout`, so the
/// runner's verdict is the same as for any other step.
fn fetch_file(url: &str, hosts: &[String], sha: &str, dest: &Path, max_bytes: u64, deadline: Instant, timeout_s: u64) -> Result<u64> {
    fetch_download(url, hosts, Some(sha), dest, max_bytes, deadline, timeout_s)
}

/// Unpack the checked gzip download `gz` into `dest` with the system's gzip (no shell), at
/// most `max_bytes`, and only if the unpacked bytes have sha256 `want`; otherwise `dest`
/// is never written.
fn gunzip_checked(gz: &Path, dest: &Path, want: &str, max_bytes: u64) -> Result<()> {
    use std::io::{Read, Write};
    let mut tmp_os = dest.as_os_str().to_owned();
    tmp_os.push(std::ffi::OsStr::new(".part"));
    let tmp = PathBuf::from(tmp_os);
    let mut child = std::process::Command::new("/usr/bin/gzip")
        .args(["-dc", "--"])
        .arg(gz)
        .env_clear()
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .context("cannot run gzip to unpack a download")?;
    let mut out = child.stdout.take().context("gzip's output")?;
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o644).custom_flags(O_NOFOLLOW).open(&tmp)?;
    let mut part = PartFile::new(tmp.clone());
    let (mut h, mut total, mut buf) = (Sha256::new(), 0u64, vec![0u8; 64 * 1024]);
    loop {
        let n = out.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            let _ = child.kill();
            let _ = child.wait();
            bail!("{} unpacks to more than its cap of {max_bytes} bytes", gz.display());
        }
        h.update(&buf[..n]);
        f.write_all(&buf[..n])?;
    }
    if !child.wait()?.success() {
        bail!("{} is not a valid gzip file", gz.display());
    }
    let got: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
    if got != want {
        bail!("{} unpacks to sha256 {got}, but the release pins {want}", gz.display());
    }
    f.sync_all()?;
    std::fs::rename(&tmp, dest)?;
    part.done = true;
    Ok(())
}

/// The shared download: exactly `fetch_file`, except `sha` is checked only when given.
fn fetch_download(url: &str, hosts: &[String], sha: Option<&str>, dest: &Path, max_bytes: u64, deadline: Instant, timeout_s: u64) -> Result<u64> {
    crate::fetchpolicy::check_url(url, hosts).map_err(anyhow::Error::msg)?;
    let mut tmp_os = dest.as_os_str().to_owned();
    tmp_os.push(std::ffi::OsStr::new(".part"));
    let tmp = PathBuf::from(tmp_os);
    let mut current = url.to_string();
    for hop in 0..=5u32 {
        if hop > 0 {
            crate::fetchpolicy::check_url(&current, hosts).map_err(anyhow::Error::msg)?;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            bail!(Timeout { secs: timeout_s });
        }
        // No redirects of our own: we follow at most five, each through the policy.
        // `.proxy(None)`: the download client never honours proxy settings.
        let agent: ureq::Agent =
            ureq::Agent::config_builder().max_redirects(0).max_redirects_will_error(false).timeout_global(Some(remaining)).proxy(None).tls_config(tls_ring()).build().into();
        match agent.get(&current).call() {
            // A 3xx comes back as Ok here (redirects are off); the policy decides about
            // the next hop. Anything else in Err is a failure: no connection, a timeout,
            // or a 4xx/5xx.
            Err(e) => {
                bail!("fetch {url} failed: {e}");
            }
            Ok(resp) => {
                if resp.status().is_redirection() {
                    let loc = resp.headers().get("location").and_then(|v| v.to_str().ok()).ok_or_else(|| anyhow::anyhow!("a redirect for {url} has no Location"))?;
                    current = resolve_location(&current, loc);
                    continue;
                }
                if resp.status() != 200 {
                    bail!("fetch {url} answered with status {}", resp.status());
                }
                if let Some(p) = dest.parent()
                    && !p.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(p)?;
                }
                // Armed only once the open has created the `.part` file: any later bail or
                // error drops it and removes the file.
                let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o644).custom_flags(O_NOFOLLOW).open(&tmp)?;
                let mut part = PartFile::new(tmp.clone());
                let mut h = Sha256::new();
                let mut total = 0u64;
                let mut buf = [0u8; 64 * 1024];
                let mut reader = resp.into_body().into_reader();
                loop {
                    let n = std::io::Read::read(&mut reader, &mut buf)?;
                    if n == 0 {
                        break;
                    }
                    total = total.saturating_add(n as u64);
                    if total > max_bytes {
                        bail!("the file at {url} is bigger than its cap of {max_bytes} bytes");
                    }
                    h.update(&buf[..n]);
                    std::io::Write::write_all(&mut f, &buf[..n])?;
                    if Instant::now() >= deadline {
                        bail!(Timeout { secs: timeout_s });
                    }
                }
                f.sync_all()?;
                if let Some(sha) = sha {
                    let got: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
                    if !constant_time_eq(got.as_bytes(), sha.as_bytes()) {
                        bail!("the file at {url} is not what the release pinned: sha256 {got} != {sha}; nothing was installed");
                    }
                }
                std::fs::rename(&tmp, dest)?;
                part.done();
                return Ok(total);
            }
        }
    }
    bail!("{url} redirected more than 5 times");
}

/// A signed fetch's auxiliary files live beside the file itself in the fetch folder the
/// server chose: `<dest>.checksums` and `<dest>.sig`.
fn fetch_aux(dest: &Path, ext: &str) -> PathBuf {
    let mut os = dest.as_os_str().to_owned();
    os.push(ext);
    PathBuf::from(os)
}

/// Re-check the downloaded files inside a finished artifact: the package job made the bytes,
/// so the server walks them in memory and, for each entry whose path is a fetched `to`, reads
/// it (capped, as `package::check` caps the whole artifact) and checks its sha256 and size
/// match the record. Every fetched `to` must be found.
pub(crate) fn check_fetched(bytes: &[u8], records: &[gshank_core::FetchRecord]) -> Result<()> {
    use std::io::Read;
    const MAX_UNPACKED: u64 = 4 << 30;
    let mut want: BTreeMap<String, &gshank_core::FetchRecord> = BTreeMap::new();
    for r in records {
        want.insert(r.to.clone(), r);
    }
    if want.is_empty() {
        return Ok(());
    }
    let dec = zstd::Decoder::new(bytes).context("the artifact is not zstd")?;
    let mut ar = tar::Archive::new(dec.take(MAX_UNPACKED));
    for e in ar.entries().context("the artifact is not a tar")? {
        let e = e.context("bad tar entry")?;
        let path = e.path()?.to_str().map(str::to_string);
        let Some(rec) = path.as_ref().and_then(|p| want.remove(p)) else {
            continue;
        };
        // The header's size is cheap to compare and catches a swapped entry before its
        // bytes are read; the length is checked again after the read too.
        if e.header().size()? != rec.size {
            bail!("downloaded file for {} changed after it was checked", rec.to);
        }
        let mut data = Vec::new();
        e.take(MAX_UNPACKED).read_to_end(&mut data)?;
        let got: String = Sha256::digest(&data).iter().map(|b| format!("{b:02x}")).collect();
        if (data.len() as u64) != rec.size || !constant_time_eq(got.as_bytes(), rec.sha256.as_bytes()) {
            bail!("downloaded file for {} changed after it was checked", rec.to);
        }
    }
    if let Some(to) = want.keys().next() {
        bail!("downloaded file for {to} changed after it was checked");
    }
    Ok(())
}

/// Equal, without early exit on a mismatch (a hash is secret-adjacent).
/// The artifact must carry exactly the declarations the server worked out: the package job
/// ran as the build user, so it is checked here like the downloads.
fn check_declared(bytes: &[u8], want: &str) -> Result<()> {
    if declared_in(bytes)? != want {
        bail!("the release's declarations changed after packaging");
    }
    Ok(())
}

/// The release's declarations file, as the artifact holds it (at most 1 MiB read).
pub(crate) fn declared_in(bytes: &[u8]) -> Result<String> {
    use std::io::Read;
    let dec = zstd::Decoder::new(bytes).context("the artifact is not zstd")?;
    let mut ar = tar::Archive::new(dec.take(4 << 30));
    for e in ar.entries().context("the artifact is not a tar")? {
        let e = e.context("bad tar entry")?;
        if e.path()?.to_str() == Some(crate::package::DECLARED) {
            let mut got = String::new();
            e.take(1 << 20).read_to_string(&mut got)?;
            return Ok(got);
        }
    }
    bail!("the artifact lacks the release's declarations")
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |x, (p, q)| x | (p ^ q)) == 0
}

/// The fetched-file records a job wrote to its folder, or none. The server reads them
/// back exactly like release.json: capped, and a missing or unreadable file means none.
fn records_in(dir: &Path) -> Vec<gshank_core::FetchRecord> {
    match read_untrusted(&dir.join("records.json"), 64 * 1024) {
        Ok(b) => serde_json::from_slice(&b).unwrap_or_default(),
        Err(_) => Vec::new(),
    }
}

/// What one path a check step names is in the exported tree (docs/cedar-releases.md §2).
enum Named {
    Absent,
    /// It, a folder on its way, or something inside it is a symbolic link: never followed.
    Link,
    /// `file <sha256>` or `folder <sha256 of its sorted listing>`, or `other` (not a file or folder).
    Is(String),
}

fn hex(d: impl AsRef<[u8]>) -> String {
    d.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

/// What `rel` (plain components, from [`gshank_core::run_step_words`]) is under `src`.
fn named(src: &Path, rel: &str) -> Result<Named> {
    let mut at = src.to_path_buf();
    for part in rel.split('/') {
        at.push(part);
        match std::fs::symlink_metadata(&at) {
            Ok(m) if m.file_type().is_symlink() => return Ok(Named::Link),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound || matches!(e.raw_os_error(), Some(libc::ENOTDIR | libc::ENAMETOOLONG)) => return Ok(Named::Absent),
            Err(e) => bail!("cannot read {rel}: {e}"),
        }
    }
    entry(&at, rel)
}

/// A file's or folder's [`Named`], read without following any link. A folder's is the sha256
/// of its entries in name order, each framed as name, then what it is.
fn entry(at: &Path, rel: &str) -> Result<Named> {
    use sha2::{Digest, Sha256};
    let m = std::fs::symlink_metadata(at).with_context(|| format!("cannot read {rel}"))?;
    if m.file_type().is_symlink() {
        return Ok(Named::Link);
    }
    if m.is_dir() {
        let mut names: Vec<std::ffi::OsString> =
            std::fs::read_dir(at).with_context(|| format!("cannot list {rel}"))?.map(|e| e.map(|e| e.file_name())).collect::<std::io::Result<_>>()?;
        names.sort();
        let mut h = Sha256::new();
        for n in names {
            let what = match entry(&at.join(&n), rel)? {
                Named::Link => return Ok(Named::Link),
                Named::Absent => "absent".to_string(),
                Named::Is(w) => w,
            };
            for b in [std::os::unix::ffi::OsStrExt::as_bytes(n.as_os_str()), what.as_bytes()] {
                h.update((b.len() as u64).to_be_bytes());
                h.update(b);
            }
        }
        return Ok(Named::Is(format!("folder {}", hex(h.finalize()))));
    }
    if !m.is_file() {
        return Ok(Named::Is("other".into()));
    }
    let mut f = match std::fs::OpenOptions::new().read(true).custom_flags(O_NOFOLLOW | libc::O_NONBLOCK).open(at) {
        Ok(f) => f,
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => return Ok(Named::Link),
        Err(e) => bail!("cannot open {rel}: {e}"),
    };
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = std::io::Read::read(&mut f, &mut buf).with_context(|| format!("cannot read {rel}"))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(Named::Is(format!("file {}", hex(h.finalize()))))
}

/// Every path the check steps name, with what it is in `src`, for
/// [`gshank_core::check_fingerprint`]: each word that names something, and each strong word
/// that names nothing (as `absent`); each word also under every folder its own step names
/// (`cd scripts && ./check.sh`). None if any of them is or holds a link: no fingerprint, so the
/// release asks.
fn check_paths(src: &Path, steps: &[gshank_core::Step]) -> Result<Option<Vec<(String, String)>>> {
    let mut out = BTreeMap::new();
    // A deny or nextest step passes by these files as much as by its own words.
    if steps.iter().any(|s| matches!(s.kind, gshank_core::StepKind::Deny | gshank_core::StepKind::Test(_))) {
        for p in CHECK_CONFIGS {
            match named(src, p)? {
                Named::Link => return Ok(None),
                Named::Absent => out.insert(p.to_string(), "absent".to_string()),
                Named::Is(w) => out.insert(p.to_string(), w),
            };
        }
    }
    for words in gshank_core::run_step_words(steps) {
        let mut tries: Vec<(String, bool)> = words.iter().map(|w| (w.path.clone(), w.strong)).collect();
        for d in &words {
            if matches!(named(src, &d.path)?, Named::Is(ref w) if w.starts_with("folder ")) {
                tries.extend(words.iter().filter(|w| w.path != d.path).map(|w| (format!("{}/{}", d.path, w.path), false)));
            }
        }
        for (p, strong) in tries {
            match named(src, &p)? {
                Named::Link => return Ok(None),
                Named::Absent if strong => {
                    out.insert(p, "absent".to_string());
                }
                Named::Absent => {}
                Named::Is(w) => {
                    out.insert(p, w);
                }
            }
        }
    }
    Ok(Some(out.into_iter().collect()))
}

/// A release is never checked against an advisory database older than this.
pub const ADVISORIES_MAX_AGE: Duration = Duration::from_secs(7 * 86400);

/// Where cargo deny looks for a project's policy, beside its manifest.
const DENY_POLICIES: [&str; 3] = ["deny.toml", ".deny.toml", ".cargo/deny.toml"];

/// The files beside the manifest that define what a deny or nextest check step passes:
/// fingerprinted with the steps, absent ones too.
const CHECK_CONFIGS: [&str; 6] = ["deny.toml", ".deny.toml", ".cargo/deny.toml", ".config/nextest.toml", ".cargo/config", ".cargo/config.toml"];

/// Which of the project's cargo config files gives `sub` an `[alias]`, if any. A file that
/// can't be read as TOML counts as one that might.
fn aliased(src: &Path, sub: &str) -> Option<&'static str> {
    [".cargo/config", ".cargo/config.toml"].into_iter().find(|f| match std::fs::symlink_metadata(src.join(f)) {
        Err(_) => false,
        Ok(m) if !m.is_file() => true,
        Ok(_) => match read_untrusted(&src.join(f), 1 << 20).ok().and_then(|b| String::from_utf8(b).ok()).and_then(|t| t.parse::<toml::Table>().ok()) {
            None => true,
            Some(t) => t.get("alias").and_then(|a| a.as_table()).is_some_and(|a| a.contains_key(sub)),
        },
    })
}

/// Where gshank-fetch keeps the stub manifest `cargo deny fetch db` runs from.
pub fn deny_stub(cargo_home: &Path) -> PathBuf {
    cargo_home.join("gshank-deny-stub")
}

/// Copy folders and regular files only (never links), so the copy is the job user's own.
/// Modification times are kept: cargo deny judges the advisory database's age by them.
fn copy_tree(from: &Path, to: &Path) -> Result<()> {
    std::fs::create_dir(to).with_context(|| format!("{} already exists", to.display()))?;
    for e in std::fs::read_dir(from).with_context(|| format!("cannot read {}", from.display()))? {
        let e = e?;
        let t = e.file_type()?;
        let dest = to.join(e.file_name());
        if t.is_dir() {
            copy_tree(&e.path(), &dest)?;
        } else if t.is_file() {
            std::fs::copy(e.path(), &dest)?;
            // Setting the time needs ownership, not write access (git objects are read-only).
            std::fs::File::open(&dest)?.set_modified(e.metadata()?.modified()?)?;
        }
    }
    std::fs::File::open(to)?.set_modified(std::fs::metadata(from)?.modified()?)?;
    Ok(())
}

// Shared with `gshank check`'s sandbox.
pub use gshank_core::sources::{CRATES_IO, check_lock_sources, check_manifest_paths};

/// No cargo config may sit in a folder above a fetch-side cargo command, up to and including
/// the operation's folder `top` (`builds/<tag>`; cargo reads every `.cargo/config.toml` up to
/// `/`): the build user can write in `work/`, so one planted there would steer the fetch user,
/// who holds the deploy keys and the network. Nothing above `top` is visible in a job (its
/// unit's TemporaryFileSystem). An empty root-owned `.cargo` folder is fine.
fn no_cargo_config_above(cwd: &Path, top: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    for dir in cwd.ancestors().skip(1) {
        if !dir.starts_with(top) {
            break;
        }
        let c = dir.join(".cargo");
        if let Ok(m) = std::fs::symlink_metadata(&c) {
            let empty_root_dir = m.is_dir() && m.uid() == 0 && std::fs::read_dir(&c).map(|mut r| r.next().is_none()).unwrap_or(false);
            if !empty_root_dir {
                bail!("{} exists above the build folder: a cargo config there would steer the fetch step, so this is refused", c.display());
            }
        }
        // A parent workspace or lock (cargo looks upward for both), or a toolchain file.
        for name in ["Cargo.toml", "Cargo.lock", "rust-toolchain", "rust-toolchain.toml"] {
            let f = dir.join(name);
            if std::fs::symlink_metadata(&f).is_ok() {
                bail!("{} exists above the build folder: cargo would read it in the fetch step, so this is refused", f.display());
            }
        }
    }
    Ok(())
}

/// `RunShielded`'s shielding, factored out so the `Metadata` action gets the same:
/// move the repo's cargo config (`cwd/.cargo`, which it may have planted as a link)
/// to `aside` (the server's own, beside the source) for the command's duration, and
/// restore it afterwards — the no-network build and test steps read the config as
/// before, and a shielded command never sees it, whatever keys it holds.
fn run_shielded<F>(cmd: F, cwd: &Path, aside: &Path) -> Result<i32>
where
    F: FnOnce() -> Result<i32>,
{
    // `aside` is `builds/<tag>/work/export/.cargo-hidden`: three folders up is the operation's.
    if let Some(top) = aside.ancestors().nth(3) {
        no_cargo_config_above(cwd, top)?;
    }
    let repo_cfg = cwd.join(".cargo");
    let shielded = std::fs::symlink_metadata(&repo_cfg).is_ok();
    if shielded {
        // `rename` moves the link itself if the repo made `.cargo` one: no write, no dereference.
        if std::fs::symlink_metadata(aside).is_ok() {
            bail!("{} already exists", aside.display());
        }
        std::fs::rename(&repo_cfg, aside).with_context(|| format!("cannot move {} aside", repo_cfg.display()))?;
    }
    let code = cmd();
    if shielded && let Err(e) = std::fs::rename(aside, &repo_cfg) {
        // The later steps must not quietly run without the repo's own config.
        let e = anyhow::Error::from(e).context(format!("cannot restore {}", repo_cfg.display()));
        return Err(match code {
            Ok(_) => e,
            Err(c) => c.context(format!("{e:#}")),
        });
    }
    code
}

/// The lines of a failed `cargo deny` worth showing: each problem's code and advisory,
/// invisible characters stripped and the whole thing capped (300 chars a line, 8 KB).
fn deny_summary(log: &str) -> String {
    let lines: Vec<String> = log
        .lines()
        .filter(|l| l.starts_with("error[") || l.contains("[ERROR]") || l.contains("├ ID:") || l.contains("├ Solution:") || l.ends_with("FAILED"))
        .take(30)
        .map(str::to_string)
        .collect();
    gshank_core::text::summarize(&lines)
}

/// `git archive` of exactly `commit`, unpacked into a fresh `dest/src` (refused if `dest`
/// exists), with everything readable by the build user and nothing writable by it.
fn export(mirror: &Path, commit: &str, dest: &Path, env: &BTreeMap<String, String>) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().mode(0o755).create(dest).with_context(|| format!("{} already exists", dest.display()))?;
    let out = Command::new("git")
        .args(&git(mirror)[1..])
        .args(["archive", "--format=tar", &format!("{commit}^{{commit}}")])
        .env_clear()
        .envs(env)
        .stdin(Stdio::null())
        .stderr(Stdio::inherit())
        .output()
        .context("cannot run git archive")?;
    if !out.status.success() {
        bail!("git archive of {commit} failed");
    }
    let src = dest.join("src");
    std::fs::DirBuilder::new().mode(0o755).create(&src)?;
    let mut ar = tar::Archive::new(&out.stdout[..]);
    ar.set_preserve_permissions(false);
    ar.set_unpack_xattrs(false);
    ar.unpack(&src).context("cannot unpack the source")?;
    same_as_tree(mirror, commit, &src, env)
}

/// Most bytes `git ls-tree` may give for one commit's tree.
const MAX_TREE_LIST: u64 = 256 << 20;

/// What ships is exactly the commit: `git archive` applies the tree's own `.gitattributes`
/// (`export-ignore` leaves files out, `export-subst` rewrites them), so the unpacked folder
/// must hold every file and link of `git ls-tree -r`, nothing else, each with its blob's bytes
/// (hashed by git with no filters). A submodule is an empty folder in the export.
fn same_as_tree(mirror: &Path, commit: &str, src: &Path, env: &BTreeMap<String, String>) -> Result<()> {
    use std::collections::BTreeSet;
    use std::io::Write;
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    let git_cmd = || {
        let mut c = Command::new("git");
        c.args(&git(mirror)[1..]).env_clear().envs(env);
        c
    };
    let mut ls = git_cmd()
        .args(["ls-tree", "-r", "-z", "--full-tree", &format!("{commit}^{{commit}}")])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("cannot run git ls-tree")?;
    let mut list = Vec::new();
    ls.stdout.take().expect("piped").take(MAX_TREE_LIST + 1).read_to_end(&mut list)?;
    if !ls.wait()?.success() || list.len() as u64 > MAX_TREE_LIST {
        bail!("git ls-tree of {commit} failed or is too long");
    }
    // path -> blob id, for files and links; submodules apart.
    let mut want: BTreeMap<Vec<u8>, (bool, String)> = BTreeMap::new();
    let mut modules: BTreeSet<Vec<u8>> = BTreeSet::new();
    for entry in list.split(|b| *b == 0).filter(|e| !e.is_empty()) {
        let tab = entry.iter().position(|b| *b == b'\t').context("git ls-tree gave an odd line")?;
        let meta = String::from_utf8_lossy(&entry[..tab]);
        let mut f = meta.split(' ');
        let (mode, id) = (f.next().unwrap_or(""), f.nth(1).unwrap_or("").to_string());
        let path = entry[tab + 1..].to_vec();
        // A crafted tree can name one path twice; git archive then writes both.
        let twice = match mode {
            "100644" | "100755" => want.insert(path.clone(), (false, id)).is_some() || modules.contains(&path),
            "120000" => want.insert(path.clone(), (true, id)).is_some() || modules.contains(&path),
            "160000" => !modules.insert(path.clone()) || want.contains_key(&path),
            _ => bail!("git ls-tree gave an odd mode {mode}"),
        };
        if twice {
            bail!("commit {commit}'s tree names {} twice; refused", escape(&path));
        }
    }
    // Everything unpacked, by path below src.
    let mut found: Vec<(Vec<u8>, bool)> = Vec::new();
    let mut todo = vec![PathBuf::new()];
    while let Some(rel) = todo.pop() {
        for e in std::fs::read_dir(src.join(&rel))? {
            let e = e?;
            let r = rel.join(e.file_name());
            let kind = e.file_type()?;
            let key = r.as_os_str().as_bytes().to_vec();
            if kind.is_dir() && !modules.contains(&key) {
                todo.push(r);
            } else if kind.is_dir() {
                if std::fs::read_dir(src.join(&r))?.next().is_some() {
                    bail!("the export doesn't match commit {commit}: submodule {} isn't empty; refused", escape(&key));
                }
            } else if kind.is_file() || kind.is_symlink() {
                found.push((key, kind.is_symlink()));
            } else {
                bail!("the export doesn't match commit {commit}: {} is neither a file nor a link; refused", escape(&key));
            }
        }
    }
    // export-ignore on a submodule drops its empty folder.
    for m in &modules {
        if !std::fs::symlink_metadata(src.join(std::ffi::OsStr::from_bytes(m))).is_ok_and(|md| md.is_dir()) {
            bail!("the export doesn't match commit {commit}: submodule {} has no folder in the export (export-ignore can do that); refused", escape(m));
        }
    }
    for (path, link) in &found {
        match want.get(path) {
            Some((l, _)) if l == link => {}
            _ => bail!("the export doesn't match commit {commit}: {} isn't in its tree as it is (a .gitattributes can do that); refused", escape(path)),
        }
    }
    if found.len() != want.len() {
        let have: BTreeSet<&Vec<u8>> = found.iter().map(|(p, _)| p).collect();
        let gone = want.keys().find(|p| !have.contains(p)).map(|p| escape(p)).unwrap_or_default();
        bail!("the export doesn't match commit {commit}: {gone} is in its tree but not in the export (export-ignore can do that); refused");
    }
    // Each file's bytes, hashed as a blob with no filters: one git for every plain path (a
    // line each), and one for each link or path with a newline in it or a carriage return at
    // its end (git reads each line without one, so `f\r` would be hashed as `f`).
    let (many, few): (Vec<_>, Vec<_>) = found.iter().partition(|(p, link)| !link && !p.contains(&b'\n') && !p.ends_with(b"\r"));
    let mut paths = Vec::new();
    for (p, _) in &many {
        paths.extend_from_slice(src.join(std::ffi::OsStr::from_bytes(p)).as_os_str().as_bytes());
        paths.push(b'\n');
    }
    let mut c = git_cmd()
        .args(["hash-object", "--no-filters", "--stdin-paths"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("cannot run git hash-object")?;
    let mut input = c.stdin.take().expect("piped");
    let writer = std::thread::spawn(move || input.write_all(&paths));
    let mut ids = String::new();
    c.stdout.take().expect("piped").take(80 * many.len() as u64 + 80).read_to_string(&mut ids)?;
    let wrote = writer.join().map_err(|_| anyhow::anyhow!("hash-object's writer panicked"))?;
    if !c.wait()?.success() || wrote.is_err() || ids.lines().count() != many.len() {
        bail!("git hash-object of the export failed");
    }
    let mut got: Vec<(&Vec<u8>, String)> = many.iter().map(|(p, _)| p).zip(ids.lines().map(str::to_string)).collect();
    for (p, link) in &few {
        let full = src.join(std::ffi::OsStr::from_bytes(p));
        let bytes = if *link { std::fs::read_link(&full)?.into_os_string().into_vec() } else { std::fs::read(&full)? };
        got.push((p, blob_id(&git_cmd, &bytes)?));
    }
    for (path, id) in got {
        if id != want[path].1 {
            bail!("the export doesn't match commit {commit}: {} differs from its blob (export-subst can do that); refused", escape(path));
        }
    }
    Ok(())
}

/// The blob id git gives these bytes, in the mirror's own hash.
fn blob_id(git_cmd: &dyn Fn() -> Command, bytes: &[u8]) -> Result<String> {
    use std::io::Write;
    let mut c = git_cmd().args(["hash-object", "--no-filters", "--stdin"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn()?;
    let mut input = c.stdin.take().expect("piped");
    let data = bytes.to_vec();
    let writer = std::thread::spawn(move || input.write_all(&data));
    let mut out = String::new();
    c.stdout.take().expect("piped").take(200).read_to_string(&mut out)?;
    let wrote = writer.join().map_err(|_| anyhow::anyhow!("hash-object's writer panicked"))?;
    if !c.wait()?.success() {
        bail!("git hash-object failed");
    }
    wrote?;
    Ok(out.trim().to_string())
}

/// A path for a message: its bytes as text, controls escaped.
fn escape(path: &[u8]) -> String {
    gshank_core::rootfile::escape_line(path)
}

/// Run git and keep at most 4 MB of its output, so a huge blob can't fill memory.
fn git_out(mirror: &Path, args: &[&str], env: &BTreeMap<String, String>) -> Result<Vec<u8>> {
    let mut child = Command::new("git").args(&git(mirror)[1..]).args(args).env_clear().envs(env).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn()?;
    let mut out = child.stdout.take().expect("stdout was set to piped at spawn");
    let mut kept = Vec::new();
    (&mut out).take(MAX_GIT_OUTPUT).read_to_end(&mut kept)?;
    std::io::copy(&mut out, &mut std::io::sink())?;
    if !child.wait()?.success() {
        bail!("git {} failed", args.first().unwrap_or(&""));
    }
    Ok(kept)
}

/// Where a commit sits on `main`: [`Action::Lineage`]'s answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lineage {
    pub on_main: bool,
    pub main_gen: Option<u64>,
}

/// `commit` is on main's first-parent chain when main's first-parent count, less the commit's
/// own, steps back along that chain to exactly the commit. Three small answers from git, so a
/// long history is never read whole.
fn lineage(mirror: &Path, commit: &str, env: &BTreeMap<String, String>) -> Result<Lineage> {
    if !is_commit(commit) {
        bail!("not a commit id");
    }
    let count = |args: &[&str]| -> Result<u64> {
        let out = git_out(mirror, args, env)?;
        String::from_utf8_lossy(&out).trim().parse::<u64>().context("git rev-list --count")
    };
    let none = Lineage { on_main: false, main_gen: None };
    // No main at all (a repo whose branch is named otherwise): nothing is on it.
    if git_out(mirror, &["rev-parse", "--verify", "--quiet", "refs/heads/main^{commit}"], env).is_err() {
        return Ok(none);
    }
    let at_gen = count(&["rev-list", "--first-parent", "--count", commit])?;
    let main = count(&["rev-list", "--first-parent", "--count", "refs/heads/main"])?;
    if at_gen == 0 || at_gen > main {
        return Ok(none);
    }
    let skip = format!("--skip={}", main - at_gen);
    let at = git_out(mirror, &["rev-list", "--first-parent", &skip, "--max-count=1", "refs/heads/main"], env)?;
    if String::from_utf8_lossy(&at).trim() == commit { Ok(Lineage { on_main: true, main_gen: Some(at_gen) }) } else { Ok(none) }
}

/// One last-deployed commit, as [`Action::Bases`] found it in the mirror.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaseFound {
    pub last: String,
    /// The mirror has it as a commit.
    pub known: bool,
    /// It is an ancestor of the build's commit; none when it isn't known.
    pub ancestor: Option<bool>,
}

/// The largest diff, notes or subjects file [`Action::Bases`] keeps, and the most it keeps
/// in all (root's seal copies at most 2 GiB from a step).
pub const BASE_FILE_MAX: u64 = 64 << 20;
pub const BASE_FILES_MAX: u64 = 1 << 30;

/// `git -c core.attributesFile=/dev/null -c attr.tree=<empty tree> diff --text …`
/// (docs/cedar-releases.md §7): no attribute from the repo or anywhere else changes it.
fn base_diff_args(empty: &str, last: &str, commit: &str) -> Vec<String> {
    let attr = format!("attr.tree={empty}");
    ["-c", "core.attributesFile=/dev/null", "-c", &attr, "diff", "--text", "--no-color", "--no-ext-diff", "--no-textconv", "--submodule=short", "-M", last, commit, "--"]
        .map(String::from)
        .to_vec()
}

fn bases(mirror: &Path, commit: &str, lasts: &[String], dir: &Path, env: &BTreeMap<String, String>) -> Result<Vec<BaseFound>> {
    if !is_commit(commit) || lasts.iter().any(|l| !is_commit(l)) || lasts.windows(2).any(|w| w[0] >= w[1]) || lasts.len() > gshank_statement::MAX_LINE_ENVS {
        bail!("not a list of commit ids");
    }
    let empty = empty_tree(mirror, env)?;
    let mut budget = BASE_FILES_MAX;
    let mut found = Vec::new();
    for (i, last) in lasts.iter().enumerate() {
        let spec = format!("{last}^{{commit}}");
        if git_status(mirror, &["cat-file", "-e", &spec], env)? != Some(0) {
            found.push(BaseFound { last: last.clone(), known: false, ancestor: None });
            continue;
        }
        let ancestor = match git_status(mirror, &["merge-base", "--is-ancestor", last, commit], env)? {
            Some(0) => true,
            Some(1) => false,
            _ => bail!("git merge-base failed"),
        };
        let range = format!("{last}..{commit}");
        let files: [(&str, Vec<String>); 3] = [
            ("diff", base_diff_args(&empty, last, commit)),
            ("notes", ["log", "-z", "--no-color", "--no-decorate", "--no-show-signature", "--format=%H%n%B", &range, "--"].map(String::from).to_vec()),
            ("subjects", ["log", "--no-color", "--no-decorate", "--no-show-signature", "--format=%H %s", &range, "--"].map(String::from).to_vec()),
        ];
        for (what, args) in files {
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            let cap = BASE_FILE_MAX.min(budget);
            if let Some(n) = git_to_file(mirror, &args, env, &dir.join(format!("{what}-{i}")), cap)? {
                budget -= n;
            }
        }
        found.push(BaseFound { last: last.clone(), known: true, ancestor: Some(ancestor) });
    }
    Ok(found)
}

/// git's exit code (`None` if a signal ended it), its output thrown away.
fn git_status(mirror: &Path, args: &[&str], env: &BTreeMap<String, String>) -> Result<Option<i32>> {
    let s = Command::new("git").args(&git(mirror)[1..]).args(args).env_clear().envs(env).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status()?;
    Ok(s.code())
}

/// git's output into a new file `out`, made 0644, when it is at most `cap` bytes: its length.
/// Longer, the file is removed and `None` returned. git failing is an error.
fn git_to_file(mirror: &Path, args: &[&str], env: &BTreeMap<String, String>, out: &Path, cap: u64) -> Result<Option<u64>> {
    let mut child = Command::new("git").args(&git(mirror)[1..]).args(args).env_clear().envs(env).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn()?;
    let mut src = child.stdout.take().expect("stdout was set to piped at spawn");
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o644).custom_flags(O_NOFOLLOW).open(out)?;
    let n = std::io::copy(&mut (&mut src).take(cap + 1), &mut f)?;
    if n > cap {
        // Over the cap: stop git now, so one huge diff can't spend the step's time for every env.
        let _ = child.kill();
        let _ = child.wait();
        drop(f);
        std::fs::remove_file(out)?;
        return Ok(None);
    }
    std::io::copy(&mut src, &mut std::io::sink())?;
    let ok = child.wait()?.success();
    if !ok {
        drop(f);
        std::fs::remove_file(out)?;
        bail!("git {} failed", args.iter().find(|a| !a.starts_with('-') && !a.contains('=')).unwrap_or(&""));
    }
    f.sync_all()?;
    Ok(Some(n))
}

/// `git bundle create` refuses a bare commit id, so the commit gets a ref of its own for the
/// bundle's length (outside refs/heads and refs/tags, which the mirror's fetch prunes). The
/// file is made 0644 so the server can read it back.
fn bundle(mirror: &Path, commit: &str, out: &Path, env: &BTreeMap<String, String>) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if !is_commit(commit) {
        bail!("not a commit id");
    }
    let r = format!("refs/gshank-bundle/{commit}");
    git_out(mirror, &["update-ref", &r, commit], env)?;
    let made = git_out(mirror, &["bundle", "create", "--quiet", &out.display().to_string(), &r], env);
    let _ = git_out(mirror, &["update-ref", "-d", &r], env);
    made.context("git bundle create failed")?;
    std::fs::set_permissions(out, std::fs::Permissions::from_mode(0o644))?;
    Ok(())
}

/// A root step's script at `commit`, as `Changes` with that file, deploy/ and scripts/
/// (docs/root-step.md): fetched first like `root_bundle`, since no build may have fetched the
/// commit, then the diff from `from` (the last commit of this script sent to the host), or
/// the whole of them.
#[allow(clippy::too_many_arguments)]
pub fn script_changes(r: &dyn Runner, d: &Dirs, step: i64, project: &str, repo: &str, from: Option<&str>, commit: &str, path: &str) -> Result<Changes> {
    if !is_commit(commit) || from.is_some_and(|f| !is_commit(f)) || !gshank_statement::script_path_ok(path) {
        bail!("not a root step's commit and script");
    }
    let mirror = d.mirrors.join(format!("{project}.git"));
    // Named `rootscript-…`, not `<number>-…`: the build host stops `<number>-*` jobs as a build's own.
    let tag = format!("rootscript-{step}-{}", nonce()?);
    let mut env =
        BTreeMap::from([("PATH".to_string(), "/usr/bin:/bin".to_string()), ("LANG".to_string(), "C.UTF-8".to_string()), ("HOME".to_string(), d.cargo_home.display().to_string())]);
    git_env(&mut env);
    if let Some(c) = git_ssh_command(d, project, repo)? {
        env.insert("GIT_SSH_COMMAND".into(), c);
    }
    let job = |name: &str, action: Action, timeout_s: u64| -> Result<PathBuf> {
        let j = Job { who: Who::Fetch, action, env: env.clone(), timeout_s };
        if !run_step(r, d, &tag, name, j)?.ok {
            bail!("{name} failed for {project}");
        }
        Ok(d.step(&tag, name))
    };
    let run = |argv: Vec<String>| Action::Run { argv, cwd: d.mirrors.clone() };
    let m = mirror.display().to_string();
    let res = (|| -> Result<Changes> {
        job("init", run(vec!["git".into(), "init".into(), "--bare".into(), "--quiet".into(), m.clone()]), 600)?;
        job("private", run(vec!["chmod".into(), "0700".into(), m.clone()]), 600)?;
        let mut fetch = git(&mirror);
        fetch.extend(["fetch", "--prune", "--quiet", "--no-tags", "--", repo, "+refs/heads/*:refs/heads/*", "+refs/tags/*:refs/tags/*"].map(String::from));
        job("fetch", run(fetch), 600)?;
        let a = Action::ScriptDiff { mirror: mirror.clone(), from: from.map(str::to_string), to: commit.to_string(), path: path.to_string() };
        let dir = job("script", a, 120)?;
        Ok(serde_json::from_slice(&read_untrusted(&dir.join("changes.json"), 1 << 20)?)?)
    })();
    clean_tag(r, d, &tag);
    res
}

/// The bundle of `commit` for root step `step` (docs/root-step.md): the mirror fetched (as a
/// release build does), the commit required on a branch or tag, then bundled, as gshank-fetch.
pub fn root_bundle(r: &dyn Runner, d: &Dirs, step: i64, project: &str, repo: &str, commit: &str) -> Result<Vec<u8>> {
    if !is_commit(commit) {
        bail!("not a commit id");
    }
    let mirror = d.mirrors.join(format!("{project}.git"));
    // Named `rootstep-…`, not `<number>-…`: the build host stops `<number>-*` jobs as a build's own.
    let tag = format!("rootstep-{step}-{}", nonce()?);
    let mut env =
        BTreeMap::from([("PATH".to_string(), "/usr/bin:/bin".to_string()), ("LANG".to_string(), "C.UTF-8".to_string()), ("HOME".to_string(), d.cargo_home.display().to_string())]);
    git_env(&mut env);
    if let Some(c) = git_ssh_command(d, project, repo)? {
        env.insert("GIT_SSH_COMMAND".into(), c);
    }
    let job = |step: &str, action: Action| -> Result<PathBuf> {
        let j = Job { who: Who::Fetch, action, env: env.clone(), timeout_s: 600 };
        let r = run_step(r, d, &tag, step, j)?;
        if !r.ok {
            bail!("{step} failed for {project}");
        }
        Ok(d.step(&tag, step))
    };
    let run = |argv: Vec<String>| Action::Run { argv, cwd: d.mirrors.clone() };
    let m = mirror.display().to_string();
    let res = (|| -> Result<Vec<u8>> {
        job("init", run(vec!["git".into(), "init".into(), "--bare".into(), "--quiet".into(), m.clone()]))?;
        job("private", run(vec!["chmod".into(), "0700".into(), m.clone()]))?;
        let mut fetch = git(&mirror);
        fetch.extend(["fetch", "--prune", "--quiet", "--no-tags", "--", repo, "+refs/heads/*:refs/heads/*", "+refs/tags/*:refs/tags/*"].map(String::from));
        job("fetch", run(fetch))?;
        let mut reach = git(&mirror);
        reach.extend(["for-each-ref", "--count=1", "--format=reachable", "--contains", commit, "refs/heads", "refs/tags"].map(String::from));
        let reached = job("reach", run(reach)).and_then(|dir| read_untrusted(&dir.join("log"), 4096));
        if !reached.is_ok_and(|log| String::from_utf8_lossy(&log).lines().any(|l| l == "reachable")) {
            bail!("commit {commit} is not on any branch or tag of {project} (or does not exist)");
        }
        let dir = job("bundle", Action::Bundle { mirror: mirror.clone(), commit: commit.to_string() })?;
        read_untrusted(&dir.join("bundle"), MAX_ARTIFACT)
    })();
    clean_tag(r, d, &tag);
    res
}

fn is_commit(c: &str) -> bool {
    matches!(c.len(), 40 | 64) && c.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Cargo.lock at a commit: (name, versions) pairs. `Ok(empty)` only when there is no
/// Cargo.lock at all; a link, a submodule or an unreadable file is an error, shown to the approver.
/// Everything a release made from `commit` ships besides its binaries: `deploy/` and the
/// `include` paths of that commit's gshank.toml. These run or are read on the target, so the
/// approval page shows all of them. Only plain repo-relative paths are accepted, so no git
/// pathspec magic (`:(…)`, `:!`) can hide anything.
fn shipped_paths(mirror: &Path, commit: &str, env: &BTreeMap<String, String>) -> Result<Vec<String>> {
    let mut paths = vec!["deploy/".to_string()];
    let entry = git_out(mirror, &["ls-tree", commit, "--", "gshank.toml"], env)?;
    if entry.is_empty() {
        return Ok(paths);
    }
    let text = git_out(mirror, &["show", &format!("{commit}:gshank.toml")], env)?;
    let config = gshank_core::Config::parse(&String::from_utf8_lossy(&text)).map_err(|e| anyhow::anyhow!("gshank.toml at {} can't be read: {e:#}", &commit[..12]))?;
    for inc in config.release.include {
        let plain = !inc.is_empty()
            && !inc.starts_with('/')
            && !inc.starts_with(':')
            && inc.split('/').all(|c| c != ".." && c != ".")
            && !inc.chars().any(|c| c.is_control() || matches!(c, '*' | '?' | '[' | '\\'));
        if !plain {
            bail!("gshank.toml at {} includes {inc:?}, which isn't a plain repo path", &commit[..12]);
        }
        paths.push(inc);
    }
    Ok(paths)
}

fn lock_versions(mirror: &Path, commit: &str, env: &BTreeMap<String, String>) -> Result<BTreeMap<String, String>> {
    let entry = git_out(mirror, &["ls-tree", commit, "--", "Cargo.lock"], env)?;
    let entry = String::from_utf8_lossy(&entry);
    let Some(mode) = entry.split_whitespace().next() else { return Ok(BTreeMap::new()) };
    if mode != "100644" && mode != "100755" {
        bail!("Cargo.lock at {} is not a plain file (git mode {mode})", &commit[..12]);
    }
    let text = git_out(mirror, &["show", &format!("{commit}:Cargo.lock")], env)?;
    let v: toml::Value = toml::from_str(&String::from_utf8_lossy(&text)).map_err(|_| anyhow::anyhow!("Cargo.lock at {} can't be read", &commit[..12]))?;
    let short = |s: &str| s.chars().take(64).collect::<String>();
    let mut m = BTreeMap::new();
    for p in v.get("package").and_then(|p| p.as_array()).into_iter().flatten() {
        if let (Some(n), Some(ver)) = (p.get("name").and_then(|x| x.as_str()), p.get("version").and_then(|x| x.as_str())) {
            // Several versions of one crate: list them together (briefly).
            m.entry(short(n))
                .and_modify(|e: &mut String| {
                    if e.len() < 200 {
                        e.push_str(&format!(", {}", short(ver)))
                    }
                })
                .or_insert_with(|| short(ver));
        }
    }
    Ok(m)
}

/// git's empty tree, in this mirror's hash format.
fn empty_tree(mirror: &Path, env: &BTreeMap<String, String>) -> Result<String> {
    Ok(String::from_utf8_lossy(&git_out(mirror, &["hash-object", "-t", "tree", "/dev/null"], env)?).trim().to_string())
}

pub fn changes(mirror: &Path, from: Option<&str>, to: &str, env: &BTreeMap<String, String>) -> Result<Changes> {
    changes_in(mirror, from, to, None, env)
}

/// `changes`, or with `only`, the commits and that one path's diff (no dependencies).
fn changes_in(mirror: &Path, from: Option<&str>, to: &str, only: Option<&str>, env: &BTreeMap<String, String>) -> Result<Changes> {
    if !is_commit(to) || from.is_some_and(|f| !is_commit(f)) {
        bail!("not a commit id");
    }
    let range = match from {
        Some(f) => format!("{f}..{to}"),
        None => to.to_string(),
    };
    let log = git_out(mirror, &["log", "--no-decorate", "--max-count=201", "--format=%h%x09%s", &range, "--"], env)?;
    let mut commits: Vec<(String, String)> =
        String::from_utf8_lossy(&log).lines().filter_map(|l| l.split_once('\t').map(|(h, s)| (h.to_string(), s.chars().take(200).collect()))).collect();
    let commits_more = commits.len() > 200;
    commits.truncate(200);
    // A first release is compared with nothing: every script under deploy/ is new to the machine.
    let base = match from {
        Some(f) => f.to_string(),
        None => empty_tree(mirror, env)?,
    };
    // A root script's diff is shown as text whatever bytes it holds: git calls a file with a
    // NUL in it binary and prints one line, but bash still runs it.
    let opts: &[&str] = if only.is_some() {
        &["--no-color", "--no-ext-diff", "--no-textconv", "--no-renames", "--text"]
    } else {
        &["--no-color", "--no-ext-diff", "--no-textconv", "--no-renames"]
    };
    // What either release ships (a path dropped from `include` shows as removed). A root
    // script is shown with deploy/ and scripts/, the paths the host's own screen shows: the
    // script may source anything in them.
    let mut shipped = match only {
        Some(p) => vec!["deploy".to_string(), "scripts".to_string(), p.to_string()],
        None => shipped_paths(mirror, to, env)?,
    };
    if let (Some(f), None) = (from, only) {
        shipped.extend(shipped_paths(mirror, f, env)?);
    }
    shipped.sort();
    shipped.dedup();
    let mut args: Vec<&str> = vec!["diff"];
    args.extend(opts.iter().copied());
    args.extend([base.as_str(), to, "--"]);
    args.extend(shipped.iter().map(String::as_str));
    let diff = git_out(mirror, &args, env)?;
    let deploy_diff_truncated = diff.len() > 64 * 1024;
    let deploy_diff = String::from_utf8_lossy(&diff[..diff.len().min(64 * 1024)]).into_owned();
    let mut args: Vec<&str> = vec!["diff", "--numstat", "-z"];
    args.extend(opts.iter().copied());
    args.extend([base.as_str(), to, "--"]);
    args.extend(shipped.iter().map(String::as_str));
    let numstat = git_out(mirror, &args, env)?;
    let deploy_files = numstat
        .split(|b| *b == 0)
        .filter_map(|rec| {
            let rec = String::from_utf8_lossy(rec);
            let mut f = rec.splitn(3, '\t');
            let (a, d, path) = (f.next()?, f.next()?, f.next()?);
            Some((path.chars().take(300).collect(), a.parse().unwrap_or(0), d.parse().unwrap_or(0)))
        })
        .take(500)
        .collect();
    let mut dependencies = vec![];
    let mut dependencies_unknown = None;
    if let (Some(f), None) = (from, only) {
        match (lock_versions(mirror, f, env), lock_versions(mirror, to, env)) {
            (Ok(old), Ok(new)) => {
                for (name, v) in &new {
                    match old.get(name) {
                        Some(o) if o == v => {}
                        o => dependencies.push((name.clone(), o.cloned().unwrap_or_default(), v.clone())),
                    }
                }
                for (name, o) in &old {
                    if !new.contains_key(name) {
                        dependencies.push((name.clone(), o.clone(), String::new()));
                    }
                }
            }
            (Err(e), _) | (_, Err(e)) => dependencies_unknown = Some(format!("{e:#}")),
        }
    }
    let dependencies_more = dependencies.len().saturating_sub(500);
    dependencies.truncate(500);
    let branches = match only {
        Some(_) => None,
        None => Some(branches_containing(mirror, to, env)?),
    };
    Ok(Changes { commits, commits_more, deploy_diff, deploy_diff_truncated, deploy_files, dependencies, dependencies_more, dependencies_unknown, branches })
}

/// The mirror's branches (refs/heads) that contain `commit`, sorted with main first, at most 20,
/// each at most 200 characters of plain printable text.
fn branches_containing(mirror: &Path, commit: &str, env: &BTreeMap<String, String>) -> Result<Vec<String>> {
    let out = git_out(mirror, &["for-each-ref", "--format=%(refname)", "--contains", commit, "refs/heads"], env)?;
    let mut b: Vec<String> = String::from_utf8_lossy(&out)
        .lines()
        .filter_map(|l| l.strip_prefix("refs/heads/"))
        .filter(|n| !n.is_empty())
        // Shown on the page: a character that isn't plain printable text becomes '?', which no
        // ref name holds, so a mangled name can never read as main; dropping it instead could
        // leave an empty list and a false "no branch holds it".
        .map(|n| n.chars().take(200).map(|c| if c.is_ascii_graphic() { c } else { '?' }).collect::<String>())
        .collect();
    b.sort();
    // main first: it's the one the page asks about.
    if let Some(i) = b.iter().position(|n| n == "main") {
        let m = b.remove(i);
        b.insert(0, m);
    }
    b.truncate(20);
    Ok(b)
}

/// Work out `Changes` as gshank-fetch (the mirror's owner) and read the result safely.
pub fn release_changes(r: &dyn Runner, d: &Dirs, deployment: i64, project: &str, from: Option<&str>, to: &str) -> Result<Changes> {
    let mirror = d.mirrors.join(format!("{project}.git"));
    // Named `changes-…`, not `<number>-…`: the build host stops `<number>-*` jobs as a build's own.
    let tag = format!("changes-{deployment}-{}", nonce()?);
    let mut env = BTreeMap::from([("PATH".to_string(), "/usr/bin:/bin".to_string()), ("LANG".to_string(), "C.UTF-8".to_string())]);
    git_env(&mut env);
    let job = Job { who: Who::Fetch, action: Action::Changes { mirror, from: from.map(str::to_string), to: to.to_string() }, env, timeout_s: 120 };
    let res = run_step(r, d, &tag, "changes", job).and_then(|res| {
        if !res.ok {
            bail!("couldn't read the changes from the mirror");
        }
        Ok(serde_json::from_slice(&read_untrusted(&d.step(&tag, "changes").join("changes.json"), 1 << 20)?)?)
    });
    clean_tag(r, d, &tag);
    res
}

// --- Job folders and runners ---------------------------------------------------------------

/// A step or tag name that is a plain path component and a plain unit instance name. Project
/// names may hold `_`, which systemd accepts in an instance name.
fn plain_name(what: &str, n: &str) -> Result<()> {
    if n.is_empty() || n.len() > 128 || !n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        bail!("{what} {n:?} is not a plain name");
    }
    Ok(())
}

/// The folder `p`, the server's own: made with `mode` (and group `gid`) if missing, else
/// checked to be a plain folder the server owns. Modes are set on the open folder, whatever
/// the server's umask.
fn server_folder(p: &Path, mode: u32, gid: Option<u32>) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    match std::fs::DirBuilder::new().mode(0o700).create(p) {
        Ok(()) => {
            let f = std::fs::OpenOptions::new().read(true).custom_flags(O_NOFOLLOW | libc::O_DIRECTORY).open(p)?;
            if let Some(g) = gid {
                std::os::unix::fs::fchown(&f, None, Some(g))?;
            }
            f.set_permissions(std::fs::Permissions::from_mode(mode))?;
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let m = std::fs::symlink_metadata(p)?;
            // SAFETY: geteuid has no preconditions.
            if !m.is_dir() || m.uid() != unsafe { libc::geteuid() } {
                bail!("{} is not the server's own folder", p.display());
            }
            Ok(())
        }
        Err(e) => Err(e).with_context(|| format!("cannot make {}", p.display())),
    }
}

/// An operation's folders (docs/build-disk.md §3), made on its first step and checked on each
/// later one: `builds/<tag>` (0755: no job can add or rename anything in it), its `work/`
/// (1770, group gshank-work: both users' scratch) and `steps/<tag>` (0700: out of every job's
/// reach).
fn open_tag(d: &Dirs, tag: &str) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    plain_name("tag", tag)?;
    // The server makes builds/<tag>; root's seal takes it at the first step (root, group
    // gshank, 1775), and the server makes each job/ in it.
    let b = d.builds.join(tag);
    if std::fs::symlink_metadata(&b).is_ok_and(|m| m.is_dir() && m.uid() == 0) {
        return server_folder(&d.steps.join(tag), 0o700, None);
    }
    server_folder(&b, 0o755, None)?;
    // `work/` is root's: the seal makes it at the operation's first step (crate::seal).
    server_folder(&d.steps.join(tag), 0o700, None)
}

/// `job.json` written new into `dir` (never through a link), the server's alone (0600): root's
/// seal reads it at the step's start and replaces it with its own (crate::seal).
fn write_job_json(dir: &Path, job: &Job) -> Result<()> {
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(O_NOFOLLOW).open(dir.join("job.json")).context("job.json")?;
    std::io::Write::write_all(&mut f, &serde_json::to_vec_pretty(job)?)?;
    Ok(())
}

/// A fresh job folder (refused if anything is already there), 0700 with its `job.json`: the
/// server is in none of the job users' groups, so root's seal opens it to the job at the start
/// and gives it back at the end (crate::seal).
fn make_job_dir(dir: &Path, job: &Job) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().mode(0o700).create(dir).with_context(|| format!("job folder {} already exists", dir.display()))?;
    write_job_json(dir, job)
}

/// `from` renamed to `to`, refused if `to` exists (renameat2 with RENAME_NOREPLACE).
fn rename_new(from: &Path, to: &Path) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let c = |p: &Path| std::ffi::CString::new(p.as_os_str().as_bytes()).map_err(std::io::Error::other);
    let (f, t) = (c(from)?, c(to)?);
    // SAFETY: two NUL-terminated paths, resolved from the current folder as plain rename's are.
    if unsafe { libc::renameat2(libc::AT_FDCWD, f.as_ptr(), libc::AT_FDCWD, t.as_ptr(), libc::RENAME_NOREPLACE) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// The unit for `tag` was not at rest when it had to be: the tag is never started again
/// (docs/build-disk.md §3.2), and its folders are left until a later sweep.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Abandoned {
    pub unit: String,
    pub state: String,
}

impl std::fmt::Display for Abandoned {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} is {} rather than at rest, so its build folder is abandoned", self.unit, self.state)
    }
}

impl std::error::Error for Abandoned {}

/// Run one step of the operation `tag`: its folders made or checked, a fresh `job/`, the job's
/// TMPDIR in its `work/`, the runner's verdict, and then `job/` moved to `steps/<tag>/<step>`
/// (the same file system, so atomic), where no later job can touch it. A failed move fails the
/// step. An abandoned unit's folder is left where it is: its job may still be running.
pub fn run_step(r: &dyn Runner, d: &Dirs, tag: &str, step: &str, job: Job) -> Result<JobResult> {
    run_step_with(r, d, tag, step, job, None)
}

/// [`run_step`] for a release build's compile or test step, which waits for memory first when
/// the runner's lease is on; `say` goes to the build's log.
pub fn run_step_heavy(r: &dyn Runner, d: &Dirs, tag: &str, step: &str, job: Job, say: &mut dyn FnMut(&str)) -> Result<JobResult> {
    run_step_with(r, d, tag, step, job, Some(say))
}

fn run_step_with(r: &dyn Runner, d: &Dirs, tag: &str, step: &str, mut job: Job, heavy: Option<&mut dyn FnMut(&str)>) -> Result<JobResult> {
    plain_name("step", step)?;
    if !r.replays() {
        open_tag(d, tag)?;
    }
    let tmp = match job.who {
        Who::Fetch => "tmp-fetch",
        Who::Build => "tmp-build",
    };
    job.env.insert("TMPDIR".into(), d.work(tag).join(tmp).display().to_string());
    if let Some(res) = r.replay(d, tag, step, &job) {
        return res;
    }
    let dir = d.job(tag);
    make_job_dir(&dir, &job)?;
    let res = match heavy {
        Some(say) => r.run_heavy(d, tag, &job, say),
        None => r.run(d, tag, &job),
    };
    if res.as_ref().is_err_and(|e| e.downcast_ref::<Abandoned>().is_some()) {
        return res;
    }
    let done = d.step(tag, step);
    rename_new(&dir, &done).with_context(|| format!("cannot move {} to {}", dir.display(), done.display()))?;
    res
}

/// The end of an operation: its `work/` emptied and `builds/<tag>` removed, keeping
/// `steps/<tag>` (pruned after 14 days). The server removes only folders it made, never reading
/// inside a job's; whatever a job left there is removed by a clean job per user, each removing
/// what it owns. A failure is logged and left for the next sweep or prune.
pub fn clean_tag(r: &dyn Runner, d: &Dirs, tag: &str) {
    use std::os::unix::fs::MetadataExt;
    if r.replays() {
        return;
    }
    let gone = |p: &Path| match std::fs::remove_dir(p) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    };
    let work = d.work(tag);
    // The usual end of a poll or an audit: only its users' empty TMPDIRs.
    let quick = || -> std::io::Result<()> {
        for t in ["tmp-fetch", "tmp-build"] {
            let _ = gone(&work.join(t));
        }
        gone(&work)?;
        // Root's empty builds/<tag> in root's builds/: root's tmpfiles rule removes it.
        let b = d.builds.join(tag);
        if std::fs::symlink_metadata(&b).is_ok_and(|m| m.uid() == 0) && std::fs::read_dir(&b)?.next().is_none() {
            return Ok(());
        }
        gone(&b)
    };
    if quick().is_ok() {
        return;
    }
    for who in [Who::Build, Who::Fetch] {
        // Root's stop removes work/ once a clean step leaves it empty: no second clean then.
        if std::fs::symlink_metadata(&work).is_err() {
            break;
        }
        let name = if who == Who::Fetch { "clean-fetch" } else { "clean-build" };
        let step = match std::fs::symlink_metadata(d.step(tag, name)) {
            Err(_) => name.to_string(),
            Ok(_) => format!("{name}-{}", nonce().unwrap_or_default()),
        };
        let job = Job { who, action: Action::Clean { path: work.clone() }, env: BTreeMap::from([("PATH".into(), "/usr/bin:/bin".into())]), timeout_s: 600 };
        match run_step(r, d, tag, &step, job) {
            Ok(res) if res.ok => {}
            Ok(_) => eprintln!("gshank: {step} of {tag} failed; see {}", d.step(tag, &step).join("log").display()),
            Err(e) => eprintln!("gshank: {step} of {tag}: {e:#}"),
        }
    }
    if let Err(e) = quick() {
        eprintln!("gshank: cannot remove {}: {e}", d.builds.join(tag).display());
    }
}

/// Read a small file the server did not write, safely: never through a link, never from a
/// FIFO or device, at most `max` bytes.
pub fn read_untrusted(path: &Path, max: u64) -> Result<Vec<u8>> {
    let f = std::fs::OpenOptions::new().read(true).custom_flags(O_NOFOLLOW | O_NONBLOCK).open(path).with_context(|| format!("cannot open {}", path.display()))?;
    if !f.metadata()?.is_file() {
        bail!("{} is not a regular file", path.display());
    }
    let mut v = Vec::new();
    f.take(max + 1).read_to_end(&mut v)?;
    if v.len() as u64 > max {
        bail!("{} is larger than {max} bytes", path.display());
    }
    Ok(v)
}

/// The last `max` bytes of a file the server did not write, safely: never through a link,
/// never from a FIFO or device. A file bigger than `max` is not refused — only its tail is
/// read — so a huge log can't hide its ending.
pub fn read_tail(path: &Path, max: u64) -> Result<Vec<u8>> {
    let mut f = std::fs::OpenOptions::new().read(true).custom_flags(O_NOFOLLOW | O_NONBLOCK).open(path).with_context(|| format!("cannot open {}", path.display()))?;
    let m = f.metadata()?;
    if !m.is_file() {
        bail!("{} is not a regular file", path.display());
    }
    // A step could hardlink its log to a file a later step rewrites.
    if std::os::unix::fs::MetadataExt::nlink(&m) > 1 {
        bail!("{} has more than one link", path.display());
    }
    f.seek(std::io::SeekFrom::Start(m.len().saturating_sub(max)))?;
    let mut v = Vec::new();
    f.take(max).read_to_end(&mut v)?;
    Ok(v)
}

/// The most a tag's verdict file is read: one short line per step, a few dozen steps.
const MAX_RESULTS: u64 = 64 * 1024;

/// The complete (newline-ended) lines of a tag's verdict file; none if it is missing. A line
/// still being written is not counted.
fn verdict_lines(path: &Path) -> Result<Vec<String>> {
    match read_untrusted(path, MAX_RESULTS) {
        Ok(b) => Ok(String::from_utf8_lossy(&b).split_inclusive('\n').filter_map(|l| l.strip_suffix('\n')).map(str::to_string).collect()),
        // Not there yet: no lines. Told by the open's own error, not by a second look, which
        // could find the file root made in between and fail the step.
        Err(e) if e.chain().any(|c| c.downcast_ref::<std::io::Error>().is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound)) => Ok(vec![]),
        Err(e) => Err(e),
    }
}

/// Whether `e` is a refused read: root appends a verdict as root:root 0640 and only then gives
/// the file to group gshank, so for a moment the server can't read it.
fn denied(e: &anyhow::Error) -> bool {
    e.chain().any(|c| c.downcast_ref::<std::io::Error>().is_some_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied))
}

/// The verdict `line` gives a job that ran in `dir`: a timeout is reported the way the runner
/// saw it (a failed job, no records: it did not finish).
pub(crate) fn verdict(line: &str, dir: &Path) -> JobResult {
    let (ok, timed_out) = unit_verdict(line);
    if timed_out {
        return JobResult { ok: false, timed_out: true, records: vec![] };
    }
    JobResult { ok, timed_out: false, records: records_in(dir) }
}

/// Tests: run the job in-process as the current user. No sandbox, no second user, but the same
/// folders, and the verdict counted from `results/<tag>` as under systemd: this runner appends
/// the line the unit's `ExecStopPost=+` would.
pub struct Direct;

impl Runner for Direct {
    fn run(&self, d: &Dirs, tag: &str, job: &Job) -> Result<JobResult> {
        std::fs::create_dir_all(&d.results)?;
        let (l, ids) = (crate::seal::Layout::of(d), crate::seal::Ids::test());
        let dir = d.job(tag);
        // A unit's $INVOCATION_ID: 32 hex digits, new for each run.
        let inv = format!("{}{}{}", nonce()?, nonce()?, &nonce()?[..8]);
        // As the unit: root's seal first (a failed start runs no job), the job, then root's
        // stop, which writes the verdict line.
        let line = match crate::seal::start(&l, &ids, tag, job.who, &inv) {
            Err(e) => {
                eprintln!("gshank seal: {e:#}");
                ("".to_string(), "exit-code".to_string())
            }
            Ok(()) => match run_job(&dir) {
                Ok(code) => (code.to_string(), if code == 0 { "success" } else { "exit-code" }.to_string()),
                // run_job's own error (gshank's, not the log's): the only way this is a timeout.
                Err(e) if e.downcast_ref::<Timeout>().is_some() => (JOB_TIMEOUT_EXIT.to_string(), "exit-code".to_string()),
                Err(e) => return Err(e),
            },
        };
        let line = match crate::seal::stop(&l, &ids, tag, job.who, &inv, &line.0, &line.1) {
            Ok(line) => line,
            Err(e) => {
                eprintln!("gshank seal: {e:#}");
                crate::seal::SEAL_FAILED.to_string()
            }
        };
        Ok(verdict(&line, &dir))
    }
}

/// What [`Systemd`] asks of systemd, behind a seam so its counting and its checks can be
/// tested without it.
pub trait Ctl: Send + Sync {
    /// Queue a start (`systemctl start --no-block`).
    fn start(&self, unit: &str) -> Result<()>;
    /// Stop `units` (globs allowed), returning once they and all their processes are gone.
    fn stop(&self, units: &[String]);
    /// `systemctl show -P ActiveState`, or what went wrong.
    fn active_state(&self, unit: &str) -> String;
    /// The unit's state and how its `ExecStartPre` ended, if it has, in one
    /// `systemctl show`. The default knows no `ExecStartPre`.
    fn unit_status(&self, unit: &str) -> UnitStatus {
        UnitStatus { active: self.active_state(unit), start_pre: None }
    }
    /// Start a oneshot unit and wait for it to end (`systemctl start`): an error unless it
    /// ended well. The unit's own `TimeoutStartSec` bounds the wait.
    fn run_oneshot(&self, unit: &str) -> Result<()> {
        bail!("cannot run {unit} here")
    }
}

/// What `systemctl show -p ActiveState -p ExecStartPre` says of a unit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitStatus {
    pub active: String,
    /// How the unit's `ExecStartPre` ended this start; `None` while it runs, before it has run,
    /// or once systemd has forgotten it (a failed unit is unloaded soon after its stop-post:
    /// `CollectMode=inactive-or-failed`).
    pub start_pre: Option<ExecEnd>,
}

/// How a command of a unit ended, as systemd records it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecEnd {
    Exited(i32),
    /// Killed or dumped by this signal (systemd's name, such as `TERM`).
    Signal(String),
}

impl std::fmt::Display for ExecEnd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ExecEnd::Exited(c) => write!(f, "exit code {c}"),
            ExecEnd::Signal(s) => write!(f, "signal {s}"),
        }
    }
}

/// [`UnitStatus`] from `systemctl show -p ActiveState -p ExecStartPre` output: `ActiveState=…`
/// and `ExecStartPre={ path=… ; argv[]=… ; … ; pid=… ; code=exited ; status=75 }` (for a signal,
/// `code=killed ; status=15/TERM`). Before it ends, `code=(null)`: no end yet.
pub fn parse_unit_status(text: &str) -> UnitStatus {
    let mut st = UnitStatus { active: "unknown".into(), start_pre: None };
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("ActiveState=") {
            st.active = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("ExecStartPre=") {
            st.start_pre = exec_end(v);
        }
    }
    st
}

fn exec_end(v: &str) -> Option<ExecEnd> {
    // The last command's record (the unit has one); its fields are ` ; `-separated.
    let rec = v.rsplit('{').next()?.trim_end().trim_end_matches('}');
    let field = |k: &str| rec.split(" ; ").map(str::trim).find_map(|f| f.strip_prefix(k).and_then(|f| f.strip_prefix('=')));
    let status = field("status")?;
    match field("code")? {
        "exited" => status.parse().ok().map(ExecEnd::Exited),
        "killed" | "dumped" => Some(ExecEnd::Signal(status.split_once('/').map_or(status, |(_, s)| s).to_string())),
        _ => None,
    }
}

/// The real thing.
pub struct SystemCtl;

impl Ctl for SystemCtl {
    fn start(&self, unit: &str) -> Result<()> {
        let st = Command::new("/usr/bin/systemctl").args(["start", "--no-block", unit]).stdin(Stdio::null()).stdout(Stdio::null()).status()?;
        if !st.success() {
            bail!("cannot start {unit} ({st}); is the polkit rule installed?");
        }
        Ok(())
    }
    fn run_oneshot(&self, unit: &str) -> Result<()> {
        let st = Command::new("/usr/bin/systemctl").args(["start", unit]).stdin(Stdio::null()).stdout(Stdio::null()).status()?;
        if !st.success() {
            bail!("{unit} failed ({st}); see journalctl -u {unit}");
        }
        Ok(())
    }
    fn stop(&self, units: &[String]) {
        // Never the connection: under the build host, stdin and stdout are hub1's socket.
        let _ = Command::new("/usr/bin/systemctl").arg("stop").args(units).stdin(Stdio::null()).stdout(Stdio::null()).status();
    }
    fn active_state(&self, unit: &str) -> String {
        match Command::new("/usr/bin/systemctl").args(["show", "-P", "ActiveState", unit]).stdin(Stdio::null()).stderr(Stdio::null()).output() {
            Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).trim().to_string(),
            Ok(o) => format!("unknown ({})", o.status),
            Err(e) => format!("unknown ({e})"),
        }
    }
    fn unit_status(&self, unit: &str) -> UnitStatus {
        match Command::new("/usr/bin/systemctl").args(["show", "-p", "ActiveState", "-p", "ExecStartPre", unit]).stdin(Stdio::null()).stderr(Stdio::null()).output() {
            Ok(o) if o.status.success() => parse_unit_status(&String::from_utf8_lossy(&o.stdout)),
            Ok(o) => UnitStatus { active: format!("unknown ({})", o.status), start_pre: None },
            Err(e) => UnitStatus { active: format!("unknown ({e})"), start_pre: None },
        }
    }
}

/// Production: start the tag's template unit and wait for its verdict, appended by root to
/// `results/<tag>` (docs/build-disk.md §3.2). A tag's steps run one after another on the same
/// two instances, so a start is made only from rest, and its verdict is the first line after
/// those already there.
pub struct Systemd {
    ctl: Box<dyn Ctl>,
    /// Beyond a job's own timeout before the server stops its unit.
    margin: Duration,
    /// How long a unit may take to come to rest (its stop-post still running) before its tag
    /// is abandoned.
    settle: Duration,
    poll: Duration,
    abandoned: std::sync::Mutex<std::collections::BTreeSet<String>>,
    /// With `Unit`, a release build's compile and test steps run in
    /// `gshank-build-heavy@`, which leases its memory from the lease program before it starts.
    lease: MemoryLease,
    /// The heavy unit's `TimeoutStartSec`: how long its lease program's `admit` may wait.
    start_limit: Duration,
}

/// The template a heavy step runs in when the lease is on (docs/build-lease.md).
pub const HEAVY_TEMPLATE: &str = "gshank-build-heavy";
/// `gshank-build-heavy@.service`'s `TimeoutStartSec=1900s`: the lease program's `--max-wait 1800s`
/// and a little more.
pub const HEAVY_START_LIMIT: Duration = Duration::from_secs(1900);
/// The longest instance name the lease program takes in the unit's cgroup (its `[a-z0-9-]{1,40}`).
pub const HEAVY_TAG_MAX: usize = 40;
/// How often a heavy unit is looked at until its lease is decided: a refused start's
/// `ExecStartPre` status is readable only until systemd unloads the failed unit.
const START_POLL: Duration = Duration::from_millis(100);
/// How long a heavy unit may be down after a failed `ExecStartPre` with no verdict line before
/// the server reports the start failure itself (root's stop-post normally writes it at once).
const PRE_FAILED_GRACE: Duration = Duration::from_secs(5);
/// What the build's log says while the heavy unit waits for its lease.
pub const WAITING_FOR_MEMORY: &str = "waiting for memory (lease, 20G, up to 30 min)";

/// A heavy step's unit never got its memory lease: the lease program said no, or never answered.
/// Nothing in the build ran or failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoLease {
    pub why: String,
}

impl std::fmt::Display for NoLease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "no memory lease: {}. Nothing in the build failed; build it again later", self.why)
    }
}

impl std::error::Error for NoLease {}

/// A heavy step's unit failed before its job started, other than by the lease program's own refusals:
/// not a verdict on the code either.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotStarted {
    pub why: String,
}

impl std::fmt::Display for NotStarted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}; nothing in the build ran; tell greenshank", self.why)
    }
}

impl std::error::Error for NotStarted {}

/// A tag usable as a heavy unit's instance: at most 40 of `[a-z0-9-]` (the lease program's rule for
/// the cgroup it authorises). A release tag (`<build id>-<12 hex>`) always is.
pub fn heavy_tag_ok(tag: &str) -> bool {
    !tag.is_empty() && tag.len() <= HEAVY_TAG_MAX && tag.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

impl Default for Systemd {
    fn default() -> Self {
        Self::new()
    }
}

impl Systemd {
    pub fn new() -> Self {
        // The settle time covers TimeoutStopSec=5min, the cleanup's limit.
        Self::with(Box::new(SystemCtl), Duration::from_secs(120), Duration::from_secs(330), Duration::from_millis(500))
    }

    /// Tests: another `Ctl` and shorter waits.
    pub fn with(ctl: Box<dyn Ctl>, margin: Duration, settle: Duration, poll: Duration) -> Self {
        Self { ctl, margin, settle, poll, abandoned: Default::default(), lease: MemoryLease::Off, start_limit: HEAVY_START_LIMIT }
    }

    /// `[build] memory_lease`: `Unit` runs heavy steps in `gshank-build-heavy@`.
    pub fn leasing(mut self, lease: MemoryLease) -> Self {
        self.lease = lease;
        self
    }

    pub fn lease(&self) -> MemoryLease {
        self.lease
    }

    /// Tests: a shorter `TimeoutStartSec` for the heavy unit.
    pub fn start_limit(mut self, d: Duration) -> Self {
        self.start_limit = d;
        self
    }

    /// The tag's units: all three templates, whatever the lease setting, which share the tag's
    /// verdict file. A heavy unit started with the lease on may still be running after the
    /// setting is turned off and the server restarted: it must still count as not at rest (its
    /// job has the folder bound) and still be stopped. Without the template it is simply
    /// inactive.
    fn units(&self, tag: &str) -> Vec<String> {
        vec![format!("gshank-fetch@{tag}.service"), format!("gshank-build@{tag}.service"), format!("{HEAVY_TEMPLATE}@{tag}.service")]
    }

    /// Stop `units`, the heavy template's in a call of their own: before the install step its
    /// instances are neither loaded nor allowed by polkit, and their refusal must not touch the
    /// stop of the others.
    fn stop_units(&self, units: Vec<String>) {
        let heavy = format!("{HEAVY_TEMPLATE}@");
        let (h, other): (Vec<String>, Vec<String>) = units.into_iter().partition(|u| u.starts_with(&heavy));
        for set in [other, h] {
            if !set.is_empty() {
                self.ctl.stop(&set);
            }
        }
    }

    /// Before a start: the tag still usable, every one of its units at rest, and how many
    /// verdicts its file already holds (this start's is the next).
    fn ready(&self, d: &Dirs, tag: &str) -> Result<(PathBuf, usize)> {
        plain_name("tag", tag)?;
        if self.abandoned.lock().unwrap_or_else(|e| e.into_inner()).contains(tag) {
            bail!("the build folder {tag} was abandoned; it is not used again");
        }
        for u in self.units(tag) {
            self.at_rest(tag, &u)?;
        }
        // At rest, every earlier start has written its line: this start's is the next. A file
        // still unreadable then is retried briefly, never taken for an empty one.
        let result = d.results.join(tag);
        let mut tries = 0;
        let n = loop {
            match verdict_lines(&result) {
                Err(e) if denied(&e) && tries < 10 => tries += 1,
                r => break r?.len(),
            }
            std::thread::sleep(self.poll);
        };
        Ok((result, n))
    }

    /// This start's verdict line, if it is there yet.
    ///
    /// "<EXIT_STATUS> <SERVICE_RESULT>", appended by root: the unit's verdict, not the job's
    /// log. systemd kills a runaway unit at RuntimeMaxSec (3h30min) and reports
    /// SERVICE_RESULT=timeout, which is above the longest job timeout (a 3h test step), so the
    /// verdict is always systemd's own. A line counts only once it ends with a newline; before
    /// that it may be half-written, so it is read again. Unreadable is "no line yet": root is
    /// between its append and its chown, and a file the server can't read can't give it a
    /// stale line.
    fn verdict_now(result: &Path, n: usize) -> Result<Option<String>> {
        match verdict_lines(result) {
            Ok(mut lines) if lines.len() > n => Ok(Some(lines.swap_remove(n))),
            Ok(_) => Ok(None),
            Err(e) if denied(&e) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Stop `unit` after its job's time ran out: blocking, so it returns once the unit and all
    /// its processes are gone; its stop-post still writes this start's line. A unit that won't
    /// come to rest abandons the tag. The `Timeout` marker is the verdict; the context only says
    /// which unit.
    fn timed_out(&self, tag: &str, unit: &str, secs: u64) -> anyhow::Error {
        self.ctl.stop(&[unit.to_string()]);
        if let Err(e) = self.at_rest(tag, unit) {
            return e;
        }
        anyhow::Error::new(Timeout { secs }).context(format!("{unit} did not finish in time and was stopped"))
    }

    /// Why a heavy unit stopped before its job ran, from how its `ExecStartPre` (the lease program's
    /// `admit`) ended and the unit's result.
    fn start_failure(unit: &str, pre: Option<&ExecEnd>, result: &str, limit: Duration) -> anyhow::Error {
        if result == "timeout" {
            return NoLease { why: format!("the lease program gave no answer within {} s, the unit's start limit", limit.as_secs()) }.into();
        }
        match pre {
            Some(ExecEnd::Exited(0)) => NotStarted { why: format!("{unit} had its lease but its job did not start ({result})") }.into(),
            Some(ExecEnd::Exited(c)) => match gshank_core::lease::admit_refusal(*c) {
                Some(why) => NoLease { why: why.into() }.into(),
                None => NotStarted { why: format!("{unit} did not start: its ExecStartPre (the lease program's admit) ended with exit code {c}, which is not one of the lease program's own") }.into(),
            },
            Some(e) => NotStarted { why: format!("{unit} did not start: its ExecStartPre (the lease program's admit) ended with {e}") }.into(),
            // The job never ran and admit is the unit's only ExecStartPre, so its lease was not
            // granted; systemd unloads a failed unit ~140 ms after its stop-post (VM rig, 6 Dec),
            // often before the server's poll has read the code.
            None => NoLease {
                why: format!("{unit} stopped before its job started ({result}), and systemd unloaded it before the server read how its ExecStartPre ended. Most often that is the lease program's refusal: `journalctl -u {unit}` shows the code (75, 76, 79, 64 or 78 are the lease program's; anything else is the unit's own)"),
            }
            .into(),
        }
    }

    /// A heavy step in `gshank-build-heavy@<tag>`, whose `ExecStartPre` waits for a
    /// memory lease. While the unit is activating the build's log says it waits for
    /// memory; once its `ExecStartPre` has succeeded (or it is active), that it was granted,
    /// and the job's own time limit counts from then. A start that fails in `ExecStartPre` is
    /// [`NoLease`] for the lease program's own exits, [`NotStarted`] for anything else.
    fn run_in_heavy(&self, d: &Dirs, tag: &str, job: &Job, say: &mut dyn FnMut(&str)) -> Result<JobResult> {
        // Before anything starts: the lease program authorises by the unit's cgroup, and takes only
        // instance names it can key by.
        if !heavy_tag_ok(tag) {
            bail!("the build's tag {tag:?} is not at most {HEAVY_TAG_MAX} of [a-z0-9-], so the lease program could not lease by it; nothing started");
        }
        let unit = format!("{HEAVY_TEMPLATE}@{tag}.service");
        let (result, n) = self.ready(d, tag)?;
        self.ctl.start(&unit)?;
        let started = Instant::now();
        let mut waiting_said = false;
        let mut granted: Option<Instant> = None;
        // How its ExecStartPre ended, once seen: kept, as systemd forgets it with the unit.
        let mut pre: Option<ExecEnd> = None;
        // Since when the unit is down after a failed ExecStartPre with no verdict line yet.
        let mut down_since: Option<Instant> = None;
        loop {
            if granted.is_none() {
                let st = self.ctl.unit_status(&unit);
                if st.start_pre.is_some() {
                    pre = st.start_pre;
                }
                // Belt and braces: root's stop-post should write the line at once. If the unit
                // is down after a failed lease for a few seconds and still no line, say why
                // now rather than at the start limit.
                let pre_failed = pre.as_ref().is_some_and(|e| *e != ExecEnd::Exited(0));
                if pre_failed && (st.active == "inactive" || st.active == "failed") {
                    let since = *down_since.get_or_insert_with(Instant::now);
                    if since.elapsed() >= PRE_FAILED_GRACE.min(self.settle) && Self::verdict_now(&result, n)?.is_none() {
                        return Err(Self::start_failure(&unit, pre.as_ref(), "exit-code", self.start_limit));
                    }
                } else {
                    down_since = None;
                }
                if pre == Some(ExecEnd::Exited(0)) || st.active == "active" {
                    granted = Some(Instant::now());
                    say(&format!("memory granted after {} s", started.elapsed().as_secs()));
                } else if st.active == "activating" && pre.is_none() && !waiting_said {
                    waiting_said = true;
                    say(WAITING_FOR_MEMORY);
                }
            }
            if let Some(line) = Self::verdict_now(&result, n)? {
                // No exit status: the job never ran, so the unit failed before it (its
                // ExecStartPre, or its start limit). Read once more in case it was missed.
                let fields: Vec<&str> = line.split_whitespace().collect();
                let pre_failed = pre.as_ref().is_some_and(|e| *e != ExecEnd::Exited(0));
                if granted.is_none() && (pre_failed || fields.len() < 2) {
                    if pre.is_none() {
                        pre = self.ctl.unit_status(&unit).start_pre;
                    }
                    return Err(Self::start_failure(&unit, pre.as_ref(), fields.last().copied().unwrap_or(""), self.start_limit));
                }
                // Root's seal refused the step before the lease was asked for: a failed step.
                if granted.is_none() && line != crate::seal::SEAL_FAILED {
                    say(&format!("memory granted after {} s", started.elapsed().as_secs()));
                }
                return Ok(verdict(&line, &d.job(tag)));
            }
            match granted {
                Some(at) if at.elapsed() >= Duration::from_secs(job.timeout_s) + self.margin => {
                    return Err(self.timed_out(tag, &unit, job.timeout_s));
                }
                None if started.elapsed() >= self.start_limit + self.margin => {
                    // systemd should have ended the start by now; this is the server's own limit.
                    self.ctl.stop(std::slice::from_ref(&unit));
                    self.at_rest(tag, &unit)?;
                    return Err(NoLease { why: format!("no lease came in {} s", started.elapsed().as_secs()) }.into());
                }
                _ => {}
            }
            std::thread::sleep(if granted.is_some() { self.poll } else { self.poll.min(START_POLL) });
        }
    }

    /// Wait (up to `settle`) for `unit` to be inactive or failed; else abandon `tag`.
    fn at_rest(&self, tag: &str, unit: &str) -> Result<()> {
        let until = Instant::now() + self.settle;
        loop {
            let s = self.ctl.active_state(unit);
            if s == "inactive" || s == "failed" {
                return Ok(());
            }
            if Instant::now() >= until {
                self.abandoned.lock().unwrap_or_else(|e| e.into_inner()).insert(tag.to_string());
                return Err(Abandoned { unit: unit.to_string(), state: s }.into());
            }
            std::thread::sleep(self.poll);
        }
    }
}

impl Runner for Systemd {
    fn run(&self, d: &Dirs, tag: &str, job: &Job) -> Result<JobResult> {
        let unit = if job.who == Who::Fetch { format!("gshank-fetch@{tag}.service") } else { format!("gshank-build@{tag}.service") };
        let (result, n) = self.ready(d, tag)?;
        self.ctl.start(&unit)?;
        let deadline = Instant::now() + Duration::from_secs(job.timeout_s) + self.margin;
        loop {
            if let Some(line) = Self::verdict_now(&result, n)? {
                return Ok(verdict(&line, &d.job(tag)));
            }
            if Instant::now() >= deadline {
                return Err(self.timed_out(tag, &unit, job.timeout_s));
            }
            std::thread::sleep(self.poll);
        }
    }

    fn run_heavy(&self, d: &Dirs, tag: &str, job: &Job, say: &mut dyn FnMut(&str)) -> Result<JobResult> {
        if self.lease == MemoryLease::Unit && job.who == Who::Build { self.run_in_heavy(d, tag, job, say) } else { self.run(d, tag, job) }
    }

    /// Root's signer, where it is installed: the claims in `builds/<tag>/`, then
    /// `gshank-sign@<tag>.service` (a oneshot: `systemctl start` waits for it). The line it
    /// wrote is read back from root's `sealed/<tag>/` only to tell the build's log.
    fn sign(&self, d: &Dirs, tag: &str, req: &crate::line::LineRequest) -> Result<Option<Signed>> {
        if std::fs::symlink_metadata(crate::line::SIGN_UNIT_FILE).is_err() {
            return Ok(None);
        }
        let path = d.builds.join(tag).join(crate::line::REQUEST);
        let _ = std::fs::remove_file(&path);
        let written = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o644).custom_flags(O_NOFOLLOW).open(&path).and_then(|mut f| {
            // Readable by root's signer, which has no CAP_DAC_OVERRIDE: the server's umask
            // (0077 under its unit) would leave the file 0600.
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(std::fs::Permissions::from_mode(0o644))?;
            std::io::Write::write_all(&mut f, &serde_json::to_vec(req).map_err(std::io::Error::other)?)
        });
        let res = written.context("the line request").and_then(|()| self.ctl.run_oneshot(&format!("{}@{tag}.service", crate::line::SIGN_TEMPLATE)));
        // Gone before the clean, which wants builds/<tag> empty.
        let _ = std::fs::remove_file(&path);
        res?;
        let sealed = crate::seal::sealed_dir(&d.builds).join(tag);
        let text = String::from_utf8(read_untrusted(&sealed.join(crate::line::LINE), 64 * 1024).context("the signed line")?).context("the signed line")?;
        let sig = String::from_utf8(read_untrusted(&sealed.join(crate::line::SIG), 4096).context("the line's signature")?).context("the line's signature")?;
        let line = gshank_statement::BuildLine::parse(&text).map_err(|e| anyhow::anyhow!("the signed line: {e}"))?;
        let said = format!(
            "build line: signed by root (key {}): on main {}, {} jobs hashed, checks {}, {} envs ({} with a diff, {} with a test list at L)",
            line.key,
            line.main_gen.map_or("no".to_string(), |g| format!("yes (generation {g})")),
            line.jobs.trim_start_matches("sha256:").get(..12).unwrap_or_default(),
            if line.checks_ok { "all passed" } else { "not all passed" },
            line.bases.len(),
            line.bases.iter().filter(|b| b.diff.is_some()).count(),
            line.bases.iter().filter(|b| b.tests_base.is_some()).count(),
        );
        Ok(Some(Signed { line: text, sig, said }))
    }

    fn tag_at_rest(&self, tag: &str) -> Result<()> {
        for u in self.units(tag) {
            self.at_rest(tag, &u)?;
        }
        Ok(())
    }

    fn stop_all(&self) {
        self.stop_units(self.units("*"));
    }
    fn stop_jobs(&self, ids: &[&str]) {
        self.stop_units(ids.iter().flat_map(|i| self.units(i)).collect());
    }
}

// --- The pipeline --------------------------------------------------------------------------

/// Where release builds keep things (all under `/services/greenshank` in production; the
/// scratch on the build disk, docs/build-disk.md).
pub struct Dirs {
    /// Bare mirrors of each project's repo (gshank-fetch's): `<mirrors>/<project>.git`.
    pub mirrors: PathBuf,
    /// One folder per operation, made by the server: `<builds>/<tag>/work` (both users'
    /// scratch) and `<builds>/<tag>/job` (the step running now). A job sees only its own tag's.
    pub builds: PathBuf,
    /// Finished steps, the server's alone: `<steps>/<tag>/<step>`.
    pub steps: PathBuf,
    /// Root-owned; each unit's `ExecStopPost=+` appends a verdict line to `<results>/<tag>`.
    pub results: PathBuf,
    /// gshank-fetch's crate download cache. The build user only reads vendored copies.
    pub cargo_home: PathBuf,
    /// The folder holding the real `cargo` and `rustc`, root-owned (config::check_toolchain).
    pub toolchain: PathBuf,
    pub artifacts: PathBuf,
    /// `cargo deny` on every release build: (program, the owner's policy file).
    pub deny: Option<(PathBuf, PathBuf)>,
    /// The `cargo-nextest` program: a check step `test = "nextest"` with args runs through it.
    /// None: such a step is recorded `not run`.
    pub nextest: Option<PathBuf>,
    /// The hosts a release may fetch third-party files from; empty means fetching
    /// is off, and a release that asks to fetch fails.
    pub fetch_hosts: Vec<String>,
    /// The largest fetched file, in MiB.
    pub fetch_max_mb: u64,
    /// Name → path of the GPG public keyring (root-owned) for a fetch entry's `signed_by`
    ///: the server's keys, never keys in the repo.
    pub fetch_keys: std::collections::BTreeMap<String, PathBuf>,
    /// gshank-fetch's folder of deploy keys for private repos fetched over ssh, one per
    /// project, plus `known_hosts`.
    pub repo_keys: Option<PathBuf>,
    /// The `cargo-zigbuild` program, for aarch64 releases; both or neither with `zig`.
    pub zigbuild: Option<PathBuf>,
    /// The `zig` program, for aarch64 releases; both or neither with `zigbuild`.
    pub zig: Option<PathBuf>,
    /// Windows releases: cargo-xwin, the root-owned copy of Microsoft's libraries,
    /// and the zig put on the build's PATH, if any.
    pub xwin: Option<PathBuf>,
    pub xwin_cache: Option<PathBuf>,
    pub win_zig: Option<PathBuf>,
}

impl Dirs {
    /// The operation's scratch, shared by its two users.
    pub fn work(&self, tag: &str) -> PathBuf {
        self.builds.join(tag).join("work")
    }
    /// The folder of the step running now.
    pub fn job(&self, tag: &str) -> PathBuf {
        self.builds.join(tag).join("job")
    }
    /// A finished step's folder.
    pub fn step(&self, tag: &str, step: &str) -> PathBuf {
        self.steps.join(tag).join(step)
    }
}

/// One fetch entry from the release's `[release]` section. `to` is the only path in it and
/// it is re-checked by the server (`check_fetch`) before anything is downloaded; where the
/// file actually lands is worked out here, not by the export job.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct FetchSpec {
    url: String,
    sha256: String,
    /// Where the file sits in the release, relative to the source tree.
    to: String,
    #[serde(default)]
    checksums_url: Option<String>,
    #[serde(default)]
    checksums_sig_url: Option<String>,
    #[serde(default)]
    signed_by: Option<String>,
    #[serde(default)]
    gunzip_sha256: Option<String>,
    #[serde(default)]
    when: Option<String>,
}

/// What the export step wrote to release.json: the release's binaries, includes, fetch
/// entries, and its [deploy] lines. An extra field is refused (deny_unknown_fields) and the
/// fetch list is re-checked here, not just when it was written.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleaseSpec {
    binaries: Vec<String>,
    include: Vec<String>,
    #[serde(default)]
    fetch: Vec<FetchSpec>,
    #[serde(default)]
    root: Vec<gshank_core::RootSpec>,
    /// The release's build target; absent or null means the server's own.
    #[serde(default)]
    target: Option<String>,
    /// A Windows release's own build and test commands.
    #[serde(default)]
    build: Vec<String>,
    #[serde(default)]
    test: Vec<String>,
    /// False when the commit has no Cargo.toml: no Rust to vendor, check, build or test.
    #[serde(default = "yes")]
    cargo: bool,
    /// Such a release's own `run` steps from [build], run offline before it is packed.
    #[serde(default)]
    checks: Vec<KitCheck>,
    /// How many of its [build] steps aren't `run` steps (cargo, test, fmt, deny): skipped.
    #[serde(default)]
    skipped: usize,
    #[serde(default)]
    migrations: Option<String>,
    #[serde(default)]
    notes: Vec<String>,
    /// What defines passing (docs/cedar-releases.md §2): [`gshank_core::check_fingerprint`].
    #[serde(default)]
    check_fp: Option<String>,
    /// The project's check steps (`[build] steps`), run after its tests (docs/cedar-releases.md §1).
    #[serde(default)]
    steps: Vec<gshank_core::Step>,
    /// Whether the tree has its own deny policy: without one, its deny step is `not run`.
    #[serde(default)]
    deny_policy: bool,
    /// The cargo subcommands the tree's cargo config aliases: those steps are `not run`.
    #[serde(default)]
    aliased: Vec<String>,
}

/// One of the project's check steps as the release build ran it (docs/cedar-releases.md §1):
/// its label and `passed`, `failed`, `timed out`, `not run: <why>` or `covered: <by what>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckRun {
    pub step: String,
    pub result: String,
}

/// The most check steps a release build runs, and the longest each may take.
const OWN_STEPS_MAX: usize = 40;
const OWN_STEP_MAX_S: u64 = 3600;
/// The longest a recorded step label or result may be, in characters.
const CHECK_TEXT_MAX: usize = 200;

/// A recorded check, its texts made plain: control characters become spaces, and each is cut
/// to [`CHECK_TEXT_MAX`] characters (a `run` step's label is its whole command).
fn check_run(step: &str, result: &str) -> CheckRun {
    let plain = |t: &str| {
        let mut o: String = t.chars().map(|c| if c.is_control() { ' ' } else { c }).take(CHECK_TEXT_MAX).collect();
        if t.chars().count() > CHECK_TEXT_MAX {
            o.push('…');
        }
        o
    };
    CheckRun { step: plain(step), result: plain(result) }
}

/// Whether a recorded check is as [`check_run`] makes it (the build host's word is re-checked).
pub(crate) fn plain_check(r: &CheckRun) -> bool {
    [&r.step, &r.result].iter().all(|t| t.chars().count() <= CHECK_TEXT_MAX + 1 && !t.chars().any(char::is_control))
}

/// Why a check step's args aren't ones a release build runs, or None: only
/// args that choose what is built and how hard it is tested, never what is tested or where.
/// cargo and nextest take `--profile`, `--features`/`-F`, `--all-features`,
/// `--no-default-features`, `--release`, `--no-fail-fast`, `-j`/`--jobs` (1 to 64); nextest also
/// `--test-threads` (1 to 64) and `--retries` (0 to 5); build, check and clippy also
/// `--all-targets`, and clippy after `--` only `-D`/`-W`/`-A`/`-F` and a lint name. Anything
/// else (a filter, `--no-run`, `--manifest-path`, `-p`, `--config`, `--help`, test-binary args
/// after `--`) could make a step pass with nothing checked: refused.
fn own_args_refusal(kind: &gshank_core::StepKind, args: &[String]) -> Option<String> {
    use gshank_core::StepKind;
    let (nextest, cargo_sub) = match kind {
        StepKind::Test(_) => (true, "test"),
        StepKind::Cargo(sub) => (false, sub.as_str()),
        StepKind::Fmt | StepKind::Deny => return (!args.is_empty()).then(|| "this step takes no args".to_string()),
        StepKind::Run(_) => return None,
    };
    let word = |v: &str, extra: &[char]| !v.is_empty() && v.len() <= 200 && v.chars().all(|c| c.is_ascii_alphanumeric() || "_-".contains(c) || extra.contains(&c));
    let number = |v: &str, lo: u32, hi: u32| v.parse::<u32>().is_ok_and(|n| (lo..=hi).contains(&n));
    let refuse = |a: &str| Some(format!("its arg {} isn't one a release build runs", a.chars().filter(|c| !c.is_control()).take(64).collect::<String>()));
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            if cargo_sub != "clippy" {
                return refuse(a);
            }
            let rest = &args[i + 1..];
            let mut j = 0;
            while j < rest.len() {
                let (flag, lint) = match rest[j].as_str() {
                    f @ ("-D" | "-W" | "-A" | "-F") => {
                        j += 1;
                        (f, rest.get(j).map(String::as_str).unwrap_or(""))
                    }
                    f if f.len() > 2 && ["-D", "-W", "-A", "-F"].contains(&&f[..2]) => (&f[..2], &f[2..]),
                    f => return refuse(f),
                };
                if !word(lint, &[':']) {
                    return refuse(&format!("{flag} {lint}"));
                }
                j += 1;
            }
            return None;
        }
        // `--flag=value` and `--flag value` alike.
        let (flag, inline) = match a.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f, Some(v)),
            _ => (a, None),
        };
        let takes = |ok: &dyn Fn(&str) -> bool, i: &mut usize| -> bool {
            match inline {
                Some(v) => ok(v),
                None => {
                    *i += 1;
                    args.get(*i).is_some_and(|v| ok(v))
                }
            }
        };
        let fine = match flag {
            "--all-features" | "--no-default-features" | "--release" | "--no-fail-fast" if inline.is_none() => true,
            "--all-targets" if inline.is_none() && !nextest && cargo_sub != "doc" => true,
            "--profile" => takes(&|v| word(v, &[]), &mut i),
            "--features" | "-F" => takes(&|v| word(v, &['/', ',', ' ']), &mut i),
            "-j" | "--jobs" => takes(&|v| number(v, 1, 64), &mut i),
            "--test-threads" if nextest => takes(&|v| number(v, 1, 64), &mut i),
            "--retries" if nextest => takes(&|v| number(v, 0, 5), &mut i),
            _ => false,
        };
        if !fine {
            return refuse(a);
        }
        i += 1;
    }
    None
}

/// For each of release.json's check steps (the export job's user wrote them), why it won't
/// run, or None: more than [`OWN_STEPS_MAX`] of them, a timeout over [`OWN_STEP_MAX_S`] s, a
/// cargo subcommand gshank.toml doesn't allow, over 64 args or 4096 bytes a field or a NUL,
/// or env that names the build's own (PATH, HOME, TMPDIR, LD_*, GSHANK_*, RUSTC*, RUSTUP_*,
/// and cargo's home, target, build, source, registry, net and alias settings, NEXTEST_*), or args
/// [`own_args_refusal`] refuses. A refused step is
/// recorded `not run`, never fails the build: gshank.toml allows all of these.
fn own_step_refusals(steps: &[gshank_core::Step]) -> Vec<Option<String>> {
    use gshank_core::StepKind;
    if steps.len() > OWN_STEPS_MAX {
        return vec![Some(format!("over {OWN_STEPS_MAX} check steps, so none ran")); steps.len()];
    }
    let plain = |t: &str| t.len() <= 4096 && !t.contains('\0');
    let theirs = |k: &str| {
        ["PATH", "HOME", "TMPDIR", "CARGO_HOME", "CARGO_TARGET_DIR", "CARGO"].contains(&k)
            || ["LD_", "GSHANK_", "RUSTC", "RUSTUP_", "CARGO_BUILD_", "CARGO_SOURCE_", "CARGO_REGISTR", "CARGO_NET_", "CARGO_TARGET_", "CARGO_INSTALL_", "CARGO_ALIAS_", "NEXTEST_"]
                .iter()
                .any(|p| k.starts_with(p))
    };
    steps
        .iter()
        .map(|st| {
            let value = match &st.kind {
                StepKind::Cargo(sub) if !gshank_core::config::CARGO_SUBCOMMANDS.contains(&sub.as_str()) => return Some(format!("cargo {sub} isn't a check step")),
                StepKind::Cargo(sub) => sub.as_str(),
                StepKind::Test(x) | StepKind::Run(x) => x.as_str(),
                StepKind::Fmt | StepKind::Deny => "",
            };
            if let Some(why) = own_args_refusal(&st.kind, &st.args) {
                return Some(why);
            }
            if st.timeout_s == 0 || st.timeout_s > OWN_STEP_MAX_S {
                return Some(format!("a release build gives a check step 1 to {OWN_STEP_MAX_S} s"));
            }
            if !plain(value) || st.args.len() > 64 || !st.args.iter().all(|a| plain(a)) {
                return Some("over 64 args, over 4096 bytes, or a NUL".into());
            }
            for (k, v) in &st.env {
                if k.is_empty() || !k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') || theirs(k) || !plain(v) {
                    return Some(format!("its env sets {}, which the build sets itself", k.chars().filter(|c| !c.is_control()).take(64).collect::<String>()));
                }
            }
            None
        })
        .collect()
}

fn yes() -> bool {
    true
}

/// One `run` step of a release with no Cargo.toml, as the export job wrote it (untrusted).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct KitCheck {
    run: String,
    timeout: u64,
    #[serde(default)]
    env: BTreeMap<String, String>,
}

/// The most checks such a release may run, and the longest each may take.
const KIT_CHECKS_MAX: usize = 20;
const KIT_CHECK_MAX_S: u64 = 1800;

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Built {
    pub artifact: String,
    pub glibc: Option<(u32, u32)>,
    /// `rustc -vV`, so a later rebuild can use the same toolchain.
    pub toolchain: String,
    /// What the release tells the approver, from its `[deploy]` section: the migration
    /// line, if any, and the notes, one line each.
    pub migrations: Option<String>,
    pub notes: Vec<String>,
    /// Third-party files the release fetched, each checked against its pinned sha256.
    pub fetch: Vec<gshank_core::FetchRecord>,
    /// The stored artifact's whole-file sha256 and each file's. Worked out by the
    /// server that stores the artifact, from its own copy; never sent by a build host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<gshank_core::FileHash>,
    /// What defines passing (docs/cedar-releases.md §2): the check steps and the scripts their
    /// `run` steps name, as the export found them. None from a build host older than this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check_fp: Option<String>,
    /// The project's check steps as this build ran them (docs/cedar-releases.md §1). None from a
    /// build host older than this, or when the build ran none of them (aarch64, Windows).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checks: Option<Vec<CheckRun>>,
    /// Root's build line and its signature line (docs/cedar-signer-receiver.md §1b), as the
    /// build host's signer wrote them. A build host sends them only to a server that asked
    /// (an older one refuses fields it doesn't know); the server verifies them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_sig: Option<String>,
}

/// What root's signer gave a build: the line, its signature line, and a line for the log.
pub struct Signed {
    pub line: String,
    pub sig: String,
    pub said: String,
}

/// How a release build runs the project's tests. Per project, set by the owner on the
/// server, never from the repo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestSettings {
    /// The test step's time limit, in minutes (default 30, max 180).
    pub minutes: u32,
    /// How many jobs the tests run with: `CARGO_BUILD_JOBS` and `RUST_TEST_THREADS` (default 4,
    /// 1-64 accepted, at most `MAX_JOBS` used).
    pub jobs: u32,
    /// The tests' timezone, e.g. `Europe/London` (default `UTC`).
    pub tz: String,
}

impl Default for TestSettings {
    fn default() -> Self {
        Self::new(None, None, None)
    }
}

/// The cap on a build's parallel jobs: with no limit, cargo runs one job per core, and sixteen
/// C++ compiles at once have taken a build host's memory down.
pub const MAX_JOBS: u32 = 8;

impl TestSettings {
    /// Build the effective settings from the project's stored (nullable) values, replacing
    /// anything missing or out of range with the default. This is a safety net: the range
    /// and zone checks really happen when the owner sets them.
    pub fn new(minutes: Option<i64>, jobs: Option<i64>, tz: Option<String>) -> Self {
        Self {
            minutes: minutes.filter(|m| (1..=180).contains(m)).unwrap_or(30) as u32,
            jobs: jobs.filter(|j| (1..=64).contains(j)).unwrap_or(4).min(MAX_JOBS as i64) as u32,
            tz: tz.filter(|t| tz_ok(t)).unwrap_or_else(|| "UTC".into()),
        }
    }
}

/// A timezone name the owner may set: short, and only letters, digits, `/`, `_`, `+`, `-`
/// (covers `Europe/London`, `UTC`, `Asia/Kathmandu`, `Etc/GMT-2`).
pub fn tz_ok(t: &str) -> bool {
    (1..=64).contains(&t.len()) && t.bytes().all(|b| b.is_ascii_alphanumeric() || b"/_+-".contains(&b))
}

/// The lines of a failed test run worth showing: failed results, panics with up to 4 lines of
/// their message (the "panicked at" line itself names only the place), and failures (first 60,
/// invisible characters stripped, capped at 300 chars a line and 8 KB). Passing results are
/// left out: a workspace's many "test result: ok" lines pushed v0.3.0 build 45's failure out.
fn test_summary(log: &str) -> String {
    let mut lines = Vec::new();
    let mut message = 0;
    for l in log.lines() {
        if l.contains("panicked at") {
            message = 4;
        } else if message > 0 && !l.trim().is_empty() && !l.starts_with("note:") && !l.starts_with("test ") {
            message -= 1;
            lines.push(format!("  {l}"));
            continue;
        } else {
            message = 0;
        }
        if (l.contains("test result:") && !l.contains("test result: ok.")) || l.contains("panicked at") || l.contains("FAILED") || l.contains("error[") {
            lines.push(l.to_string());
        }
    }
    lines.truncate(60);
    gshank_core::text::summarize(&lines)
}

/// One advisory the owner accepts for one project: a line
/// `RUSTSEC-YYYY-NNNN <review-by YYYY-MM-DD> <reason>` in `advisories_file`, root's file that
/// the repo can't touch. Each line is the owner's approval, as deny.toml is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Accepted {
    pub id: String,
    pub review_by: String,
    pub reason: String,
}

/// A project's accepted advisories: `advisories/<project>` beside the owner's deny policy.
pub fn advisories_file(policy: &Path, project: &str) -> PathBuf {
    policy.with_file_name("advisories").join(project)
}

/// The accepted lines of `text` (blank lines and `#` comments skipped). A malformed line, a
/// repeated advisory, or one past its review-by date (`today` is `YYYY-MM-DD`, UTC) fails the
/// build, naming the line.
pub fn parse_accepted(text: &str, today: &str) -> Result<Vec<Accepted>> {
    let digits = |s: &str, n: usize| s.len() == n && s.bytes().all(|b| b.is_ascii_digit());
    let mut out: Vec<Accepted> = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let bad = |why: &str| anyhow::anyhow!("accepted advisories, line {}: {why} (want `RUSTSEC-YYYY-NNNN YYYY-MM-DD reason`)", n + 1);
        let mut it = l.splitn(3, ' ');
        let (id, date, reason) = (it.next().unwrap_or(""), it.next().unwrap_or(""), it.next().unwrap_or("").trim());
        let idp: Vec<&str> = id.split('-').collect();
        if !(idp.len() == 3 && idp[0] == "RUSTSEC" && digits(idp[1], 4) && digits(idp[2], 4)) {
            return Err(bad("not an advisory id"));
        }
        let dp: Vec<&str> = date.split('-').collect();
        let ok_date = dp.len() == 3
            && digits(dp[0], 4)
            && digits(dp[1], 2)
            && digits(dp[2], 2)
            && (1..=12).contains(&dp[1].parse::<u32>().unwrap_or(0))
            && (1..=31).contains(&dp[2].parse::<u32>().unwrap_or(0));
        if !ok_date {
            return Err(bad("no review-by date"));
        }
        if reason.is_empty() || reason.chars().any(char::is_control) {
            return Err(bad("no reason"));
        }
        if out.iter().any(|a| a.id == id) {
            return Err(bad(&format!("{id} is listed twice")));
        }
        if date < today {
            bail!("accepted advisories, line {}: {id} was due for review by {date}; the owner renews or removes it", n + 1);
        }
        out.push(Accepted { id: id.to_string(), review_by: date.to_string(), reason: reason.to_string() });
    }
    Ok(out)
}

/// The owner's policy with `ids` as its `[advisories] ignore` list, one per line (so cargo deny's
/// "advisory-not-detected" warning shows which one). A policy with an ignore list of its own,
/// or without exactly one `[advisories]` table, is refused rather than merged.
pub fn policy_with_ignores(policy: &str, ids: &[String]) -> Result<String> {
    let lines: Vec<&str> = policy.lines().collect();
    let at = lines.iter().position(|l| l.trim() == "[advisories]").context("the deny policy has no [advisories] table")?;
    if lines.iter().filter(|l| l.trim() == "[advisories]").count() != 1 || lines.iter().any(|l| l.trim_start().starts_with("ignore")) {
        bail!("the deny policy must have one [advisories] table and no ignore list of its own");
    }
    let mut out: Vec<String> = lines[..=at].iter().map(|l| l.to_string()).collect();
    out.push("ignore = [".into());
    out.extend(ids.iter().map(|i| format!("    {i:?},")));
    out.push("]".into());
    out.extend(lines[at + 1..].iter().map(|l| l.to_string()));
    Ok(out.join("\n") + "\n")
}

/// The accepted advisories cargo deny didn't meet in this build (its "advisory-not-detected"
/// warnings, each followed within a few lines by the id it is about).
pub fn stale_advisories(log: &str) -> Vec<String> {
    let lines: Vec<&str> = log.lines().collect();
    let mut out = Vec::new();
    for (i, l) in lines.iter().enumerate() {
        if l.contains("advisory-not-detected") {
            for m in lines[i + 1..lines.len().min(i + 6)].iter() {
                if let Some(p) = m.find("RUSTSEC-") {
                    let id: String = m[p..].chars().take(17).collect();
                    if !out.contains(&id) {
                        out.push(id);
                    }
                    break;
                }
            }
        }
    }
    out
}

/// The vendor step's follow-up (run as gshank-fetch, who owns the vendored files): crate
/// tarballs keep their own modes, and some ship files only their owner may read (fnv 1.0.7:
/// 0640), which the build user, another account, then can't open. Everyone may read every
/// vendored file and folder; no one but the owner may write. `chmod -R` doesn't follow links.
pub fn vendor_links_argv(registry_src: &Path) -> Vec<String> {
    let script = "[ ! -e \"$1\" ] || { l=$(find \"$1\" -type l -print -quit) && [ -z \"$l\" ]; } || { echo \"a crate's source holds a link: $l\"; exit 1; }";
    vec!["/bin/sh".into(), "-c".into(), script.into(), "sh".into(), registry_src.display().to_string()]
}

/// See `vendor_links_argv`'s step: everyone may read every vendored file once no crate holds a link.
pub fn vendor_modes_argv(vendor: &Path) -> Vec<String> {
    vec!["chmod".into(), "-R".into(), "go+rX,go-w".into(), vendor.display().to_string()]
}

/// The `--config` overrides every cargo build gets (releases build): pin crates.io to the
/// vendored crates and strip debug info (function names stay, so backtraces still read and
/// releases stay small). Command-line config beats the repo's own [profile.release] and any
/// source replacement in its .cargo/config.toml.
/// The build host's own target triple, as cargo names it.
const HOST_TRIPLE: &str = if cfg!(target_arch = "aarch64") { "aarch64-unknown-linux-gnu" } else { "x86_64-unknown-linux-gnu" };

/// Test binaries run as themselves: a committed `.cargo/config.toml`
/// `[target.<triple>]` or `[target.'cfg(…)']` `runner = "true"` would otherwise make every
/// test "pass" without running. `/usr/bin/env` just runs the binary it is given.
pub fn runner_cfg() -> Vec<String> {
    vec!["--config".into(), format!("target.{HOST_TRIPLE}.runner=\"/usr/bin/env\"")]
}

pub fn vendored_cfg(vendor: &Path) -> Vec<String> {
    vec![
        "--config".into(),
        "source.crates-io.replace-with=\"gshank-vendored\"".into(),
        "--config".into(),
        format!("source.gshank-vendored.directory=\"{}\"", vendor.display()),
        "--config".into(),
        "profile.release.strip=\"debuginfo\"".into(),
    ]
}

/// The build step's command line for `release_target`: `cargo build` for the native one,
/// `cargo-zigbuild zigbuild` for aarch64. `zigbuild` is used only for the
/// aarch64 target, so it may be absent when it is not needed. The vendored-dependency and
/// target-dir `--config` overrides are in both, so the cross build vendors exactly what the
/// native one does and builds into the same folders.
pub fn build_argv(release_target: &str, cargo: &str, zigbuild: Option<&Path>, vendor: &Path, target_dir: &Path) -> Vec<String> {
    let mut cfg = vendored_cfg(vendor);
    cfg.extend(["--config".into(), format!("build.target-dir=\"{}\"", target_dir.display())]);
    if release_target == gshank_core::config::TARGET_AARCH64 {
        // The `.2.36` on the triple tells cargo-zigbuild which glibc to link against.
        let mut v = vec![
            zigbuild.expect("an aarch64 build was checked for a zigbuild path").display().to_string(),
            "zigbuild".into(),
            "--release".into(),
            "--locked".into(),
            "--offline".into(),
            "--target".into(),
            release_target.into(),
        ];
        v.extend(cfg);
        v
    } else {
        let mut v = vec![cargo.into(), "build".into(), "--release".into(), "--locked".into(), "--offline".into()];
        v.extend(cfg);
        v
    }
}

/// A folder the build may read but nothing but root may change (the Windows build's copy of Microsoft's
/// libraries): it and every folder above it a real folder, root's, with no group or other write.
pub(crate) fn check_root_folder(p: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    if !p.is_absolute() {
        bail!("{} is not an absolute path", p.display());
    }
    for a in p.ancestors() {
        let m = std::fs::symlink_metadata(a).with_context(|| format!("cannot read {}", a.display()))?;
        if !m.is_dir() || m.uid() != 0 || m.mode() & 0o022 != 0 {
            bail!("{} must be a folder of root's, writable only by root", a.display());
        }
    }
    Ok(())
}

pub(crate) fn nonce() -> Result<String> {
    let mut b = [0u8; 6];
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b)).context("/dev/urandom")?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

/// Build `commit` of `project` (from `repo`) as a release. `say` gets a line per step.
/// Build `commit` of `project` as the release named `release`. The build sees
/// `GSHANK_RELEASE` and `GSHANK_COMMIT`, so a project can build them into its version
/// string and its health check can report exactly what is running.
#[allow(clippy::too_many_arguments)] // each is a distinct fact about the build
pub fn release_build(r: &dyn Runner, d: &Dirs, build_id: i64, project: &str, repo: &str, commit: &str, release: &str, test: &TestSettings, say: impl FnMut(&str)) -> Result<Built> {
    release_build_with(r, d, build_id, project, repo, commit, release, test, &[], say)
}

/// [`release_build`] with each env's last-deployed commit (`bases`, checked with
/// [`crate::line::bases_ok`]): root's line then binds the diff, notes and subjects from each.
#[allow(clippy::too_many_arguments)] // as release_build
pub fn release_build_with(
    r: &dyn Runner,
    d: &Dirs,
    build_id: i64,
    project: &str,
    repo: &str,
    commit: &str,
    release: &str,
    test: &TestSettings,
    bases: &[crate::line::Base],
    say: impl FnMut(&str),
) -> Result<Built> {
    let tag = format!("{build_id}-{}", nonce()?);
    release_build_at(r, d, &tag, build_id, project, repo, commit, release, test, bases, say)
}

/// [`release_build`] as operation `tag`: root's signer replays a build under the tag it ran as.
#[allow(clippy::too_many_arguments)] // as release_build
pub fn release_build_at(
    r: &dyn Runner,
    d: &Dirs,
    tag: &str,
    build_id: i64,
    project: &str,
    repo: &str,
    commit: &str,
    release: &str,
    test: &TestSettings,
    bases: &[crate::line::Base],
    mut say: impl FnMut(&str),
) -> Result<Built> {
    if !crate::line::bases_ok(bases) {
        bail!("not a list of envs and commits this build takes");
    }
    let tag = tag.to_string();
    let mirror = d.mirrors.join(format!("{project}.git"));
    // The build's own scratch (docs/build-disk.md §3): `export/` is gshank-fetch's (made by the
    // export step, 0755), so no build-user step can plant anything in it before a later fetch
    // step writes there; `out/` is gshank-build's.
    let work = d.work(&tag);
    let export_dir = work.join("export");
    let src = export_dir.join("src");
    let vendor = export_dir.join("vendor");
    let out_dir = work.join("out");
    let target = out_dir.join("target");
    let toolchain = d.toolchain.display().to_string();
    let path_var = format!("{toolchain}:/usr/bin:/bin");
    let cargo = d.toolchain.join("cargo").display().to_string();
    let rustc = d.toolchain.join("rustc").display().to_string();

    let base_env = |who: Who| {
        let mut e = BTreeMap::from([("PATH".to_string(), path_var.clone()), ("LANG".to_string(), "C.UTF-8".to_string())]);
        git_env(&mut e);
        // Never a wrapper or another compiler from the repo's .cargo/config.toml.
        e.insert("RUSTC".into(), rustc.clone());
        e.insert("RUSTC_WRAPPER".into(), String::new());
        e.insert("RUSTC_WORKSPACE_WRAPPER".into(), String::new());
        e.insert("CARGO_NET_GIT_FETCH_WITH_CLI".into(), "false".into());
        match who {
            Who::Fetch => {
                e.insert("HOME".into(), d.cargo_home.display().to_string());
                e.insert("CARGO_HOME".into(), d.cargo_home.display().to_string());
            }
            Who::Build => {
                e.insert("HOME".into(), out_dir.display().to_string());
                e.insert("CARGO_HOME".into(), out_dir.join("cargo-home").display().to_string());
            }
        }
        e
    };
    // A finished step's folder, where the server reads what it left.
    let done = |step: &str| d.step(&tag, step);
    // A step's verdict is the runner's, never the log's (the log is the job's). On a
    // timeout the step fails with the `Timeout` marker so the caller can tell.
    let step_env = |name: &str, who: Who, action: Action, timeout_s: u64, extra: &[(&str, &str)], say: &mut dyn FnMut(&str)| -> Result<JobResult> {
        say(&format!("{name} ({})", if who == Who::Fetch { "gshank-fetch, network" } else { "gshank-build, no network" }));
        let mut env = base_env(who);
        for (k, v) in extra {
            env.insert(k.to_string(), v.to_string());
        }
        let job = Job { who, action, env, timeout_s };
        // Only the steps that compile and test the project's code wait for memory; the
        // small steps around them never wait behind a whole build's lease.
        let r = if who == Who::Build && (matches!(name, "build" | "test") || name.starts_with("own-build-")) {
            run_step_heavy(r, d, &tag, name, job, say)?
        } else {
            run_step(r, d, &tag, name, job)?
        };
        if !r.ok {
            if r.timed_out {
                bail!(Timeout { secs: timeout_s });
            }
            let log = match read_tail(&done(name).join("log"), 64 * 1024) {
                Ok(b) => b,
                Err(e) => bail!("{name} failed: log unreadable: {e}"),
            };
            // The last 15 lines, oldest first: the end of the log, in the order written.
            let lines: Vec<String> = String::from_utf8_lossy(&log).lines().map(str::to_string).collect();
            bail!("{name} failed:\n{}", gshank_core::text::summarize(&lines[lines.len().saturating_sub(15)..]));
        }
        Ok(r)
    };
    let step = |name: &str, who: Who, action: Action, timeout_s: u64, say: &mut dyn FnMut(&str)| -> Result<()> { step_env(name, who, action, timeout_s, &[], say).map(|_| ()) };
    let m = mirror.display().to_string();
    let run = |argv: Vec<String>, cwd: &Path| Action::Run { argv, cwd: cwd.to_path_buf() };

    let result = (|| -> Result<Built> {
        // 1. Mirror: branches and tags only, never other refs (pull requests from strangers).
        // A repo over ssh needs its deploy key's folder: refuse before touching anything.
        let ssh = git_ssh_command(d, project, repo)?;
        // The server sees only that the mirror exists (mirrors/ is 0711): a private repo's
        // history is gshank-fetch's alone, so the mirror is 0700 every time.
        // Every time: `git init --bare` on an existing mirror is harmless, and it repairs one
        // a crash left half-made.
        step("init", Who::Fetch, run(vec!["git".into(), "init".into(), "--bare".into(), "--quiet".into(), m.clone()], &d.mirrors), 60, &mut say)?;
        step("private", Who::Fetch, run(vec!["chmod".into(), "0700".into(), m.clone()], &d.mirrors), 60, &mut say)?;
        let mut fetch = git(&mirror);
        fetch.extend(["fetch", "--prune", "--quiet", "--no-tags", "--", repo, "+refs/heads/*:refs/heads/*", "+refs/tags/*:refs/tags/*"].map(String::from));
        let ssh_env: Vec<(&str, &str)> = ssh.as_deref().map(|c| ("GIT_SSH_COMMAND", c)).into_iter().collect();
        step_env("fetch", Who::Fetch, run(fetch, &d.mirrors), 600, &ssh_env, &mut say)?;
        // 2. The commit must be on a branch or a release tag.
        let mut reach = git(&mirror);
        reach.extend(["for-each-ref", "--count=1", "--format=reachable", "--contains", commit, "refs/heads", "refs/tags"].map(String::from));
        // Only branches and tags are fetched, so a commit on neither isn't even known here.
        if step("reach", Who::Fetch, run(reach, &d.mirrors), 120, &mut say).is_err() {
            bail!("commit {commit} is not on any branch or tag of {project} (or does not exist)");
        }
        let log = read_untrusted(&done("reach").join("log"), 4096)?;
        if !String::from_utf8_lossy(&log).lines().any(|l| l == "reachable") {
            bail!("commit {commit} is not on any branch or tag of {project}");
        }
        // 2a. Where the commit sits on main, for root's build line (the signer reads root's
        //     copy of lineage.json; the server doesn't use it).
        step("lineage", Who::Fetch, Action::Lineage { mirror: mirror.clone(), commit: commit.to_string() }, 120, &mut say)?;
        // 2b. From each commit last deployed to an env, the diff, notes and subjects to this
        //     one, for root's line (the signer hashes root's copies). Never fails the build:
        //     a failure leaves them out, and the line says none.
        let mut lasts: Vec<String> = bases.iter().filter_map(|b| b.last.clone()).collect();
        lasts.sort();
        lasts.dedup();
        if !lasts.is_empty() && step("bases", Who::Fetch, Action::Bases { mirror: mirror.clone(), commit: commit.to_string(), lasts }, 600, &mut say).is_err() {
            say("bases: none (the line goes without each env's diff, notes and subjects)");
        }
        // 3. Export the commit's tree (network; no repo code).
        step("export", Who::Fetch, Action::Export { mirror: mirror.clone(), commit: commit.to_string(), dest: export_dir.clone() }, 300, &mut say)?;
        // 3a. Read the release's [release] section from release.json, which the export job's
        //     user wrote — so it is untrusted and checked the same way gshank.toml is. The
        //     fetch list (deploy-model §2 "Fetched") is re-checked before anything is
        //     downloaded, and a server with no fetch hosts refuses to build a release that
        //     asks for one, up front.
        let spec: ReleaseSpec = serde_json::from_slice(&read_untrusted(&done("export").join("release.json"), 64 * 1024)?).context("release.json")?;
        gshank_core::Deploy::check(spec.migrations.as_deref(), &spec.notes).with_context(|| "release.json")?;
        if spec.check_fp.as_deref().is_some_and(|f| f.len() != 64 || !f.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())) {
            bail!("release.json: check_fp is not a sha256 in lowercase hex");
        }
        let spec_release = gshank_core::Release {
            binaries: spec.binaries.clone(),
            include: spec.include.clone(),
            fetch: spec
                .fetch
                .iter()
                .map(|f| gshank_core::FetchEntry {
                    url: f.url.clone(),
                    sha256: f.sha256.clone(),
                    to: f.to.clone(),
                    checksums_url: f.checksums_url.clone(),
                    checksums_sig_url: f.checksums_sig_url.clone(),
                    signed_by: f.signed_by.clone(),
                    gunzip_sha256: f.gunzip_sha256.clone(),
                    when: f.when.clone(),
                })
                .collect(),
            root: spec.root.clone(),
            target: spec.target.clone(),
            build: spec.build.clone(),
            test: spec.test.clone(),
        };
        spec_release.check_commands().with_context(|| "release.json")?;
        spec_release.check_fetch().with_context(|| "release.json")?;
        spec_release.check_root().with_context(|| "release.json")?;
        // The root files are read now, before vendor, deny or any repo code: their hashes
        // come from the committed tree, so a build script that rewrites a root file makes
        // the build fail later, at `check_root`.
        let root = crate::package::root_list(&src, &spec_release.root)?;
        if !spec.fetch.is_empty() && d.fetch_hosts.is_empty() {
            bail!(
                "this release asks to fetch {} from the internet, but this server has no fetch hosts: set fetch_hosts in the build host's settings (build-host.toml)",
                spec.fetch[0].url
            );
        }
        // A signature check runs only against a key the owner named in the server's own
        // settings: a release that asks for a key the server does not have is refused up
        // front, before anything is downloaded.
        for e in &spec.fetch {
            if let Some(k) = &e.signed_by
                && !d.fetch_keys.contains_key(k)
            {
                bail!("this release asks for key {k}; the server has no key by that name: add it to [build] fetch_keys in server.toml");
            }
        }
        // 3c. The release's build target: the build host's own when unset, re-checked here
        //     like the rest of release.json. An aarch64 build needs the cross tools the
        //     owner set in server.toml; without them the build is refused up front.
        let release_target = spec.target.clone().unwrap_or_else(|| gshank_core::config::TARGET_X86_64.to_string());
        gshank_core::config::check_target(&release_target).with_context(|| "release.json")?;
        let cross = release_target == gshank_core::config::TARGET_AARCH64;
        if cross && (d.zigbuild.is_none() || d.zig.is_none()) {
            bail!("this release builds for aarch64; set [build] zigbuild and zig in server.toml");
        }
        // Windows (docs/windows-builds.md): the project's own build command through
        // cargo-xwin, against root's complete copy of Microsoft's libraries.
        let win = release_target == gshank_core::config::TARGET_WINDOWS;
        let win_tools = if win {
            let (Some(xwin), Some(cache)) = (d.xwin.clone(), d.xwin_cache.clone()) else {
                bail!("this release builds for Windows; set [build] xwin and xwin_cache in the build host's settings");
            };
            if !root.is_empty() {
                bail!("a Windows release has no machine to install root files on: remove its [[root]] entries");
            }
            Some((xwin, cache))
        } else {
            None
        };
        // A release with no Cargo.toml ships files only (`include` and `deploy/`), so it
        // has nothing to vendor, check with cargo deny, compile or test: it runs its own
        // `run` checks offline in a copy of the tree, and is packed from the commit's tree.
        let kit = !spec.cargo;
        if kit {
            if !spec.binaries.is_empty() {
                bail!("this release lists binaries, but its commit has no Cargo.toml to build them from");
            }
            if spec.target.is_some() || !spec.build.is_empty() || !spec.test.is_empty() {
                bail!("a release with no Cargo.toml has no build target or build commands: remove [release] target, build and test");
            }
            if spec.checks.len() > KIT_CHECKS_MAX {
                bail!("a release with no Cargo.toml runs at most {KIT_CHECKS_MAX} checks");
            }
            for c in &spec.checks {
                if c.run.trim().is_empty() || c.run.len() > 4096 || c.timeout == 0 || c.timeout > KIT_CHECK_MAX_S {
                    bail!("release.json: a check must be a command of at most 4096 bytes, with a timeout of 1 to {KIT_CHECK_MAX_S} s");
                }
                if c.env.keys().any(|k| {
                    k.is_empty() || !k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') || matches!(k.as_str(), "PATH" | "HOME" | "GSHANK_RELEASE" | "GSHANK_COMMIT")
                }) {
                    bail!("release.json: a check's env names letters, digits and _ only, and not PATH, HOME or GSHANK_*");
                }
            }
            say("no Cargo.toml: files only, so no vendor, cargo deny, compile or cargo test");
            if spec.skipped > 0 {
                say(&format!("{} [build] step(s) skipped: only run steps run without a Cargo.toml", spec.skipped));
            }
        }
        if !kit {
            // 3b. Vendor the dependencies (network; no repo code).
            // Pin crates.io, overriding any source replacement in the repo's .cargo/config.toml.
            let vend = vec![
                cargo.clone(),
                "vendor".into(),
                "--locked".into(),
                "--versioned-dirs".into(),
                "--quiet".into(),
                "--config".into(),
                "source.gshank-cratesio.registry=\"sparse+https://index.crates.io/\"".into(),
                "--config".into(),
                "source.crates-io.replace-with=\"gshank-cratesio\"".into(),
                vendor.display().to_string(),
            ];
            // The repo's .cargo is moved aside for the duration of each fetch step's cargo
            // command (RunShielded): with the network on, its proxies, source replacement
            // and rustc wrappers would steer the fetch, while the no-network build and test
            // steps still read it as before (the command restores it when it finishes).
            step("vendor", Who::Fetch, Action::RunShielded { argv: vend, cwd: src.clone(), aside: export_dir.join(".cargo-hidden") }, 900, &mut say)?;
            // A project with no dependencies vendors nothing, and cargo makes no folder.
            if std::fs::symlink_metadata(&vendor).is_ok_and(|m| m.is_dir()) {
                // `cargo vendor` copies a link in a crate's source as a plain file holding what it
                // points at, with its mode: a link to a file only gshank-fetch may read (a repo key)
                // would become readable by the build below. No crate's extracted source may hold one.
                step("vendor-links", Who::Fetch, run(vendor_links_argv(&d.cargo_home.join("registry/src")), &d.mirrors), 300, &mut say)?;
                step("vendor-modes", Who::Fetch, run(vendor_modes_argv(&vendor), &d.mirrors), 120, &mut say)?;
            }
            // The dependency graph, with the same vendored source as the build (crates.io
            // crates appear in the server's vendor folder, so their manifests pass): every
            // package's manifest must lie in the exported source or that vendor folder. A
            // [patch] or path dependency anywhere else would make the release build and
            // ship code from anywhere the build users can read. (`cargo vendor` above has
            // already parsed such manifests, read-only; nothing of theirs has run.)
            let meta = vec![cargo.clone(), "metadata".into(), "--format-version".into(), "1".into(), "--frozen".into(), "--offline".into()]
                .into_iter()
                .chain(vendored_cfg(&vendor))
                .collect();
            step("dependencies", Who::Fetch, Action::Metadata { argv: meta, cwd: src.clone(), aside: export_dir.join(".cargo-hidden") }, 600, &mut say)?;
            check_manifest_paths(&read_untrusted(&done("dependencies").join("metadata.json"), 16 * 1024 * 1024)?, &src, &vendor, None).with_context(|| "dependencies")?;
            // 3b. cargo deny: known security advisories, banned crates, and crates from anywhere
            //     but crates.io. The database is fetched with network as gshank-fetch (it never
            //     reads the repo's dependencies); the check runs offline as gshank-build, with the
            //     owner's policy, never the repo's.
            if let Some((deny, policy)) = &d.deny {
                let deny = deny.display().to_string();
                let policy = policy.display().to_string();
                let common = |manifest: &Path, extra: &[&str]| -> Vec<String> {
                    let mut v: Vec<String> =
                        vec![deny.clone(), "-L".into(), "error".into(), "--color".into(), "never".into(), "--manifest-path".into(), manifest.display().to_string()];
                    v.extend(extra.iter().map(|s| s.to_string()));
                    v
                };
                let fetch_db = common(&deny_stub(&d.cargo_home).join("Cargo.toml"), &["--config", &policy, "fetch", "db"]);
                // When the database was last refreshed is kept by the server, in a folder neither
                // build user can reach: a failed refresh rewrites the database's own FETCH_HEAD, so
                // cargo deny's own age check can't be relied on then.
                let marker = d.artifacts.join(".advisories-refreshed");
                if step("advisories", Who::Fetch, Action::FetchDb { argv: fetch_db }, 300, &mut say).is_ok() {
                    // A fresh file renamed into place, whoever owned the old one.
                    let tmp = d.artifacts.join(".advisories-refreshed.tmp");
                    let _ = std::fs::remove_file(&tmp);
                    std::fs::write(&tmp, b"")
                        .and_then(|()| std::fs::rename(&tmp, &marker))
                        .with_context(|| format!("cannot record the advisory refresh in {}", marker.display()))?;
                } else {
                    let age = std::fs::metadata(&marker).and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok());
                    match age {
                        Some(a) if a <= ADVISORIES_MAX_AGE => {
                            say(&format!("advisories: couldn't refresh the database; checking against the one from {} h ago", a.as_secs() / 3600))
                        }
                        Some(a) => bail!(
                            "cargo deny: the advisory database couldn't be refreshed, and the last good one is {} days old (limit {})",
                            a.as_secs() / 86400,
                            ADVISORIES_MAX_AGE.as_secs() / 86400
                        ),
                        None => bail!("cargo deny: the advisory database couldn't be fetched, and there has never been a good one"),
                    }
                }
                let db = export_dir.join("advisory-dbs");
                let cp = vec![
                    "cp".into(),
                    "-R".into(),
                    "--no-dereference".into(),
                    "--preserve=timestamps".into(),
                    d.cargo_home.join("advisory-dbs").display().to_string(),
                    db.display().to_string(),
                ];
                step("advisories-copy", Who::Fetch, run(cp, &d.mirrors), 120, &mut say)?;
                // The advisories the owner accepted for this project: root's file beside the policy,
                // which only root may write (a missing file means none).
                let file = advisories_file(Path::new(&policy), project);
                let accepted = match std::fs::symlink_metadata(&file) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
                    Err(e) => bail!("accepted advisories: cannot read {}: {e}", file.display()),
                    Ok(m) => {
                        use std::os::unix::fs::MetadataExt;
                        let dir = std::fs::symlink_metadata(file.parent().unwrap_or(Path::new("/")))?;
                        if !dir.is_dir() || dir.uid() != 0 || dir.mode() & 0o022 != 0 || !m.is_file() || m.uid() != 0 || m.mode() & 0o022 != 0 {
                            bail!("accepted advisories: {} and its folder must be root's, writable only by root", file.display());
                        }
                        let (y, mo, da, ..) = gshank_core::time::civil(gshank_core::time::now_ms() / 1000);
                        let text = read_untrusted(&file, 64 * 1024)?;
                        parse_accepted(&String::from_utf8_lossy(&text), &format!("{y:04}-{mo:02}-{da:02}"))?
                    }
                };
                for a in &accepted {
                    say(&format!("advisories: accepted by the owner until {}: {} ({})", a.review_by, a.id, a.reason));
                }
                // Every workspace member, not just the root package: a member is built too. With
                // accepted advisories, warnings too, so one no longer met shows as stale.
                let mut check =
                    common(&src.join("Cargo.toml"), &["--frozen", "--workspace", "--config", &policy, "check", "--hide-inclusion-graph", "advisories", "bans", "sources"]);
                if !accepted.is_empty() {
                    check[2] = "warn".into();
                }
                let ignore = accepted.iter().map(|a| a.id.clone()).collect();
                let action = Action::Deny { argv: check, cwd: src.clone(), vendor: vendor.clone(), db, ignore };
                if let Err(e) = step("deny", Who::Build, action, 600, &mut |_| {}) {
                    let log = read_untrusted(&done("deny").join("log"), 1 << 20).unwrap_or_default();
                    let summary = deny_summary(&String::from_utf8_lossy(&log));
                    bail!("cargo deny refused this release:\n{}", if summary.is_empty() { format!("{e:#}") } else { summary });
                }
                if !accepted.is_empty() {
                    let log = read_untrusted(&done("deny").join("log"), 1 << 20).unwrap_or_default();
                    for id in stale_advisories(&String::from_utf8_lossy(&log)) {
                        say(&format!("advisories: {id} is accepted but no longer in this build: stale, remove its line"));
                    }
                }
                say("deny (gshank-build, no network): advisories, bans and sources ok");
            }
        }
        // 4. Build (no network) from the vendored crates, with paths remapped so the same
        //    commit gives the same bytes whatever the build's folder.
        // The remap goes in CARGO_ENCODED_RUSTFLAGS, which no config file can override.
        // (Paths a crate bakes in itself, through env!("OUT_DIR") for example, are not
        // remapped: such crates are only reproducible in the same folders.)
        let remap = [
            format!("--remap-path-prefix={}=/build/src", src.display()),
            format!("--remap-path-prefix={}=/build/vendor", vendor.display()),
            format!("--remap-path-prefix={}=/build/target", target.display()),
        ]
        .join("\u{1f}");
        // The build and the test see the same paths (same --config overrides, same cwd), so
        // what is tested is exactly what is built, except the tests compile into their own
        // target dir (see below): it is remapped to the same /build/target the build saw.
        let vendored_cfg: Vec<String> = vendored_cfg(&vendor);
        let target_cfg = |dir: &Path| vec!["--config".to_string(), format!("build.target-dir=\"{}\"", dir.display())];
        let test_target = out_dir.join("test-target");
        // Native: `cargo build`. aarch64: `cargo-zigbuild zigbuild --target
        // aarch64-unknown-linux-gnu.2.36`, with CARGO the toolchain's cargo and PATH also
        // holding zig's folder, the way the existing env keeps the toolchain ahead.
        let build = build_argv(&release_target, &cargo, d.zigbuild.as_deref(), &vendor, &target);
        // The compile step runs at the house cap; the tests run at the project's own setting.
        let build_jobs = MAX_JOBS.to_string();
        let mut build_extra: Vec<(&str, &str)> =
            vec![("CARGO_ENCODED_RUSTFLAGS", &remap), ("GSHANK_RELEASE", release), ("GSHANK_COMMIT", commit), ("CARGO_BUILD_JOBS", &build_jobs)];
        // The cross build's PATH puts zig's folder ahead of the usual one; CARGO is the
        // toolchain's cargo, so cargo-zigbuild drives the pinned toolchain.
        let cross_path = if cross {
            let zig_dir = d.zig.as_ref().expect("checked above: a cross build has zig and zigbuild").parent().map(|p| p.display().to_string()).unwrap_or_default();
            Some(format!("{zig_dir}:{path_var}"))
        } else {
            None
        };
        if let Some(p) = &cross_path {
            build_extra.push(("CARGO", &cargo));
            build_extra.push(("PATH", p.as_str()));
        }
        // Windows: the files the build needs, downloaded first (gshank-fetch, network), then
        // the project's own test and build commands in a writable copy of the tree (gshank-build,
        // no network). Built and packaged from that copy; the release is what it lists.
        let wsrc = out_dir.join("w");
        let wtarget = out_dir.join("wtarget");
        if let Some((xwin, cache)) = &win_tools {
            let downloads = export_dir.join("downloads");
            for (i, e) in spec_release.fetch.iter().enumerate().filter(|(_, e)| e.at_build()) {
                let dest = downloads.join(&e.to);
                let action = Action::Fetch {
                    url: e.url.clone(),
                    sha256: e.sha256.clone(),
                    dest: dest.clone(),
                    max_bytes: d.fetch_max_mb * 1024 * 1024,
                    hosts: d.fetch_hosts.clone(),
                    signed: None,
                    gunzip: None,
                };
                step_env(&format!("download-{i}"), Who::Fetch, action, 300, &[], &mut say)?;
                // The server checks the file itself, as for the fetches after a build. Not in
                // root's replay (crate::line): the file is live, not root's copy, and a failed
                // check here ended the real build before its package step, so the replay would
                // differ anyway.
                if !r.replays() {
                    let f = std::fs::OpenOptions::new()
                        .read(true)
                        .custom_flags(O_NOFOLLOW | O_NONBLOCK | libc::O_NOCTTY)
                        .open(&dest)
                        .with_context(|| format!("download {} is missing", e.to))?;
                    if !f.metadata()?.is_file() || crate::backup::sha256_file(&dest)? != e.sha256 {
                        bail!("download {} is not a plain file with its pinned sha256", e.to);
                    }
                }
            }
            let copy = vec![
                "sh".into(),
                "-c".into(),
                "mkdir -p -- \"$1\" && cp -R --no-preserve=ownership -- \"$2\" \"$3\"".into(),
                "sh".into(),
                out_dir.display().to_string(),
                src.display().to_string(),
                wsrc.display().to_string(),
            ];
            step("copy", Who::Build, run(copy, &work), 600, &mut say)?;
            // The vendored crates, through CARGO_HOME's config (the project's commands run cargo
            // themselves, so --config can't be passed).
            let mut cfg = String::from("[net]\noffline = true\n");
            if std::fs::symlink_metadata(&vendor).is_ok_and(|m| m.is_dir()) {
                cfg.push_str(&format!("[source.crates-io]\nreplace-with = \"gshank-vendored\"\n[source.gshank-vendored]\ndirectory = \"{}\"\n", vendor.display()));
            }
            let home = out_dir.join("cargo-home");
            let write = vec!["sh".into(), "-c".into(), "mkdir -p -- \"$1\" && printf '%s' \"$2\" > \"$1/config.toml\"".into(), "sh".into(), home.display().to_string(), cfg];
            step("cargo-config", Who::Build, run(write, &work), 60, &mut say)?;
            let dir_of = |p: &Path| p.parent().map(|p| p.display().to_string()).unwrap_or_default();
            let mut path = format!("{toolchain}:{}", dir_of(xwin));
            if let Some(z) = &d.win_zig {
                path.push(':');
                path.push_str(&dir_of(z));
            }
            path.push_str(":/usr/bin:/bin");
            // cargo-xwin rewrites files in its cache on every run (app4, 17 Nov), so each
            // build gets its own: DONE copied, crt and sdk linked to root's read-only copy.
            let xdir = out_dir.join("xwin");
            let xwin_dir = vec![
                "sh".into(),
                "-c".into(),
                "mkdir -p -- \"$1/xwin\" && cp -- \"$2/xwin/DONE\" \"$1/xwin/DONE\" && ln -s -- \"$2/xwin/crt\" \"$1/xwin/crt\" && ln -s -- \"$2/xwin/sdk\" \"$1/xwin/sdk\"".into(),
                "sh".into(),
                xdir.display().to_string(),
                cache.display().to_string(),
            ];
            step("xwin-cache", Who::Build, run(xwin_dir, &work), 60, &mut say)?;
            let downloads_s = downloads.display().to_string();
            let wtarget_s = wtarget.display().to_string();
            let cache_s = xdir.display().to_string();
            let env: Vec<(&str, &str)> = vec![
                ("PATH", &path),
                ("DOWNLOADS", &downloads_s),
                ("CARGO_TARGET_DIR", &wtarget_s),
                ("XWIN_CACHE_DIR", &cache_s),
                ("CARGO_NET_OFFLINE", "true"),
                ("GSHANK_RELEASE", release),
                ("GSHANK_COMMIT", commit),
                ("CARGO_BUILD_JOBS", &build_jobs),
            ];
            // A program given as a path runs from the copy, never from the PATH.
            let argv = |a: &[String]| -> Vec<String> {
                let mut v = a.to_vec();
                if v[0].contains('/') {
                    v[0] = wsrc.join(&v[0]).display().to_string();
                }
                v
            };
            if !spec_release.test.is_empty() {
                step_env("test", Who::Build, run(argv(&spec_release.test), &wsrc), 1800, &env, &mut say)?;
            }
            step_env("build", Who::Build, run(argv(&spec_release.build), &wsrc), 3600, &env, &mut say)?;
        } else if kit {
            // Each check in a writable copy, as gshank-build with no network; the release is
            // packed from the untouched export, so a check can't change what ships.
            if !spec.checks.is_empty() {
                let copy = vec![
                    "sh".into(),
                    "-c".into(),
                    "mkdir -p -- \"$1\" && cp -R --no-preserve=ownership -- \"$2\" \"$3\"".into(),
                    "sh".into(),
                    out_dir.display().to_string(),
                    src.display().to_string(),
                    wsrc.display().to_string(),
                ];
                step("copy", Who::Build, run(copy, &work), 600, &mut say)?;
            }
            for (i, c) in spec.checks.iter().enumerate() {
                let mut env: Vec<(&str, &str)> = c.env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
                env.extend([("PATH", "/usr/local/bin:/usr/bin:/bin"), ("GSHANK_RELEASE", release), ("GSHANK_COMMIT", commit)]);
                step_env(&format!("check-{i}"), Who::Build, run(vec!["sh".into(), "-c".into(), c.run.clone()], &wsrc), c.timeout, &env, &mut say)?;
            }
        } else {
            step_env("build", Who::Build, run(build, &src), 3600, &build_extra, &mut say)?;
        }
        // The toolchain's own version string, so a later rebuild can use the same one. It
        // runs before the tests, so a timed-out test run does not leave it unwritten.
        let toolchain = if kit {
            String::new()
        } else {
            step("toolchain", Who::Build, run(vec![rustc.clone(), "-vV".into()], &work), 60, &mut say)?;
            String::from_utf8_lossy(&read_untrusted(&done("toolchain").join("log"), 4096)?).into_owned()
        };
        // 4b. Fetch the third-party files the release pins (deploy-model §2 "Fetched"),
        //     only now that the build is done: the build and its scripts never read a
        //     downloaded file, because it doesn't exist until here. Each lands in the fetch
        //     folder the server chose, next to the source tree, and joins the release only in
        //     the package step (below). https only, exactly the hosts the owner listed,
        //     sha256-checked while streaming — the policy is checked before any connection
        //     and again on every redirect, so a refused URL never touches the network.
        let mut fetch = Vec::new();
        let mut fetched = Vec::new();
        for (i, e) in spec.fetch.iter().enumerate().filter(|(_, e)| e.when.as_deref() != Some("build")) {
            let dest = export_dir.join("fetched").join(i.to_string());
            // A signed entry downloads two more small files — upstream's checksums
            // file and its detached signature, beside the file itself, each at most 1 MiB.
            let signed = e.signed_by.clone().map(|_| SignedFetch {
                checksums_url: e.checksums_url.clone().unwrap_or_default(),
                sig_url: e.checksums_sig_url.clone().unwrap_or_default(),
                checksums_dest: fetch_aux(&dest, ".checksums"),
                sig_dest: fetch_aux(&dest, ".sig"),
            });
            step_env(
                &format!("fetch-{i}"),
                Who::Fetch,
                Action::Fetch {
                    url: e.url.clone(),
                    sha256: e.sha256.clone(),
                    dest: dest.clone(),
                    max_bytes: d.fetch_max_mb * 1024 * 1024,
                    hosts: d.fetch_hosts.clone(),
                    signed,
                    gunzip: e.gunzip_sha256.clone(),
                },
                300,
                &[],
                &mut say,
            )?;
            // The job's own records don't matter: the server checks the file itself and
            // builds the record from the (re-checked) spec. Never through a link, and
            // non-blocking: a FIFO planted where the file should be must never hang a build.
            let f = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(O_NOFOLLOW | O_NONBLOCK | libc::O_NOCTTY)
                .open(&dest)
                .with_context(|| format!("downloaded file for {} is missing or not a plain file", e.to))?;
            let m = f.metadata()?;
            if !m.is_file() {
                bail!("downloaded file for {} is missing or not a plain file", e.to);
            }
            // Root's replay (crate::line) runs no gpgv and reads no checksums file: they are live,
            // not root's copies. So root's line does not attest the upstream signature (only the
            // server checks it); the pinned sha256 the fetch job enforces still holds.
            let signed_by = if r.replays() {
                e.signed_by.clone()
            } else {
                // Then the server verifies the signature itself, with a key from its own
                // settings: gpgv against the keyring (never the repo's), and the signed file's
                // entry for this file must be exactly the release's pinned sha256. Only then
                // does the record say it was signed-checked.
                e.signed_by
                    .as_ref()
                    .map(|k| -> Result<String> {
                        let key = &d.fetch_keys[k];
                        crate::signed::verify_signature(key, &fetch_aux(&dest, ".sig"), &fetch_aux(&dest, ".checksums"))
                            .with_context(|| format!("{}: the upstream signature is not valid with the server's key {k}", e.to))?;
                        let chk = std::fs::read(fetch_aux(&dest, ".checksums")).with_context(|| format!("{}: the downloaded checksums file is unreadable", e.to))?;
                        // The name the checksums file uses is the last part of the file's url.
                        let name = e.url.rsplit('/').next().unwrap_or(&e.url);
                        let found = crate::signed::checksum_hash(&String::from_utf8_lossy(&chk), name)
                            .with_context(|| format!("{}: the signed checksums file has no single entry for its own name {name}", e.to))?;
                        if found != e.sha256 {
                            bail!(
                                "{}: the signed checksums file gives {found} for its file, but the release pins {}; a pinned hash that upstream does not sign is refused",
                                e.to,
                                e.sha256
                            );
                        }
                        say(&format!("{}: upstream signature checked with key {k}", e.to));
                        Ok(k.clone())
                    })
                    .transpose()?
            };
            // The record names the file that ships: the unpacked one, for a gzip download.
            let (sha256, packed_sha256) = match &e.gunzip_sha256 {
                Some(u) => (u.clone(), Some(e.sha256.clone())),
                None => (e.sha256.clone(), None),
            };
            fetch.push(gshank_core::FetchRecord { to: e.to.clone(), url: e.url.clone(), sha256, size: m.len(), signed_by, packed_sha256 });
            fetched.push((dest, e.to.clone()));
        }
        if !fetch.is_empty() {
            say(&format!("fetched {} third-party file(s), each checked against its pinned sha256", fetch.len()));
        }
        // 5. Package as the build user, into the package job's own folder, and stage the
        //    artifact in the server's folder (a build user can't write there) BEFORE the
        //    tests run: the tests are the repo's code, and in `Direct` mode they run as the
        //    same user that owns the build output. So `out` is read once here, before the
        //    tests, and never again — they can rewrite it — and what the tests get to touch
        //    is only a stage file this build alone owns; the stored `{hex}.tar.zst` is
        //    written only if the tests pass (below). The tests get their own target dir.

        // Fetched files ship at their `to` path, added by the package step from the fetch
        // folder — never joined to `include`, and never inside the source tree. The job writes
        // into its own folder; the server reads it once the folder is out of every job's reach.
        let out = d.job(&tag).join("artifact.tar.zst");
        // What the release declares, shipped inside it so the target knows whether it
        // migrates (the approval covers the artifact's hash, so this is approved too).
        // `root` joins the declarations only when it isn't empty, so a release without
        // root files declares exactly {"migrations", "notes"} as before.
        let declared = if root.is_empty() {
            serde_json::json!({ "migrations": spec.migrations, "notes": spec.notes }).to_string()
        } else {
            serde_json::json!({ "migrations": spec.migrations, "notes": spec.notes, "root": root }).to_string()
        };
        // aarch64 binaries land under the target's triple, not beside the native ones.
        let pkg_target = if cross {
            target.join("aarch64-unknown-linux-gnu")
        } else if win {
            wtarget.join(gshank_core::config::TARGET_WINDOWS)
        } else {
            target.clone()
        };
        // A release must not ship the wrong architecture, and a cross build must not need a
        // glibc newer than the target's (2.36 on mon1); the native build's glibc is checked
        // per target at deploy time instead.
        let (machine, max_glibc) = if cross {
            (crate::package::MACHINE_AARCH64, Some((2, 36)))
        } else if win {
            (crate::package::MACHINE_WINDOWS, None)
        } else {
            (crate::package::MACHINE_X86_64, None)
        };
        let placed = fetched.clone();
        step(
            "package",
            Who::Build,
            Action::Package {
                src: if win { wsrc.clone() } else { src.clone() },
                target: pkg_target,
                binaries: spec.binaries,
                include: spec.include,
                fetched,
                declared: declared.clone(),
                root: spec_release.root.iter().map(|r| r.src.clone()).collect(),
                machine,
                max_glibc,
                out: out.clone(),
            },
            600,
            &mut say,
        )?;
        // The server checks every entry, works out the glibc need, and stores it.
        let bytes = read_untrusted(&done("package").join("artifact.tar.zst"), MAX_ARTIFACT)?;
        let glibc = crate::package::check(&bytes)?;
        // The server re-checks each downloaded file in the finished artifact, since the
        // package job (the build user) made the bytes: every fetched `to` must be present
        // with exactly the sha256 and size the record (built from the checked spec) says.
        check_fetched(&bytes, &fetch)?;
        check_declared(&bytes, &declared)?;
        // The server checks the root files in the finished artifact the same way: exactly
        // the declared ones, reviewable text, the declared hashes.
        crate::package::check_root(&bytes, &root)?;
        let fingerprint = format!("blake3:{}", blake3::hash(&bytes).to_hex());
        let hex = fingerprint.trim_start_matches("blake3:");
        let artifact = d.artifacts.join(format!("{hex}.tar.zst"));
        // Stage the bytes under a name unique to this build: a failed or timed-out build
        // can only ever remove its own stage file, never what an earlier build published
        // at `{hex}.tar.zst`.
        let stage = d.artifacts.join(format!(".{hex}.{tag}.stage"));
        // Written and synced before the tests run: a crash between the two would leave a
        // stage file half-written, never the stored artifact.
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .custom_flags(O_NOFOLLOW)
            .open(&stage)
            .and_then(|mut f| std::io::Write::write_all(&mut f, &bytes).and_then(|()| f.sync_all()))
            .inspect_err(|_| {
                let _ = std::fs::remove_file(&stage);
            })?;
        say(&format!("artifact {fingerprint} ({} bytes{})", bytes.len(), glibc.map(|(x, y)| format!(", needs glibc {x}.{y}")).unwrap_or_default()));
        // 6. Run the project's own tests: no network, no keys, as gshank-build, and
        //    into their own target dir — not the one the shipped binary came from, so a
        //    `#[test]` that overwrites the binary beside `current_exe()` only rewrites a
        //    throwaway file. The build is marked ok only if the tests pass; only then is
        //    the stage file renamed over `{hex}.tar.zst` (an atomic replace: by its name
        //    that file holds these same bytes, and deploys re-hash it anyway). A failed or
        //    timed-out run removes the stage file and nothing else, so an earlier build's
        //    stored artifact — the one its deploys and rollbacks point at — survives. A
        //    release is built and tested from the exact approved commit; the source is a
        //    `git archive` export (no `.git`), so a project that stamps its commit reads
        //    GSHANK_COMMIT, not git.
        // The stage file is gone on every path after this: removed on a failure, renamed
        // into place on a success; if removing it fails, say so rather than losing evidence.
        let removal = || -> String {
            match std::fs::remove_file(&stage) {
                Ok(()) => String::new(),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
                Err(e) => format!(" (and the staged artifact could not be removed: {e})"),
            }
        };
        let publish = || -> Result<()> {
            if let Err(e) = std::fs::rename(&stage, &artifact) {
                bail!("cannot store the artifact {}: {e}{}", artifact.display(), removal());
            }
            Ok(())
        };
        // The project's own check steps as this build ran them (docs/cedar-releases.md §1).
        let mut checks: Option<Vec<CheckRun>> = None;
        if kit {
            publish()?;
            // A kit's `run` steps ran before packing (any failure stopped the build); the rest
            // have no Rust to run on.
            checks = Some(
                spec.steps
                    .iter()
                    .map(|st| check_run(&st.kind.label(), if matches!(st.kind, gshank_core::StepKind::Run(_)) { "passed" } else { "not run: no Cargo.toml" }))
                    .collect(),
            );
            say(if spec.checks.is_empty() { "no checks: the release has no Cargo.toml and no run steps" } else { "checks passed before packing (the release's own run steps)" });
        } else if win {
            // A Windows release's tests ran before its build, by its own `test` command.
            publish()?;
            say(if spec_release.test.is_empty() { "no tests: the release names no test command" } else { "tests ran before the build (the release's own test command)" });
        } else if cross {
            // The binaries can't run on this machine, so the project's tests don't run here
            //: the release is shipped as built, and the build log says so.
            publish()?;
            say("tests skipped: built for aarch64; run them on the machine or in a VM");
        } else {
            let jobs_s = test.jobs.to_string();
            let test_remap = [
                format!("--remap-path-prefix={}=/build/src", src.display()),
                format!("--remap-path-prefix={}=/build/vendor", vendor.display()),
                format!("--remap-path-prefix={}=/build/target", test_target.display()),
            ]
            .join("\u{1f}");
            let mut test_argv = vec![cargo.clone(), "test".into(), "--release".into(), "--locked".into(), "--offline".into(), "--workspace".into()];
            test_argv.extend(vendored_cfg.iter().cloned());
            test_argv.extend(target_cfg(&test_target));
            test_argv.extend(runner_cfg());
            // The checked downloads, for tests that need them: copies in the build's
            // work/ (the test step can't see an earlier step's folder), made after the artifact
            // was staged, so nothing the build or the tests do to them can reach the release.
            let fetch_dir = work.join("fetched");
            let fetch_dir_s = fetch_dir.display().to_string();
            if !placed.is_empty() {
                step("fetch-place", Who::Build, Action::Place { files: placed, dir: fetch_dir.clone() }, 300, &mut say)?;
            }
            let mut test_env: Vec<(&str, &str)> = vec![
                ("CARGO_ENCODED_RUSTFLAGS", &test_remap),
                ("GSHANK_RELEASE", release),
                ("GSHANK_COMMIT", commit),
                ("CARGO_BUILD_JOBS", &jobs_s),
                ("TZ", &test.tz),
                ("RUST_TEST_THREADS", &jobs_s),
            ];
            if !fetch.is_empty() {
                test_env.push(("GSHANK_FETCH_DIR", &fetch_dir_s));
            }
            let r = step_env("test", Who::Build, run(test_argv.clone(), &src), test.minutes as u64 * 60, &test_env, &mut say);
            if let Err(e) = r {
                // "Timed out" is the runner's verdict (run_job's own error for Direct, the
                // unit's SERVICE_RESULT for systemd): a line the repo wrote in the log can't
                // forge it. After the tests, on every path, the stage file is removed if it is
                // still there (NotFound ignored): this build's own, never the stored artifact.
                let timed_out = e.downcast_ref::<Timeout>().is_some();
                let removal = removal();
                // The tests never ran (no memory lease, or their unit didn't start): nothing
                // about the tests, and no test log to read.
                if e.downcast_ref::<NoLease>().is_some() || e.downcast_ref::<NotStarted>().is_some() {
                    bail!("{e:#}{removal}");
                }
                if timed_out {
                    bail!("the project's tests took longer than {} minutes{removal}", test.minutes);
                }
                let log = match read_tail(&done("test").join("log"), 1 << 20) {
                    Ok(b) => b,
                    Err(e) => bail!("the project's tests failed: log unreadable: {e}{removal}"),
                };
                let summary = test_summary(&String::from_utf8_lossy(&log));
                bail!("the project's tests failed:\n{}{removal}", if summary.is_empty() { format!("{e:#}") } else { summary });
            }
            // The tests passed: publish the staged bytes as the stored artifact. The rename
            // atomically replaces whatever is already at that name.
            publish()?;
            say("test (gshank-build, no network): passed");
            // The test list at this commit, for root's build line: the same cargo, flags and
            // target folder as the tests, so nothing is built again. A hint, not proof (the
            // project's own code prints it); a failure leaves the line without one.
            let mut list_argv = test_argv.clone();
            list_argv.extend(["--".to_string(), "--list".to_string()]);
            if step_env("test-list", Who::Build, run(list_argv, &src), 600, &test_env, &mut say).is_err() {
                say("test-list: no list (the line goes without one)");
            }
            // The project's own check steps, now that what ships is stored: in a writable copy
            // of the tree, as gshank-build with no network. A failure doesn't fail the build: it
            // is recorded, and makes the release ask (docs/cedar-releases.md §1).
            let wcheck = out_dir.join("own");
            let own_target = out_dir.join("own-target");
            let own_home = out_dir.join("own-cargo-home");
            // The project's own cargo deny: its own CARGO_HOME, which Action::Deny makes.
            let own_deny_home = out_dir.join("own-deny-home");
            // This build's copy of the advisory database: there only when root's deny ran.
            let own_db = export_dir.join("advisory-dbs");
            let refusals = own_step_refusals(&spec.steps);
            let runnable = refusals.iter().any(Option::is_none);
            // Fresh each time (the repo's tests ran in this folder first and could have left
            // any of them), with the vendored crates in CARGO_HOME's config, so a `run` step's
            // own cargo works offline too.
            let copied = !runnable
                || {
                    let mut cfg = String::from("[net]\noffline = true\n");
                    if std::fs::symlink_metadata(&vendor).is_ok_and(|m| m.is_dir()) {
                        cfg.push_str(&format!("[source.crates-io]\nreplace-with = \"gshank-vendored\"\n[source.gshank-vendored]\ndirectory = \"{}\"\n", vendor.display()));
                    }
                    let copy = vec![
                    "sh".into(),
                    "-c".into(),
                    "rm -rf -- \"$3\" \"$4\" \"$5\" \"$7\" && mkdir -p -- \"$1\" \"$5\" && cp -R --no-preserve=ownership -- \"$2\" \"$3\" && printf '%s' \"$6\" > \"$5/config.toml\""
                        .into(),
                    "sh".into(),
                    out_dir.display().to_string(),
                    src.display().to_string(),
                    wcheck.display().to_string(),
                    own_target.display().to_string(),
                    own_home.display().to_string(),
                    cfg,
                    own_deny_home.display().to_string(),
                ];
                    step("own-copy", Who::Build, run(copy, &work), 600, &mut say).is_ok()
                };
            let own_home_s = own_home.display().to_string();
            let own_deny_home_s = own_deny_home.display().to_string();
            let mut runs = vec![];
            for (i, (st, refused)) in spec.steps.iter().zip(&refusals).enumerate() {
                use gshank_core::StepKind;
                let label = st.kind.label();
                if let Some(why) = refused {
                    runs.push(check_run(&label, &format!("not run: {why}")));
                    continue;
                }
                let cargo_run = |sub: &str, dir: &Path| {
                    let mut a = vec![cargo.clone(), sub.to_string(), "--locked".to_string(), "--offline".to_string()];
                    if sub == "test" {
                        a.push("--workspace".into());
                    }
                    a.extend(vendored_cfg.iter().cloned());
                    a.extend(target_cfg(dir));
                    if sub == "test" {
                        a.extend(runner_cfg());
                    }
                    a.extend(st.args.iter().cloned());
                    a
                };
                // An `[alias]` in the project's cargo config that names this step's subcommand
                // would run something else under its name.
                let sub = match &st.kind {
                    StepKind::Cargo(sub) => Some(sub.as_str()),
                    StepKind::Test(_) if st.args.is_empty() => Some("test"),
                    _ => None,
                };
                if let Some(sub) = sub
                    && spec.aliased.iter().any(|a| a == sub)
                {
                    runs.push(check_run(&label, &format!("not run: the project's .cargo config gives cargo {sub} an alias")));
                    continue;
                }
                // The project's own deny.toml and nextest args, offline, as gshank-build.
                let mut action = None;
                let mut nextest_env = false;
                let (name, argv) = match &st.kind {
                    StepKind::Deny => {
                        let Some((deny, _)) = &d.deny else {
                            runs.push(check_run(&label, "not run: this build host has no cargo deny"));
                            continue;
                        };
                        // Without its own policy, cargo deny would check against its lax defaults.
                        if !spec.deny_policy {
                            runs.push(check_run(&label, "not run: the project has no deny.toml"));
                            continue;
                        }
                        // The project's deny.toml (cargo deny's own default place) in the export,
                        // which no check step can write, every workspace member, with the advisory
                        // database this build's root check used: copied in, never fetched.
                        let argv = vec![
                            deny.display().to_string(),
                            "-L".into(),
                            "error".into(),
                            "--color".into(),
                            "never".into(),
                            "--manifest-path".into(),
                            src.join("Cargo.toml").display().to_string(),
                            "--frozen".into(),
                            "--workspace".into(),
                            "check".into(),
                        ];
                        action = Some(Action::Deny { argv: argv.clone(), cwd: src.clone(), vendor: vendor.clone(), db: own_db.clone(), ignore: vec![] });
                        (format!("own-{i}"), argv)
                    }
                    StepKind::Test(_) if !st.args.is_empty() => {
                        let Some(nextest) = &d.nextest else {
                            runs.push(check_run(&label, "not run: this build host has no cargo-nextest to take its args"));
                            continue;
                        };
                        let mut a = vec![
                            nextest.display().to_string(),
                            "nextest".into(),
                            "run".into(),
                            "--locked".into(),
                            "--offline".into(),
                            "--workspace".into(),
                            "--no-tests=fail".into(),
                        ];
                        a.extend(vendored_cfg.iter().cloned());
                        a.extend(target_cfg(&own_target));
                        a.extend(runner_cfg());
                        a.extend(st.args.iter().cloned());
                        nextest_env = true;
                        (format!("own-build-{i}"), a)
                    }
                    StepKind::Test(_) if st.env.is_empty() => {
                        runs.push(check_run(&label, "covered: the release's own cargo test --release --workspace (a release build, not debug)"));
                        continue;
                    }
                    StepKind::Cargo(sub) if sub == "build" && st.args.is_empty() && st.env.is_empty() => {
                        runs.push(check_run(&label, "covered: the release's own build (a release build, not debug)"));
                        continue;
                    }
                    StepKind::Test(_) => (format!("own-build-{i}"), cargo_run("test", &own_target)),
                    StepKind::Cargo(sub) => (format!("own-build-{i}"), cargo_run(sub, &own_target)),
                    StepKind::Fmt => (format!("own-{i}"), vec![cargo.clone(), "fmt".into(), "--all".into(), "--check".into()]),
                    StepKind::Run(cmd) => (format!("own-{i}"), [vec!["sh".to_string(), "-c".to_string(), cmd.clone()], st.args.clone()].concat()),
                };
                if !copied {
                    runs.push(check_run(&label, "not run: the tree couldn't be copied for it"));
                    continue;
                }
                let mut env: Vec<(&str, &str)> = st.env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
                env.extend([
                    ("GSHANK_RELEASE", release),
                    ("GSHANK_COMMIT", commit),
                    ("CARGO_BUILD_JOBS", jobs_s.as_str()),
                    ("TZ", test.tz.as_str()),
                    ("CARGO_HOME", if action.is_some() { own_deny_home_s.as_str() } else { own_home_s.as_str() }),
                ]);
                if nextest_env {
                    env.push(("NEXTEST_TEST_THREADS", jobs_s.as_str()));
                }
                let action = action.unwrap_or_else(|| run(argv, &wcheck));
                let result = match step_env(&name, Who::Build, action, st.timeout_s, &env, &mut say) {
                    Ok(_) => "passed".to_string(),
                    Err(e) if e.downcast_ref::<Timeout>().is_some() => "timed out".to_string(),
                    Err(e) if e.downcast_ref::<NoLease>().is_some() || e.downcast_ref::<NotStarted>().is_some() => {
                        format!("not run: {}", format!("{e:#}").lines().next().unwrap_or_default())
                    }
                    Err(_) => "failed".to_string(),
                };
                let r = check_run(&label, &result);
                say(&format!("{name}: {}: {}", r.step, r.result));
                runs.push(r);
            }
            if !runs.is_empty() {
                let ok = runs.iter().filter(|c| c.result == "passed" || c.result.starts_with("covered: ")).count();
                say(&format!("the project's check steps: {ok} of {} passed or covered", runs.len()));
            }
            checks = Some(runs);
        }
        let stored = std::fs::read(d.artifacts.join(format!("{}.tar.zst", fingerprint.trim_start_matches("blake3:")))).context("cannot read the stored artifact back")?;
        let (sha256, files) = crate::package::hashes(&stored)?;
        Ok(Built {
            artifact: fingerprint,
            glibc,
            toolchain: toolchain.trim().to_string(),
            migrations: spec.migrations,
            notes: spec.notes,
            fetch,
            sha256: Some(sha256),
            files,
            check_fp: spec.check_fp,
            // Too many steps: one record, so the list stays small.
            checks: checks.map(|c| if spec.steps.len() > OWN_STEPS_MAX { vec![check_run("the check steps", &format!("not run: over {OWN_STEPS_MAX} of them"))] } else { c }),
            line: None,
            line_sig: None,
        })
    })();

    // Root's line, while root's copies and the build's folders are all still there.
    let mut result = result;
    if result.is_ok() && !r.replays() {
        let req = crate::line::LineRequest {
            build: build_id,
            project: project.to_string(),
            commit: commit.to_string(),
            release: release.to_string(),
            test_minutes: test.minutes,
            test_jobs: test.jobs,
            test_tz: test.tz.clone(),
            bases: bases.to_vec(),
        };
        match r.sign(d, &tag, &req) {
            Ok(Some(signed)) => {
                say(&signed.said);
                if let Ok(b) = &mut result {
                    b.line = Some(signed.line);
                    b.line_sig = Some(signed.sig);
                }
            }
            Ok(None) => {}
            Err(e) => say(&format!("no build line: {e:#}")),
        }
    }
    // Always clean up, each user its own files.
    clean_tag(r, d, &tag);
    result
}

/// Clean up the operation folders `which` names that no build is using any more (after a
/// restart, or a killed build host): a step folder a killed job left in `builds/<tag>/job` is
/// moved under `steps/<tag>` first, then the tag is cleaned as at an operation's end.
pub fn sweep_builds(r: &dyn Runner, d: &Dirs, which: impl Fn(&str) -> bool) {
    let Ok(entries) = std::fs::read_dir(&d.builds) else { return };
    for e in entries.flatten() {
        let tag = e.file_name().to_string_lossy().into_owned();
        if !which(&tag) || plain_name("tag", &tag).is_err() || !e.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        // Its operation ended and cleaning it was already tried: what is left there failed to
        // clean, and trying again before every build costs a job each time (34 such tags made
        // each release build wait about 15 minutes, 31 Dec). prune tries it again when old.
        if std::fs::symlink_metadata(d.job(&tag)).is_err() && clean_tried(d, &tag) {
            continue;
        }
        sweep_tag(r, d, &tag);
    }
}

/// Whether a clean step of `tag` has already run (its folder under `steps/<tag>`).
fn clean_tried(d: &Dirs, tag: &str) -> bool {
    std::fs::read_dir(d.steps.join(tag)).is_ok_and(|es| es.flatten().any(|e| e.file_name().to_string_lossy().starts_with("clean-")))
}

fn sweep_tag(r: &dyn Runner, d: &Dirs, tag: &str) {
    let job = d.job(tag);
    if std::fs::symlink_metadata(&job).is_ok() {
        // A job still running would keep its bind root after the move: leave the tag for a
        // later sweep.
        if let Err(e) = r.tag_at_rest(tag) {
            eprintln!("gshank: {tag} left for a later sweep: {e:#}");
            return;
        }
        let stale = d.step(tag, &format!("stale-{}", nonce().unwrap_or_default()));
        if let Err(e) = open_tag(d, tag).and_then(|()| Ok(rename_new(&job, &stale)?)) {
            eprintln!("gshank: cannot move {} aside: {e:#}", job.display());
            return;
        }
    }
    clean_tag(r, d, tag);
}

/// Remove operations older than `days` (by their folders' last change): what their jobs left
/// in `builds/<tag>` as in [`sweep_builds`], then `steps/<tag>`, which no job can reach, so the
/// server may remove what the jobs left in it. Failures are logged.
pub fn prune(r: &dyn Runner, d: &Dirs, days: u64) {
    let limit = Duration::from_secs(days * 86_400);
    let age = |p: &Path| std::fs::symlink_metadata(p).ok().and_then(|m| m.modified().ok()).and_then(|t| t.elapsed().ok());
    let mut tags = std::collections::BTreeSet::new();
    for top in [&d.builds, &d.steps] {
        for e in std::fs::read_dir(top).into_iter().flatten().flatten() {
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                tags.insert(e.file_name().to_string_lossy().into_owned());
            }
        }
    }
    for tag in tags {
        if plain_name("tag", &tag).is_err() {
            continue;
        }
        let (b, s) = (d.builds.join(&tag), d.steps.join(&tag));
        // The newest of the two: a tag still in use has just changed.
        let newest = [age(&b), age(&s)].into_iter().flatten().min();
        if newest.is_none_or(|a| a <= limit) {
            continue;
        }
        if std::fs::symlink_metadata(&b).is_ok() {
            sweep_tag(r, d, &tag);
        }
        if std::fs::symlink_metadata(&b).is_err()
            && let Err(e) = std::fs::remove_dir_all(&s)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            eprintln!("gshank: cannot remove {}: {e}", s.display());
        }
    }
}

// The matcher now lives in the shared crate, so the pre-push hook and the tag
// poller use the same one.
pub use gshank_core::tags::{tag_matches, tag_pattern_ok};

/// Fetch `project`'s repo into its mirror (as gshank-fetch, branches and tags only) and
/// list its tags as (name, commit). Annotated tags are peeled to their commit.
pub fn list_tags(r: &dyn Runner, d: &Dirs, project: &str, repo: &str, pattern: &str) -> Result<Vec<(String, String)>> {
    if !tag_pattern_ok(pattern) {
        bail!("bad tag pattern {pattern:?}");
    }
    let mirror = d.mirrors.join(format!("{project}.git"));
    let tag = format!("poll-{project}-{}", nonce()?);
    let mut env =
        BTreeMap::from([("PATH".to_string(), "/usr/bin:/bin".to_string()), ("LANG".to_string(), "C.UTF-8".to_string()), ("HOME".to_string(), d.cargo_home.display().to_string())]);
    git_env(&mut env);
    if let Some(c) = git_ssh_command(d, project, repo)? {
        env.insert("GIT_SSH_COMMAND".into(), c);
    }
    let job = |step: &str, argv: Vec<String>| -> Result<PathBuf> {
        let j = Job { who: Who::Fetch, action: Action::Run { argv, cwd: d.mirrors.clone() }, env: env.clone(), timeout_s: 600 };
        let r = run_step(r, d, &tag, step, j)?;
        if !r.ok {
            bail!("{step} failed for {project}");
        }
        Ok(d.step(&tag, step))
    };
    let m = mirror.display().to_string();
    let text = (|| -> Result<String> {
        job("init", vec!["git".into(), "init".into(), "--bare".into(), "--quiet".into(), m.clone()])?;
        job("private", vec!["chmod".into(), "0700".into(), m.clone()])?;
        let mut fetch = git(&mirror);
        fetch.extend(["fetch", "--prune", "--prune-tags", "--quiet", "--no-tags", "--", repo, "+refs/heads/*:refs/heads/*", "+refs/tags/*:refs/tags/*"].map(String::from));
        job("fetch", fetch)?;
        // Only the tags matching the pattern (git's `*` doesn't cross `/`, and release names can't
        // hold one anyway), so a repo with thousands of other tags costs nothing.
        let mut list = git(&mirror);
        list.extend(["for-each-ref".to_string(), "--format=%(refname:strip=2) %(*objectname) %(objectname)".to_string(), format!("refs/tags/{pattern}")]);
        let dir = job("tags", list)?;
        Ok(String::from_utf8_lossy(&read_untrusted(&dir.join("log"), 4 << 20)?).into_owned())
    })();
    clean_tag(r, d, &tag);
    Ok(text?
        .lines()
        .filter_map(|l| {
            let mut f = l.split(' ');
            let (name, peeled, obj) = (f.next()?, f.next()?, f.next()?);
            let commit = if peeled.is_empty() { obj } else { peeled };
            Some((name.to_string(), commit.to_string()))
        })
        .collect())
}

/// Whether the audit can try `project`'s repo: a repo not fetched over ssh needs no key, and
/// one fetched over ssh needs a `repo_keys` folder. The server can't look inside
/// that folder (it is `gshank-fetch`'s, mode 0700), so a missing key file shows up as a failed
/// `ls-remote` ("unaudited", with ssh's reason in the job log), not as "skipped".
pub fn has_deploy_key(d: &Dirs, repo: &str) -> bool {
    !is_ssh_repo(repo) || d.repo_keys.is_some()
}

/// What `main` points at, as one `git ls-remote -- <repo> refs/heads/main`: no fetch, no
/// mirror, no checks (docs/push-checks.md §3). `Ok(Some(commit))` when `main` is at
/// `commit`, `Ok(None)` when `main` is missing, `Err` when `ls-remote` itself failed.
///
/// `git ls-remote` matches the pattern as a suffix, so a decoy branch such as
/// `refs/heads/a/refs/heads/main` is listed too; only the line whose ref is exactly
/// `refs/heads/main` is trusted, and it must name a 40-hex commit.
pub fn ls_remote_main(r: &dyn Runner, d: &Dirs, project: &str, repo: &str) -> Result<Option<String>> {
    let mut env =
        BTreeMap::from([("PATH".to_string(), "/usr/bin:/bin".to_string()), ("LANG".to_string(), "C.UTF-8".to_string()), ("HOME".to_string(), d.cargo_home.display().to_string())]);
    git_env(&mut env);
    if let Some(c) = git_ssh_command(d, project, repo)? {
        env.insert("GIT_SSH_COMMAND".into(), c);
    }
    // No repository: git would otherwise look upwards from the job's folder for one and apply
    // its config (an `insteadOf` could point the audit at another repo).
    env.insert("GIT_DIR".into(), "/nonexistent".into());
    // The same protocol hardening as a fetch, but no `--git-dir`: `ls-remote` reaches the
    // remote, so there is no local repository to point at.
    let mut argv = vec!["git".to_string()];
    for flag in ["core.hooksPath=/dev/null", "protocol.allow=never", "protocol.https.allow=always", "protocol.ssh.allow=always", "protocol.file.allow=always"] {
        argv.push("-c".to_string());
        argv.push(flag.to_string());
    }
    argv.extend(["ls-remote".to_string(), "--".to_string(), repo.to_string(), "refs/heads/main".to_string()]);
    let tag = format!("audit-{project}-{}", nonce()?);
    // One small answer: two minutes is plenty, and a hung remote must not stall the round.
    let job = Job { who: Who::Fetch, action: Action::Run { argv, cwd: d.mirrors.clone() }, env, timeout_s: 120 };
    let res = run_step(r, d, &tag, "ls-remote", job);
    clean_tag(r, d, &tag);
    let (res, dir) = (res?, d.step(&tag, "ls-remote"));
    if !res.ok {
        // The reason (ssh's "Permission denied", "Host key verification failed") is in the job
        // log, which only gshank-fetch can read: carry its tail into the audit line.
        let tail = read_tail(&dir.join("log"), 512).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
        bail!("ls-remote failed for {project}: {}", crate::worker::machine_message(tail.trim()));
    }
    let text = String::from_utf8_lossy(&read_untrusted(&dir.join("log"), MAX_GIT_OUTPUT)?).into_owned();
    // The log holds stderr too (an ssh warning, a server banner): only `<sha>\t<ref>` lines
    // are ls-remote's answer.
    for line in text.lines() {
        let Some((sha, refname)) = line.split_once('\t') else { continue };
        if refname != "refs/heads/main" {
            continue; // a decoy branch the pattern also matched
        }
        if !(sha.len() == 40 && sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))) {
            bail!("main of {project} is not a 40-hex commit: {line:?}");
        }
        return Ok(Some(sha.to_string()));
    }
    Ok(None)
}

/// TLS for the download client: rustls with ring's crypto, named here so ureq never falls
/// back to a process-wide default or another library (deny.toml bans aws-lc).
// rustls marks ring's provider deprecated (no post-quantum key exchange); kept on purpose.
#[allow(deprecated)]
pub(crate) fn tls_ring() -> ureq::tls::TlsConfig {
    ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(std::sync::Arc::new(rustls::crypto::ring::default_provider()))
        .build()
}

#[cfg(test)]
mod tests;
