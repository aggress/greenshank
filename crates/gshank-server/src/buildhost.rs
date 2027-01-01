//! Where release builds run. `Local` runs them on this
//! machine, as before; `Ssh` asks another machine's build host (`gshank-server build-host`,
//! reached through `gshank build-bridge`) and checks what comes back.
//!
//! The wire: the client sends one JSON [`Request`] line (at most [`MAX_REQUEST`] bytes) and
//! keeps its side open; the build host answers with JSON [`Reply`] lines, `say` lines first,
//! and a build's artifact as exactly `size` raw bytes after its `built` line. The client
//! closing its side means "hub1 dropped the link": the build host stops that build's units
//! and exits.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::build::{self, Built, Changes, Dirs, Runner, TestSettings};
use crate::config::{BuildConfig, BuildHostConfig};

/// The longest request line.
pub const MAX_REQUEST: usize = 64 * 1024;
/// The longest reply line (a `say` line, the build record, the changes).
const MAX_LINE: u64 = 4 << 20;
/// The most progress text kept from one build.
const MAX_SAY: usize = 8 << 20;

/// How often a quiet build step says it is still running.
const HEARTBEAT: std::time::Duration = std::time::Duration::from_secs(60);

/// A "still running" line while a build step is quiet: shows a long test step is
/// alive, and keeps the link to the server from going quiet for long.
pub struct Heartbeat {
    last: Arc<Mutex<(String, std::time::Instant)>>,
    stop: Option<std::sync::mpsc::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Heartbeat {
    pub fn start(send: impl Fn(&Reply) -> std::io::Result<()> + Send + 'static, every: std::time::Duration) -> Heartbeat {
        let last = Arc::new(Mutex::new((String::new(), std::time::Instant::now())));
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let l = last.clone();
        let thread = std::thread::Builder::new()
            .name("gshank-bh-beat".into())
            .spawn(move || {
                let mut next = every;
                while let Err(std::sync::mpsc::RecvTimeoutError::Timeout) = rx.recv_timeout(std::time::Duration::from_millis(200).min(every)) {
                    let (step, since) = {
                        let g = l.lock().unwrap_or_else(|e| e.into_inner());
                        (g.0.clone(), g.1.elapsed())
                    };
                    if since < every {
                        next = every;
                    } else if since >= next {
                        next += every;
                        if !step.is_empty() && send(&Reply::Say(format!("{step}: still running, {} min", since.as_secs() / 60))).is_err() {
                            return;
                        }
                    }
                }
            })
            .ok();
        Heartbeat { last, stop: Some(tx), thread }
    }

    /// A line was said: its step (the words before any " (") is the one now running.
    pub fn said(&self, line: &str) {
        let step = line.split(" (").next().unwrap_or(line).split(": ").next().unwrap_or(line);
        *self.last.lock().unwrap_or_else(|e| e.into_inner()) = (step.chars().take(80).collect(), std::time::Instant::now());
    }

    /// Stop, and wait until no more lines can be sent.
    pub fn stop(self) {}
}

impl Drop for Heartbeat {
    // Also on a panic's unwind: no line is sent after this.
    fn drop(&mut self) {
        drop(self.stop.take());
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// What a server needs from whoever builds its releases.
pub trait BuildHost: Send + Sync {
    /// Build `commit` of `project` as `release`. `repo` is the server's record of the
    /// project's repo; a remote build host uses its own list instead.
    /// `bases`: ask for root's line, binding each env's last-deployed commit (none: no line).
    #[allow(clippy::too_many_arguments)] // each is a distinct fact about the build
    fn build(
        &self,
        id: i64,
        project: &str,
        repo: &str,
        commit: &str,
        release: &str,
        test: &TestSettings,
        bases: Option<&[crate::line::Base]>,
        say: &mut dyn FnMut(&str),
    ) -> Result<Built>;
    fn changes(&self, deployment: i64, project: &str, from: Option<&str>, to: &str) -> Result<Changes>;
    fn tags(&self, project: &str, repo: &str, pattern: &str) -> Result<Vec<(String, String)>>;
    /// `main`'s commit on the remote; `None` when the audit can't try this repo (no deploy key).
    fn ls_remote(&self, project: &str, repo: &str) -> Option<Result<Option<String>>>;
    /// Remove old build and step folders (only where the folders are).
    fn prune(&self) {}
    /// A `git bundle` of `commit` for root step `step` (docs/root-step.md).
    fn bundle(&self, _step: i64, _project: &str, _repo: &str, _commit: &str) -> Result<Vec<u8>> {
        bail!("this build host can't make root step bundles")
    }
    /// Root step `step`'s script at `to`, as the diff from `from` or the whole file.
    fn script_changes(&self, _step: i64, _project: &str, _repo: &str, _from: Option<&str>, _to: &str, _path: &str) -> Result<Changes> {
        bail!("this build host can't show root step scripts")
    }
    /// The public key root's build lines are checked with; none: builds ask for no line.
    fn line_key(&self) -> Option<&[u8]> {
        None
    }
}

/// This machine's folders and runner: today's functions.
pub struct Local {
    pub runner: Arc<dyn Runner>,
    pub dirs: Arc<Dirs>,
}

impl BuildHost for Local {
    fn build(
        &self,
        id: i64,
        project: &str,
        repo: &str,
        commit: &str,
        release: &str,
        test: &TestSettings,
        bases: Option<&[crate::line::Base]>,
        say: &mut dyn FnMut(&str),
    ) -> Result<Built> {
        build::release_build_with(self.runner.as_ref(), &self.dirs, id, project, repo, commit, release, test, bases.unwrap_or_default(), say)
    }
    fn changes(&self, deployment: i64, project: &str, from: Option<&str>, to: &str) -> Result<Changes> {
        build::release_changes(self.runner.as_ref(), &self.dirs, deployment, project, from, to)
    }
    fn tags(&self, project: &str, repo: &str, pattern: &str) -> Result<Vec<(String, String)>> {
        build::list_tags(self.runner.as_ref(), &self.dirs, project, repo, pattern)
    }
    fn ls_remote(&self, project: &str, repo: &str) -> Option<Result<Option<String>>> {
        build::has_deploy_key(&self.dirs, repo).then(|| build::ls_remote_main(self.runner.as_ref(), &self.dirs, project, repo))
    }
    fn prune(&self) {
        build::prune(self.runner.as_ref(), &self.dirs, 14);
    }
    fn bundle(&self, step: i64, project: &str, repo: &str, commit: &str) -> Result<Vec<u8>> {
        build::root_bundle(self.runner.as_ref(), &self.dirs, step, project, repo, commit)
    }
    fn script_changes(&self, step: i64, project: &str, repo: &str, from: Option<&str>, to: &str, path: &str) -> Result<Changes> {
        build::script_changes(self.runner.as_ref(), &self.dirs, step, project, repo, from, to, path)
    }
}

/// The folders of a `[build]` section, as release builds use them.
pub fn dirs(b: &BuildConfig, artifacts: &Path) -> Dirs {
    Dirs {
        mirrors: b.mirrors.clone(),
        builds: b.builds.clone(),
        steps: b.steps.clone(),
        results: b.results.clone(),
        cargo_home: b.cargo_home.clone(),
        toolchain: b.toolchain.clone(),
        artifacts: artifacts.to_path_buf(),
        deny: b.cargo_deny.clone().zip(b.deny_config.clone()),
        nextest: b.cargo_nextest.clone(),
        fetch_hosts: b.fetch_hosts.clone(),
        fetch_max_mb: b.fetch_max_mb,
        fetch_keys: b.fetch_keys.clone(),
        repo_keys: b.repo_keys.clone(),
        zigbuild: b.zigbuild.clone(),
        zig: b.zig.clone(),
        xwin: b.xwin.clone(),
        xwin_cache: b.xwin_cache.clone(),
        win_zig: b.win_zig.clone(),
    }
}

// --- The wire -------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "req", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Request {
    /// A struct variant, so an unknown field is refused like everywhere else.
    Ping {},
    Build {
        id: i64,
        project: String,
        commit: String,
        release: String,
        test_minutes: u32,
        test_jobs: u32,
        test_tz: String,
        /// Asks for root's build line with the build: each env of the project and what the
        /// server last deployed there (`line::bases_ok`). Sent only by a server set to verify
        /// lines (`[build_host] line_key`): an older build host refuses the field.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bases: Option<Vec<crate::line::Base>>,
    },
    Changes {
        deployment: i64,
        project: String,
        from: Option<String>,
        to: String,
    },
    Tags {
        project: String,
        pattern: String,
    },
    LsRemote {
        project: String,
    },
    /// A root step's bundle (docs/root-step.md).
    Bundle {
        step: i64,
        project: String,
        commit: String,
    },
    /// A root step's script, for its approval page: answered with `Changes` (v0.3.7 on).
    ScriptDiff {
        step: i64,
        project: String,
        from: Option<String>,
        to: String,
        path: String,
    },
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub enum Reply {
    Say(String),
    Pong {
        version: String,
        building: bool,
    },
    /// The build record, then exactly `size` bytes of artifact.
    Built {
        built: Built,
        size: u64,
    },
    Changes(Changes),
    Tags(Vec<(String, String)>),
    /// `None`: no deploy key for the repo; `Some(None)`: no `main`.
    LsRemote(Option<Option<String>>),
    /// Exactly `size` bytes of bundle follow.
    Bundled {
        size: u64,
    },
    Error(String),
}

impl Reply {
    /// The reply's name on the wire, for "answered X with Y" errors.
    pub fn kind(&self) -> &'static str {
        match self {
            Reply::Say(_) => "say",
            Reply::Pong { .. } => "pong",
            Reply::Built { .. } => "built",
            Reply::Changes(_) => "changes",
            Reply::Tags(_) => "tags",
            Reply::LsRemote(_) => "ls-remote",
            Reply::Bundled { .. } => "bundled",
            Reply::Error(_) => "error",
        }
    }
}

fn hex40(c: &str) -> bool {
    c.len() == 40 && c.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

// --- The client (hub1) -------------------------------------------------------------------

/// A connection to a build host: the request goes in, replies come out.
pub trait Connect: Send + Sync {
    fn connect(&self) -> Result<Link>;
}

pub struct Link {
    pub input: Box<dyn Write + Send>,
    pub output: Box<dyn Read + Send>,
    /// The ssh process, waited for (and its error output read) when the link ends.
    pub child: Option<std::process::Child>,
}

/// ssh to the build host with only its own key and pinned host key, no other configuration.
pub struct SshConnect(pub BuildHostConfig);

impl SshConnect {
    pub fn command(&self) -> Command {
        let h = &self.0;
        let mut cmd = Command::new("/usr/bin/ssh");
        cmd.args(["-F", "none", "-i"]).arg(&h.key);
        for o in [
            "BatchMode=yes",
            "IdentitiesOnly=yes",
            "IdentityAgent=none",
            "StrictHostKeyChecking=yes",
            "GlobalKnownHostsFile=/dev/null",
            "CheckHostIP=no",
            "UpdateHostKeys=no",
            "ProxyCommand=none",
            "ProxyJump=none",
            "ControlMaster=no",
            "ControlPath=none",
            "ConnectTimeout=10",
            "ServerAliveInterval=30",
            "ServerAliveCountMax=4",
        ] {
            cmd.args(["-o", o]);
        }
        cmd.arg("-o").arg(format!("UserKnownHostsFile={}", h.known_hosts.display()));
        cmd.arg("-o").arg(format!("HostKeyAlias={}", h.alias));
        if let Some(p) = h.port {
            cmd.arg("-p").arg(p.to_string());
        }
        // The key line forces the command; this one is only what ssh needs to send.
        cmd.args(["-T", "--"]).arg(format!("{}@{}", h.user, h.address)).arg("build-bridge");
        cmd.env_remove("SSH_AUTH_SOCK");
        cmd
    }
}

impl Connect for SshConnect {
    fn connect(&self) -> Result<Link> {
        let mut child = self.command().stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().context("cannot start ssh")?;
        let input = Box::new(child.stdin.take().context("ssh stdin")?);
        let output = Box::new(child.stdout.take().context("ssh stdout")?);
        Ok(Link { input, output, child: Some(child) })
    }
}

/// Builds on another machine. Artifacts land in `artifacts`, named by this side's own hash.
pub struct Ssh {
    pub connect: Box<dyn Connect>,
    pub artifacts: PathBuf,
    /// The build host's line key (`[build_host] line_key`, the raw ed25519 public key): set,
    /// builds ask for root's line and check it with this.
    pub line_key: Option<Vec<u8>>,
}

/// One call's replies, read line by line.
struct Call {
    input: Option<Box<dyn Write + Send>>,
    output: BufReader<Box<dyn Read + Send>>,
    child: Option<std::process::Child>,
}

impl Call {
    fn next(&mut self) -> Result<Option<Reply>> {
        let mut line = Vec::new();
        (&mut self.output).take(MAX_LINE + 1).read_until(b'\n', &mut line)?;
        if line.is_empty() {
            return Ok(None);
        }
        if line.last() != Some(&b'\n') {
            bail!("the build host sent a reply line that is too long or cut short");
        }
        Ok(Some(serde_json::from_slice(&line).context("the build host sent a reply Greenshank can't read")?))
    }

    /// End the call: close our side, and say why ssh failed if it did.
    fn finish(mut self) -> String {
        drop(self.input.take());
        let Some(mut child) = self.child.take() else { return String::new() };
        let mut err = Vec::new();
        if let Some(e) = child.stderr.take() {
            let _ = e.take(4096).read_to_end(&mut err);
        }
        match child.wait() {
            Ok(s) if s.code() == Some(255) => format!(": {}", String::from_utf8_lossy(&err).trim()),
            _ => String::new(),
        }
    }
}

impl Ssh {
    fn call(&self, req: &Request) -> Result<Call> {
        let link = self.connect.connect().context("the build host is unreachable")?;
        let mut call = Call { input: Some(link.input), output: BufReader::new(link.output), child: link.child };
        let mut line = serde_json::to_vec(req)?;
        line.push(b'\n');
        let sent = call.input.as_mut().map(|i| i.write_all(&line).and_then(|()| i.flush()));
        if let Some(Err(e)) = sent {
            let why = call.finish();
            bail!("the build host is unreachable: {e}{why}");
        }
        Ok(call)
    }

    /// One request with one answer (no `say` lines expected, but they are skipped).
    fn ask(&self, req: &Request) -> Result<Reply> {
        let mut call = self.call(req)?;
        loop {
            match call.next() {
                Ok(Some(Reply::Say(_))) => continue,
                Ok(Some(Reply::Error(e))) => {
                    call.finish();
                    bail!("the build host refused: {e}");
                }
                Ok(Some(r)) => {
                    call.finish();
                    return Ok(r);
                }
                Ok(None) => {
                    let why = call.finish();
                    bail!("the build host is unreachable or ended the call without an answer{why}");
                }
                Err(e) => {
                    call.finish();
                    return Err(e);
                }
            }
        }
    }

    pub fn ping(&self) -> Result<(String, bool)> {
        match self.ask(&Request::Ping {})? {
            Reply::Pong { version, building } => Ok((version, building)),
            r => bail!("the build host answered a ping with {}", r.kind()),
        }
    }

    /// Take the artifact's bytes: exactly `size` of them, then the end; written to a fresh
    /// part file as they come, then checked and named by this side's own hash.
    fn receive(&self, r: &mut dyn Read, size: u64, built: &Built) -> Result<Built> {
        if size > build::MAX_ARTIFACT {
            bail!("the artifact is {size} bytes, over the {} byte limit", build::MAX_ARTIFACT);
        }
        let want = built.artifact.strip_prefix("blake3:").filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        let Some(want) = want else { bail!("the build host named the artifact {:?}, not blake3:<64 hex>", built.artifact) };
        let part = self.artifacts.join(format!(".incoming-{}.part", build::nonce()?));
        let result = (|| -> Result<Built> {
            let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o644).custom_flags(libc::O_NOFOLLOW).open(&part)?;
            let mut bytes = Vec::with_capacity(size.min(64 << 20) as usize);
            r.take(size).read_to_end(&mut bytes)?;
            if bytes.len() as u64 != size {
                bail!("the artifact didn't arrive intact: {} of {size} bytes", bytes.len());
            }
            let mut more = [0u8; 1];
            if r.read(&mut more)? != 0 {
                bail!("the build host sent more than the artifact's {size} bytes");
            }
            let hex = blake3::hash(&bytes).to_hex().to_string();
            if hex != want {
                bail!("the artifact didn't arrive intact: its hash is blake3:{hex}, the build record says {}", built.artifact);
            }
            // This side's own reading of the bytes: what the approval page shows.
            let glibc = crate::package::check(&bytes)?;
            build::check_fetched(&bytes, &built.fetch)?;
            let declared: Declared = serde_json::from_str(&build::declared_in(&bytes)?).context("the artifact's declarations can't be read")?;
            crate::package::check_root(&bytes, &declared.root)?;
            // The hashes come from these bytes, the ones stored, never from the build host.
            let (sha256, files) = crate::package::hashes(&bytes)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
            let stored = self.artifacts.join(format!("{hex}.tar.zst"));
            std::fs::rename(&part, &stored).with_context(|| format!("cannot store the artifact {}", stored.display()))?;
            std::fs::File::open(&self.artifacts)?.sync_all()?;
            Ok(Built {
                artifact: format!("blake3:{hex}"),
                glibc,
                toolchain: built.toolchain.clone(),
                migrations: declared.migrations,
                notes: declared.notes,
                fetch: built.fetch.clone(),
                sha256: Some(sha256),
                files,
                // The build host's word too: kept only when it is small and plain.
                checks: built.checks.clone().filter(|c| c.len() <= 40 && c.iter().all(build::plain_check)),
                // The build host's word, like the toolchain: checked for shape only.
                check_fp: built.check_fp.clone().filter(|f| f.len() == 64 && f.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))),
                // Root's line on the build host: the worker checks it against the key in server.toml.
                line: built.line.clone(),
                line_sig: built.line_sig.clone(),
            })
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&part);
        }
        result
    }
}

/// The declarations file inside an artifact (`package::DECLARED`).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Declared {
    migrations: Option<String>,
    notes: Vec<String>,
    #[serde(default)]
    root: Vec<crate::package::RootEntry>,
}

/// Part files a server stopped mid-transfer left behind: removed at start.
pub fn remove_stale_parts(artifacts: &Path) {
    let Ok(entries) = std::fs::read_dir(artifacts) else { return };
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if name.starts_with(".incoming-") && name.ends_with(".part") {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

impl BuildHost for Ssh {
    fn line_key(&self) -> Option<&[u8]> {
        self.line_key.as_deref()
    }
    fn build(
        &self,
        id: i64,
        project: &str,
        _repo: &str,
        commit: &str,
        release: &str,
        test: &TestSettings,
        bases: Option<&[crate::line::Base]>,
        say: &mut dyn FnMut(&str),
    ) -> Result<Built> {
        let req = Request::Build {
            id,
            project: project.into(),
            commit: commit.into(),
            release: release.into(),
            test_minutes: test.minutes,
            test_jobs: test.jobs,
            test_tz: test.tz.clone(),
            bases: bases.map(<[_]>::to_vec),
        };
        let mut call = self.call(&req)?;
        let mut said = 0usize;
        loop {
            match call.next() {
                Ok(Some(Reply::Say(l))) => {
                    said += l.len();
                    if said <= MAX_SAY {
                        say(&l);
                    }
                }
                Ok(Some(Reply::Built { built, size })) => {
                    let r = self.receive(&mut call.output, size, &built);
                    call.finish();
                    return r;
                }
                Ok(Some(Reply::Error(e))) => {
                    call.finish();
                    bail!("{e}");
                }
                Ok(Some(r)) => {
                    call.finish();
                    bail!("the build host answered a build with {}", r.kind());
                }
                Ok(None) => {
                    let why = call.finish();
                    bail!("lost contact with the build host during the build{why}");
                }
                Err(e) => {
                    // ssh's own words, when it was ssh that failed, say why.
                    let why = call.finish();
                    return Err(e.context(format!("lost contact with the build host during the build{why}")));
                }
            }
        }
    }
    fn changes(&self, deployment: i64, project: &str, from: Option<&str>, to: &str) -> Result<Changes> {
        match self.ask(&Request::Changes { deployment, project: project.into(), from: from.map(str::to_string), to: to.into() })? {
            Reply::Changes(c) => Ok(c),
            r => bail!("the build host answered a changes request with {}", r.kind()),
        }
    }
    fn tags(&self, project: &str, _repo: &str, pattern: &str) -> Result<Vec<(String, String)>> {
        match self.ask(&Request::Tags { project: project.into(), pattern: pattern.into() })? {
            Reply::Tags(t) => Ok(t),
            r => bail!("the build host answered a tags request with {}", r.kind()),
        }
    }
    fn ls_remote(&self, project: &str, _repo: &str) -> Option<Result<Option<String>>> {
        match self.ask(&Request::LsRemote { project: project.into() }) {
            Ok(Reply::LsRemote(r)) => r.map(Ok),
            Ok(r) => Some(Err(anyhow::anyhow!("the build host answered an ls-remote with {}", r.kind()))),
            Err(e) => Some(Err(e)),
        }
    }
    fn script_changes(&self, step: i64, project: &str, _repo: &str, from: Option<&str>, to: &str, path: &str) -> Result<Changes> {
        let req = Request::ScriptDiff { step, project: project.into(), from: from.map(str::to_string), to: to.into(), path: path.into() };
        match self.ask(&req) {
            Ok(Reply::Changes(c)) => Ok(c),
            Ok(r) => bail!("the build host answered a script request with {}", r.kind()),
            // Before v0.3.7 the build host doesn't know this request.
            Err(e) if format!("{e:#}").contains("unknown variant") => bail!("the build host is too old to show root scripts (it needs v0.3.7)"),
            Err(e) => Err(e),
        }
    }
    fn bundle(&self, step: i64, project: &str, _repo: &str, commit: &str) -> Result<Vec<u8>> {
        let mut call = self.call(&Request::Bundle { step, project: project.into(), commit: commit.into() })?;
        let r = loop {
            match call.next() {
                Ok(Some(Reply::Say(_))) => continue,
                Ok(Some(Reply::Bundled { size })) if size <= build::MAX_ARTIFACT => {
                    // Exactly `size` bytes, then the end. Nothing in it is trusted: the host's git
                    // hashes every object it takes from it.
                    let mut bytes = Vec::with_capacity(size.min(64 << 20) as usize);
                    let got = (&mut call.output).take(size).read_to_end(&mut bytes);
                    let mut more = [0u8; 1];
                    break match got {
                        Ok(_) if bytes.len() as u64 == size && matches!(call.output.read(&mut more), Ok(0)) => Ok(bytes),
                        _ => Err(anyhow::anyhow!("the bundle didn't arrive intact ({} of {size} bytes, or more after it)", bytes.len())),
                    };
                }
                Ok(Some(Reply::Error(e))) => break Err(anyhow::anyhow!("the build host refused: {e}")),
                Ok(Some(r)) => break Err(anyhow::anyhow!("the build host answered a bundle request with {}", r.kind())),
                Ok(None) => break Err(anyhow::anyhow!("the build host ended the call without the bundle")),
                Err(e) => break Err(e),
            }
        };
        call.finish();
        r
    }
}

// --- The build host (the build host) -----------------------------------------------------------------

/// `/services/greenshank/build-host.toml` (root-owned): the build folders, where artifacts
/// go, who may call, and the only projects that may be built, each with its repo.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostConfig {
    pub artifacts: PathBuf,
    /// The only account allowed on the socket (default `gshank-bh`).
    #[serde(default)]
    pub caller: Option<String>,
    pub build: BuildConfig,
    pub projects: std::collections::BTreeMap<String, String>,
}

impl HostConfig {
    pub fn parse(text: &str) -> Result<HostConfig> {
        let c: HostConfig = toml::from_str(text).context("build-host.toml")?;
        crate::config::check_build(&c.build).map_err(|e| anyhow::anyhow!("build-host.toml: {e}"))?;
        if !c.artifacts.is_absolute() {
            bail!("build-host.toml: artifacts must be an absolute path");
        }
        for name in c.projects.keys() {
            if gshank_core::config::validate_project_name(name).is_err() {
                bail!("build-host.toml: {name:?} is not a project name");
            }
        }
        Ok(c)
    }

    pub fn load(path: &Path) -> Result<HostConfig> {
        HostConfig::parse(&std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?)
    }

    fn caller(&self) -> &str {
        self.caller.as_deref().unwrap_or("gshank-bh")
    }
}

/// Read the one request line, byte by byte so nothing after it is taken: at most
/// [`MAX_REQUEST`] bytes, ending in a newline.
fn read_request(r: &mut dyn Read) -> Result<Request> {
    let mut line = Vec::new();
    let mut b = [0u8; 1];
    loop {
        if r.read(&mut b)? == 0 {
            bail!("the request ended before its newline");
        }
        if b[0] == b'\n' {
            break;
        }
        line.push(b[0]);
        if line.len() > MAX_REQUEST {
            bail!("the request is over {MAX_REQUEST} bytes");
        }
    }
    serde_json::from_slice(&line).context("not a request")
}

/// How the build host ends a build whose link dropped or that was told to stop: in
/// production the whole process exits (which also releases the lock); tests watch instead.
pub type OnDrop = Arc<dyn Fn() + Send + Sync>;

/// What production adds around [`serve`]: `on_drop` ends the build, `building` is called
/// once this connection holds the build lock (main arms the SIGTERM clean-up there, so a
/// stop sent to a ping or a tags call never touches another connection's build).
pub struct Hooks {
    pub on_drop: OnDrop,
    pub building: OnDrop,
}

/// Serve one connection: `conn` is the accepted socket (stdin under systemd's `Accept=yes`).
/// Every refusal is sent as an `error` reply; the reason also goes to stderr (the journal).
pub fn serve(cfg: &HostConfig, runner: Arc<dyn Runner>, conn: UnixStream, hooks: Hooks) -> Result<()> {
    let on_drop = hooks.on_drop.clone();
    let out = Arc::new(Mutex::new(conn.try_clone()?));
    let send = {
        let out = out.clone();
        move |r: &Reply| -> std::io::Result<()> {
            let mut line = serde_json::to_vec(r).map_err(std::io::Error::other)?;
            line.push(b'\n');
            let mut o = out.lock().unwrap_or_else(|e| e.into_inner());
            o.write_all(&line)
        }
    };
    // A refusal is sent, our side closed, and what the caller still sends read and dropped
    // (up to a request's size, for at most 10 s), so the caller reads the reason rather than
    // a reset connection.
    let refuse = |why: String| -> Result<()> {
        let _ = send(&Reply::Error(why.clone()));
        let _ = conn.shutdown(std::net::Shutdown::Write);
        let _ = conn.set_read_timeout(Some(std::time::Duration::from_secs(10)));
        let _ = std::io::copy(&mut (&conn).take(MAX_REQUEST as u64 + 1), &mut std::io::sink());
        bail!("{why}")
    };
    // Only the build host's own caller, by the kernel's word.
    let me = crate::peer::user_names().into_iter().find(|(_, n)| n == cfg.caller()).map(|(u, _)| u);
    let uid = peer_uid(&conn);
    if me.is_none() || uid != me {
        return refuse(format!("only {} may call the build host", cfg.caller()));
    }
    let mut input = conn.try_clone()?;
    let req = match read_request(&mut input) {
        Ok(r) => r,
        Err(e) => return refuse(format!("{e:#}")),
    };
    let dirs = Arc::new(dirs(&cfg.build, &cfg.artifacts));
    let repo = |project: &str| cfg.projects.get(project).cloned();
    let lock_path = cfg.build.steps.join(".build-host.lock");
    match req {
        Request::Ping {} => {
            let building = match open_lock(&lock_path) {
                Ok(f) => !try_lock(&f, libc::LOCK_SH),
                Err(_) => false,
            };
            send(&Reply::Pong { version: crate::metrics::VERSION.to_string(), building })?;
        }
        Request::Changes { deployment, project, from, to } => {
            if repo(&project).is_none() || deployment < 1 || !hex40(&to) || from.as_deref().is_some_and(|f| !hex40(f)) {
                return refuse(format!("not a changes request this build host takes (project {project:?})"));
            }
            match build::release_changes(runner.as_ref(), &dirs, deployment, &project, from.as_deref(), &to) {
                Ok(c) => send(&Reply::Changes(c))?,
                Err(e) => return refuse(format!("{e:#}")),
            }
        }
        Request::Tags { project, pattern } => {
            let Some(r) = repo(&project) else { return refuse(format!("{project:?} is not in build-host.toml")) };
            match build::list_tags(runner.as_ref(), &dirs, &project, &r, &pattern) {
                Ok(t) => send(&Reply::Tags(t))?,
                Err(e) => return refuse(format!("{e:#}")),
            }
        }
        Request::LsRemote { project } => {
            let Some(r) = repo(&project) else { return refuse(format!("{project:?} is not in build-host.toml")) };
            if !build::has_deploy_key(&dirs, &r) {
                send(&Reply::LsRemote(None))?;
            } else {
                match build::ls_remote_main(runner.as_ref(), &dirs, &project, &r) {
                    Ok(m) => send(&Reply::LsRemote(Some(m)))?,
                    Err(e) => return refuse(format!("{e:#}")),
                }
            }
        }
        Request::ScriptDiff { step, project, from, to, path } => {
            let Some(r) = repo(&project) else { return refuse(format!("{project:?} is not in build-host.toml")) };
            if step < 1 || !hex40(&to) || from.as_deref().is_some_and(|f| !hex40(f)) || !gshank_statement::script_path_ok(&path) {
                return refuse("not a script request this build host takes (step, commit or path)".into());
            }
            match build::script_changes(runner.as_ref(), &dirs, step, &project, &r, from.as_deref(), &to, &path) {
                Ok(c) => send(&Reply::Changes(c))?,
                Err(e) => return refuse(format!("{e:#}")),
            }
        }
        Request::Bundle { step, project, commit } => {
            let Some(r) = repo(&project) else { return refuse(format!("{project:?} is not in build-host.toml")) };
            if step < 1 || !hex40(&commit) {
                return refuse("not a bundle request this build host takes (step or commit)".into());
            }
            match build::root_bundle(runner.as_ref(), &dirs, step, &project, &r, &commit) {
                Ok(b) => {
                    send(&Reply::Bundled { size: b.len() as u64 })?;
                    let mut o = out.lock().unwrap_or_else(|e| e.into_inner());
                    o.write_all(&b)?;
                }
                Err(e) => return refuse(format!("{e:#}")),
            }
        }
        Request::Build { id, project, commit, release, test_minutes, test_jobs, test_tz, bases } => {
            let Some(r) = repo(&project) else { return refuse(format!("{project:?} is not in build-host.toml")) };
            let test = TestSettings::new(Some(test_minutes as i64), Some(test_jobs as i64), Some(test_tz.clone()));
            if id < 1
                || !hex40(&commit)
                || !crate::api::release_name_ok(&release)
                || test.minutes != test_minutes
                || test.jobs != test_jobs.min(crate::build::MAX_JOBS)
                || test.tz != test_tz
                || bases.as_deref().is_some_and(|b| !crate::line::bases_ok(b))
            {
                return refuse("not a build this build host takes (build id, commit, release name, test settings or envs)".into());
            }
            let lock = open_lock(&lock_path)?;
            if !try_lock(&lock, libc::LOCK_EX) {
                return refuse("the build host is already building".into());
            }
            (hooks.building)();
            // Under the lock: nothing of another build is running, so what a killed build
            // host left behind can be stopped and swept. Release jobs are `<build id>-…`;
            // the audit's and the poll's (`audit-*`, `poll-*`) are left alone.
            runner.stop_jobs(&["[0-9]*"]);
            build::sweep_builds(runner.as_ref(), &dirs, |tag| tag.starts_with(|c: char| c.is_ascii_digit()));
            build::prune(runner.as_ref(), &dirs, 14);
            // The link dropping (or anything more arriving) ends this build.
            let mine = format!("{id}-*");
            let finished = Arc::new(std::sync::atomic::AtomicBool::new(false));
            {
                let (runner, on_drop, mine, finished) = (runner.clone(), on_drop.clone(), mine.clone(), finished.clone());
                std::thread::Builder::new().name("gshank-bh-link".into()).spawn(move || {
                    let mut b = [0u8; 1];
                    let _ = input.read(&mut b);
                    // Once the reply is complete, hub1 closing its side is the normal end.
                    if !finished.load(std::sync::atomic::Ordering::SeqCst) {
                        runner.stop_jobs(&[&mine]);
                        on_drop();
                    }
                })?;
            }
            let mut said_ok = true;
            let beat = Heartbeat::start(send.clone(), HEARTBEAT);
            let built = build::release_build_with(runner.as_ref(), &dirs, id, &project, &r, &commit, &release, &test, bases.as_deref().unwrap_or_default(), |l| {
                beat.said(l);
                said_ok = said_ok && send(&Reply::Say(l.to_string())).is_ok();
            });
            // Stopped before the `built` line: nothing may come between it and the artifact.
            beat.stop();
            if !said_ok {
                runner.stop_jobs(&[&mine]);
                on_drop();
                bail!("the link to the server dropped during build {id}");
            }
            match built {
                Ok(mut b) => {
                    // hub1 works these out from the bytes it stores; an older hub1
                    // refuses fields it doesn't know, so they are never sent.
                    b.sha256 = None;
                    b.files.clear();
                    // Root's line goes only to a server that asked for it.
                    if bases.is_none() {
                        b.line = None;
                        b.line_sig = None;
                    }
                    let hex = b.artifact.trim_start_matches("blake3:");
                    let mut f = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(dirs.artifacts.join(format!("{hex}.tar.zst")))?;
                    let size = f.metadata()?.len();
                    send(&Reply::Built { built: b, size })?;
                    let mut o = out.lock().unwrap_or_else(|e| e.into_inner());
                    let sent = std::io::copy(&mut (&mut f).take(size), &mut *o)?;
                    if sent != size {
                        bail!("the artifact shrank while it was sent");
                    }
                    finished.store(true, std::sync::atomic::Ordering::SeqCst);
                }
                Err(e) => return refuse(format!("{e:#}")),
            }
            drop(lock);
        }
    }
    let _ = out.lock().unwrap_or_else(|e| e.into_inner()).shutdown(std::net::Shutdown::Write);
    Ok(())
}

/// The connecting process's uid, as the kernel recorded it at connect time.
fn peer_uid(conn: &UnixStream) -> Option<u32> {
    use std::os::fd::AsRawFd;
    let mut c = libc::ucred { pid: 0, uid: u32::MAX, gid: u32::MAX };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: getsockopt writes at most `len` bytes into `c`.
    let r = unsafe { libc::getsockopt(conn.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, (&mut c as *mut libc::ucred).cast(), &mut len) };
    (r == 0 && len as usize == std::mem::size_of::<libc::ucred>()).then_some(c.uid)
}

fn open_lock(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(path)
}

fn try_lock(f: &std::fs::File, how: libc::c_int) -> bool {
    use std::os::fd::AsRawFd;
    // SAFETY: flock on an open descriptor we own.
    unsafe { libc::flock(f.as_raw_fd(), how | libc::LOCK_NB) == 0 }
}

/// The build host's runner: `base` with build-host.toml's `[build] memory_lease`, so
/// hub1's builds use `gshank-build-heavy@` for their compile and test steps as the build host's do.
pub(crate) fn host_runner(cfg: &HostConfig, base: build::Systemd) -> build::Systemd {
    base.leasing(cfg.build.memory_lease)
}

/// `gshank-server build-host [build-host.toml]`, run per connection by
/// `gshank-buildhost@.service` with the socket as stdin. SIGTERM stops the running build's
/// units first.
pub fn main(path: &Path) -> i32 {
    use std::os::fd::FromRawFd;
    let cfg = match HostConfig::load(path).and_then(|c| {
        crate::config::check_deny(&c.build)?;
        crate::config::check_toolchain(&c.build)?;
        Ok(c)
    }) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("gshank build-host: {e:#}");
            return 78;
        }
    };
    // SAFETY: under systemd's Accept=yes, descriptor 0 is the connection, ours to own.
    let conn = unsafe { UnixStream::from_raw_fd(0) };
    let runner: Arc<dyn Runner> = Arc::new(host_runner(&cfg, build::Systemd::new()));
    let on_drop: OnDrop = Arc::new(|| std::process::exit(3));
    let r2 = runner.clone();
    let building: OnDrop = Arc::new(move || on_sigterm(r2.clone()));
    match serve(&cfg, runner, conn, Hooks { on_drop, building }) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("gshank build-host: {e:#}");
            1
        }
    }
}

static TERM_PIPE: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

extern "C" fn on_term(_: libc::c_int) {
    let fd = TERM_PIPE.load(std::sync::atomic::Ordering::Relaxed);
    if fd >= 0 {
        // SAFETY: write(2) is async-signal-safe.
        unsafe { libc::write(fd, b"t".as_ptr().cast(), 1) };
    }
}

/// On SIGTERM: stop every release-build unit (only one build runs, under the lock), then exit.
fn on_sigterm(runner: Arc<dyn Runner>) {
    let mut fds = [0; 2];
    // SAFETY: pipe2 fills two descriptors; the handler only writes to one of them.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return;
    }
    TERM_PIPE.store(fds[1], std::sync::atomic::Ordering::Relaxed);
    // SAFETY: installing a handler that only calls write(2).
    unsafe { libc::signal(libc::SIGTERM, on_term as *const () as libc::sighandler_t) };
    let _ = std::thread::Builder::new().name("gshank-bh-term".into()).spawn(move || {
        use std::os::fd::FromRawFd;
        // SAFETY: the read end is ours.
        let mut r = unsafe { std::fs::File::from_raw_fd(fds[0]) };
        let mut b = [0u8; 1];
        if r.read(&mut b).unwrap_or(0) == 1 {
            runner.stop_jobs(&["[0-9]*"]);
            std::process::exit(143);
        }
    });
}
