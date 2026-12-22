//! `gshank hook pre-push <remote> <url>` (docs/push-checks.md §1): check what the push
//! sends, refuse what must not go out, and record every push. Also the unsent record
//! queue (`<GSHANK_HOME>/unsent/`), which `hook flush` empties.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use gshank_core::record::RunState;
use gshank_core::remote::{display_key, strip_credentials};
use gshank_core::time::now_ms;
use gshank_core::{ExitCode, cache_hash};

use crate::build_info;
use crate::client;
use crate::git::Refusal;
use crate::prepush::{self, Kind};
use crate::pushcache;
use crate::store::{Store, project_from_git_dir};

/// What the hook owes one pushed commit, once its check has been looked up, started or
/// joined, and waited on.
enum Outcome {
    /// A pass already counted at once (server row or local run): `kind = cached`.
    Cached { run_id: String },
    /// This hook's check finished (or was still going) with this result.
    Ran { run_id: String, verdict: &'static str },
}

/// One row of the server's `push_checks` table, as the hook sends and queues it.
#[derive(serde::Serialize, serde::Deserialize)]
struct Row {
    remote: String,
    commit: String,
    refs: Vec<String>,
    verdict: String,
    kind: String,
    dirty: bool,
    run_id: String,
    steps_hash: String,
    gshank_build: String,
}

/// Each server call's limit while git holds the remote's connection open.
const HOOK_TIMEOUT: Duration = Duration::from_secs(10);
/// The server takes at most this many refs per row (api.rs).
const MAX_REFS: usize = 32;

/// `POST /v1/push-checks`, classified the way the hook's rules need it.
fn post_row(row: &Row) -> std::result::Result<(), PostError> {
    let body = match serde_json::to_value(row) {
        Ok(b) => b,
        Err(_) => return Err(PostError::Refused("the record could not be encoded".into())),
    };
    let r = client::call_within("POST", "/v1/push-checks", Some(&body), HOOK_TIMEOUT);
    match r {
        Ok((201, _)) => Ok(()),
        Ok((400, v)) => Err(PostError::Refused(client::line(&v["error"]))),
        // A server error is no answer about this row: queue it, as when the server is down.
        Ok((code, _)) if code >= 500 => Err(PostError::Down),
        Ok((code, v)) => Err(PostError::Refused(format!("server answered {code}: {}", client::line(&v["error"])))),
        Err(_) => Err(PostError::Down),
    }
}

enum PostError {
    /// The server can't be reached: the row goes to `unsent/`.
    Down,
    /// The server answered and refuses the row (a bad remote spelling): there is no
    /// point queuing it.
    Refused(String),
}

impl std::fmt::Display for PostError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PostError::Down => f.write_str("the Greenshank server cannot be reached"),
            PostError::Refused(m) => f.write_str(m),
        }
    }
}

/// Queue a row for the next hook or `hook flush`.
fn queue(store: &Store, row: &Row) -> Result<()> {
    let dir = store.home.join("unsent");
    std::fs::create_dir_all(&dir).context("create the unsent folder")?;
    let name = format!("{}-{}-{}-{}.json", now_ms(), std::process::id(), row.run_id, row.commit);
    gshank_core::fsutil::write_json_atomic(&dir.join(name), row)?;
    Ok(())
}

/// Send every queued row; each file is deleted once the server has taken it. Returns
/// how many are left. Each file is claimed first (renamed to `.sending-<pid>`), so two
/// flushes at once never send a row twice; the first "server down" stops the round, so a
/// stuck server costs one timeout, not one per file. A row the server refuses is set aside
/// as `.refused`, with the reason printed: retrying it would never succeed.
pub fn flush(store: &Store) -> Result<usize> {
    let dir = store.home.join("unsent");
    reclaim(&dir);
    let Ok(entries) = std::fs::read_dir(&dir) else { return Ok(0) };
    let mut files: Vec<_> = entries.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "json")).collect();
    files.sort();
    let mut left = 0;
    let mut down = false;
    for path in files {
        if down {
            left += 1;
            continue;
        }
        let claimed = path.with_extension(format!("sending-{}", std::process::id()));
        if std::fs::rename(&path, &claimed).is_err() {
            continue; // another flush took it
        }
        let row: Row = match gshank_core::fsutil::read_json(&claimed) {
            Ok(r) => r,
            Err(_) => {
                // An unreadable file would block the queue forever; move it aside.
                let _ = std::fs::rename(&claimed, path.with_extension("broken"));
                left += 1;
                continue;
            }
        };
        match post_row(&row) {
            Ok(()) => match std::fs::remove_file(&claimed) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => eprintln!("gshank: the server took {} but it could not be removed: {e}", claimed.display()),
            },
            Err(PostError::Refused(why)) => {
                let aside = path.with_extension("refused");
                eprintln!("gshank: the server refused the queued record {}: {why}", aside.display());
                let _ = std::fs::rename(&claimed, aside);
            }
            Err(PostError::Down) => {
                let _ = std::fs::rename(&claimed, &path);
                down = true;
                left += 1;
            }
        }
    }
    Ok(left)
}

/// Put back the files a killed flush had claimed (`.sending-<pid>` whose process is gone).
/// Sending one twice is safe: the table is append-only with no unique key, and the audit only
/// asks whether a pass exists.
fn reclaim(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for p in entries.flatten().map(|e| e.path()) {
        let pid = p.extension().and_then(|x| x.to_str()).and_then(|x| x.strip_prefix("sending-")).and_then(|n| n.parse::<u32>().ok());
        if let Some(pid) = pid
            && !Path::new(&format!("/proc/{pid}")).exists()
        {
            let _ = std::fs::rename(&p, p.with_extension("json"));
        }
    }
}

/// How many queued rows were set aside (`.refused`, `.broken`): never retried, so say so.
fn set_aside(dir: &Path) -> usize {
    std::fs::read_dir(dir).map(|es| es.flatten().filter(|e| e.path().extension().is_some_and(|x| x == "refused" || x == "broken")).count()).unwrap_or(0)
}

/// The repo this push comes from (design §1, step 2): git's own environment is still
/// set (the hook runs with `GIT_DIR` and friends), and it is the push's repo, not the
/// current folder's. Every later git call goes through t102's `git()`, which strips
/// those variables.
fn common_dir_from_env() -> Result<PathBuf> {
    let out = Command::new("git").args(["rev-parse", "--git-common-dir"]).output().context("cannot run git (is it installed?)")?;
    if !out.status.success() {
        return Err(Refusal("cannot find the git repo of this push".into()).into());
    }
    let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let p = PathBuf::from(&raw);
    Ok(if p.is_absolute() { p } else { std::env::current_dir().context("find the current directory")?.join(p) })
}

/// The release-tag pattern the server set for the project this remote belongs to
/// (design §1, amended): only from the server, never from the repo's `gshank.toml`,
/// which any branch can change.
fn release_pattern(url: &str) -> Option<String> {
    let (code, v) = client::call_within("GET", "/v1/projects", None, HOOK_TIMEOUT).ok()?;
    if code != 200 {
        return None;
    }
    let key = display_key(&strip_credentials(url));
    v.as_array()?.iter().find(|p| display_key(p["repo"].as_str().unwrap_or("")) == key)?["release_tags"].as_str().map(|s| s.to_string())
}

/// Peel a pushed tag to the commit it points at; a tag of a tree or blob is refused.
fn peel(repo: &Path, sha: &str, what: &str) -> Result<String> {
    let mut c = crate::git::git(repo);
    c.args(["rev-parse", "--quiet", &format!("{sha}^{{commit}}")]);
    let out = c.output().context("cannot run git")?;
    if !out.status.success() {
        return Err(Refusal(format!("{what} ({short}) does not point at a commit", short = &sha[..8])).into());
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Two hooks pushing the same commit at the same moment both find no `pushcache::active`
/// run (design §1, step 5): an exclusive flock held from just before that check until the
/// run record exists, so only one of them calls `start_check`. Never blocks for more than
/// 10 s (git holds the remote's connection open); then the caller goes on without the lock.
fn start_lock(store: &Store, sha: &str) -> Result<Option<std::fs::File>> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    let path = store.home.join("runs").join(format!(".start-{sha}.lock"));
    let f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)
        .with_context(|| format!("cannot open the start lock {}", path.display()))?;
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let rc = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            return Ok(Some(f));
        }
        match std::io::Error::last_os_error().raw_os_error() {
            Some(e) if e != libc::EWOULDBLOCK && e != libc::EAGAIN && e != libc::EINTR => {
                return Err(std::io::Error::last_os_error()).with_context(|| format!("cannot take the start lock {}", path.display()));
            }
            _ => {}
        }
        if Instant::now() >= deadline {
            eprintln!("gshank: the start lock for {} is still held after 10 s; going on without it", &sha[..8]);
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Start `gshank check --commit <sha> --git-dir <repo>` and take its id.
fn start_check(repo: &Path, sha: &str) -> Result<String> {
    // `/proc/self/exe`: the check is this hook's own build, even if gshank was replaced
    // during the push.
    let out = match Command::new("/proc/self/exe").args(["check", "--commit", sha, "--git-dir"]).arg(repo).output() {
        Ok(o) => o,
        Err(e) => return Err(Refusal(format!("could not start the check ({e}); push again")).into()),
    };
    if !out.status.success() {
        let msg = String::from_utf8_lossy(&out.stderr).lines().next().unwrap_or("").to_string();
        return Err(Refusal(msg).into());
    }
    let id = String::from_utf8_lossy(&out.stdout).lines().next().unwrap_or("").trim().to_string();
    if !gshank_core::time::is_valid_run_id(&id) {
        return Err(Refusal("the check printed no run id".into()).into());
    }
    Ok(id)
}

/// Wait until `deadline` for the run to finish: its final verdict, or "still running".
fn wait_for_run(store: &Store, id: &str, deadline: Instant) -> &'static str {
    loop {
        if let Ok(rec) = store.load(id) {
            match rec.state {
                RunState::Done => return rec.exit.map(|e| if e == 0 { "passed" } else { "failed" }).unwrap_or("lost"),
                RunState::Lost => return "lost",
                // A joined run whose process died never finishes: look once more, then call it lost.
                _ if !pushcache::is_alive(&rec) => {
                    std::thread::sleep(Duration::from_millis(1500));
                    match store.load(id) {
                        Ok(r) if r.state.is_final() => continue,
                        Ok(r) if pushcache::is_alive(&r) => {}
                        _ => return "lost",
                    }
                }
                _ => {}
            }
        }
        if Instant::now() >= deadline {
            return "still running";
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// The hook's wait, overridable for tests.
fn wait_s() -> u64 {
    std::env::var("GSHANK_HOOK_WAIT_S").ok().and_then(|s| s.parse().ok()).unwrap_or(60)
}

/// `gshank hook pre-push <remote> <url>` (design §1). Returns the exit code: Ok lets
/// the push go on, a Refusal refuses it.
pub fn pre_push(remote: &str, url: &str) -> Result<ExitCode> {
    if std::env::var_os("GSHANK_STEP").is_some() {
        return Err(Refusal("no pushes from inside a check step".into()).into());
    }
    let _ = remote; // the remote's name is for git; the URL is what gets recorded
    let repo = common_dir_from_env()?;
    let store = Store::open()?;
    // Send any records queued by an earlier hook (design §1, step 3).
    if let Ok(left) = flush(&store)
        && left > 0
    {
        eprintln!("gshank: {left} record(s) still waiting for the server");
    }

    // Bytes, then lossy text: a branch name that isn't UTF-8 must not refuse a branch push;
    // `parse` still checks every sha strictly.
    let mut raw = Vec::new();
    std::io::stdin().read_to_end(&mut raw).context("read git's lines")?;
    let stdin = String::from_utf8_lossy(&raw);
    let refs = prepush::parse(&stdin).map_err(Refusal)?;
    if refs.is_empty() {
        return Ok(ExitCode::Ok); // a push with nothing to send
    }

    // The release pattern comes only from the server (design, amended); with no server
    // answer or no pattern, every tag is treated as a release tag.
    let pattern = release_pattern(url).unwrap_or_else(|| "*".to_string());

    // Distinct commits, each looked at once, with the refs that push it; `gated` means a
    // refusal applies (main or a release tag).
    let mut commits: Vec<(String, bool, Vec<String>)> = Vec::new();
    for r in &refs {
        let kind = prepush::classify(r, Some(&pattern));
        if matches!(kind, Kind::Delete | Kind::OtherTag) {
            continue;
        }
        let sha = if kind == Kind::ReleaseTag { peel(&repo, &r.local_sha, &r.local_ref)? } else { r.local_sha.clone() };
        let gated = matches!(kind, Kind::Main | Kind::ReleaseTag);
        match commits.iter_mut().find(|(c, ..)| *c == sha) {
            Some((_, g, rs)) => {
                *g = *g || gated;
                rs.push(r.remote_ref.clone());
            }
            None => commits.push((sha, gated, vec![r.remote_ref.clone()])),
        }
    }
    if commits.is_empty() {
        return Ok(ExitCode::Ok); // deletions and non-release tags only
    }

    let remote = strip_credentials(url);
    let mut rows: Vec<(Row, bool)> = Vec::new();
    let mut refusal: Option<String> = None;

    // Start or join every check first, main and release tags first so theirs queue ahead
    // (checks run one at a time), then wait on one deadline for the whole push: git holds
    // GitHub's connection open meanwhile.
    commits.sort_by_key(|(_, gated, _)| !*gated);
    let mut looked = Vec::new();
    for (sha, gated, pushed_refs) in commits {
        match look_up(&repo, &store, &sha) {
            Ok((outcome, hash)) => looked.push((sha, gated, pushed_refs, outcome, hash)),
            Err(e) if gated => return Err(e),
            // Other branches never refuse (design §1): say why there is no record and go on.
            Err(e) => eprintln!("gshank: {} not checked: {e:#}", &sha[..8]),
        }
    }
    let deadline = Instant::now() + Duration::from_secs(wait_s());
    for (sha, gated, pushed_refs, outcome, hash) in looked {
        let outcome = match outcome {
            Outcome::Ran { run_id, .. } => {
                let verdict = wait_for_run(&store, &run_id, deadline);
                Outcome::Ran { run_id, verdict }
            }
            cached => cached,
        };
        let (run_id, verdict, kind) = match outcome {
            Outcome::Cached { run_id } => (run_id, "passed", "cached"),
            Outcome::Ran { run_id, verdict } => {
                if gated {
                    match verdict {
                        "passed" => {}
                        "still running" => {
                            refusal.get_or_insert_with(|| format!("checking (`gshank wait {run_id}`); push again once it passes"));
                        }
                        other => {
                            let next = if other == "failed" { format!("`gshank log {run_id}` shows why") } else { "push again to start a new check".to_string() };
                            refusal.get_or_insert_with(|| format!("check {run_id} {other}; the push is refused ({next})"));
                        }
                    }
                }
                // A branch check still going has no verdict a row may carry; it says `lost`
                // until the run is seen again (`check --commit --record` adds the real one).
                let verdict = if verdict == "still running" {
                    eprintln!("gshank: {run_id} is still running; its record says lost until the run is seen again");
                    "lost"
                } else {
                    verdict
                };
                (run_id, verdict, if gated { "push" } else { "advisory" })
            }
        };
        let build = build_info::build_id().to_string();
        // The server takes at most MAX_REFS refs a row: a push of more is several rows.
        for refs in pushed_refs.chunks(MAX_REFS) {
            let row = Row {
                remote: remote.clone(),
                commit: sha.clone(),
                refs: refs.to_vec(),
                verdict: verdict.into(),
                kind: kind.into(),
                dirty: false,
                run_id: run_id.clone(),
                steps_hash: hash.clone(),
                gshank_build: build.clone(),
            };
            rows.push((row, gated));
        }
    }

    if let Some(msg) = refusal {
        return Err(Refusal(msg).into());
    }

    // Record one row per pushed commit. A gated push (main or a release tag, cached or not)
    // may only go on recorded: if the server can't take the row, a local pass plus
    // GSHANK_PUSH_UNRECORDED=1 overrides.
    let unrecorded_ok = std::env::var_os("GSHANK_PUSH_UNRECORDED").is_some_and(|v| v == "1");
    for (row, gated) in &rows {
        match post_row(row) {
            Ok(()) => {}
            Err(PostError::Refused(why)) => {
                // The server knows this push and refuses its remote (design, amended).
                if *gated {
                    return Err(Refusal(format!("the server refuses this remote ({remote}): {why}")).into());
                }
                eprintln!("gshank: the server refused the record for {}: {why}", &row.commit[..8]);
            }
            Err(PostError::Down) => {
                if *gated {
                    let local = pushcache::local_pass(&store, &row.commit, &row.steps_hash, &row.gshank_build).is_some();
                    if !local {
                        return Err(
                            Refusal("the server cannot be reached and this commit has no local pass; the push is refused (wait for the server, then push again)".into()).into()
                        );
                    }
                    if !unrecorded_ok {
                        return Err(Refusal("the server cannot be reached; the push is refused (the commit passed locally: GSHANK_PUSH_UNRECORDED=1 pushes it unrecorded, the record waits in unsent/)".into()).into());
                    }
                    eprintln!("gshank: the server cannot be reached; the push goes on unrecorded (GSHANK_PUSH_UNRECORDED=1, pass recorded locally)");
                }
                match queue(&store, row) {
                    Ok(()) => {}
                    Err(e) if *gated => return Err(e.context("queue the record for the next hook")),
                    Err(e) => eprintln!("gshank: the record for {} could not be queued: {e:#}", &row.commit[..8]),
                }
            }
        }
    }
    Ok(ExitCode::Ok)
}

/// One pushed commit (design §1, step 5): a recorded pass counts at once (the server's,
/// else a local one); otherwise start or join its check (the caller waits).
/// Returns the outcome and the commit's `steps_hash`.
fn look_up(repo: &Path, store: &Store, sha: &str) -> Result<(Outcome, String)> {
    let config = crate::config_from_commit(repo, sha)?;
    let hash = cache_hash(&config.steps, std::env::var("RUSTUP_TOOLCHAIN").ok().as_deref());
    let build = build_info::build_id();
    let project = config.project_name.clone().unwrap_or_else(|| project_from_git_dir(repo));

    // A server row's run id goes into a file name if the row is queued: only a valid id counts.
    let server_hit = match client::call_within("GET", &format!("/v1/push-checks?commit={sha}"), None, HOOK_TIMEOUT) {
        Ok((200, v)) => v.as_array().and_then(|rows| {
            rows.iter()
                .find(|r| {
                    r["verdict"] == "passed"
                        && r["dirty"] == false
                        && r["steps_hash"] == hash.as_str()
                        && r["gshank_build"] == build
                        && r["run_id"].as_str().is_some_and(gshank_core::time::is_valid_run_id)
                })
                .and_then(|r| r["run_id"].as_str().map(str::to_string))
        }),
        _ => None,
    };
    if let Some(run_id) = server_hit.or_else(|| pushcache::local_pass(store, sha, &hash, build)) {
        return Ok((Outcome::Cached { run_id }, hash));
    }
    // Held until after start_check returns: by then the run record exists, so a hook that
    // waits for the lock finds it active and joins, instead of starting a second check.
    let _start_lock = start_lock(store, sha)?;
    let id = match pushcache::active(store, &project, sha, &hash, build) {
        Some(id) => id,
        None => start_check(repo, sha)?,
    };
    println!("{id}");
    eprintln!("gshank: checking {} ({})", &sha[..8], project);
    Ok((Outcome::Ran { run_id: id, verdict: "still running" }, hash))
}

/// `gshank hook flush`: send every queued record now.
pub fn flush_cmd(store: &Store) -> Result<ExitCode> {
    let left = flush(store)?;
    let aside = set_aside(&store.home.join("unsent"));
    if aside > 0 {
        eprintln!("gshank: {aside} record(s) were set aside as .refused or .broken in {}; they are never sent", store.home.join("unsent").display());
    }
    if left == 0 {
        println!("all records sent");
    } else {
        eprintln!("gshank: {left} record(s) still waiting for the server");
        return Err(Refusal("some records could not be sent".into()).into());
    }
    Ok(ExitCode::Ok)
}

/// `gshank check --commit <sha> --record`: after a pass, record it with `kind = record`
/// and no refs (design §1, "Clearing an alert"). The remote is the repo's `origin`,
/// credentials stripped.
pub fn record_pass(store: &Store, repo: &Path, rec: &gshank_core::RunRecord) -> Result<()> {
    let mut c = crate::git::git(repo);
    c.args(["remote", "get-url", "origin"]);
    let out = c.output().context("cannot run git")?;
    if !out.status.success() {
        return Err(Refusal("no origin remote to record against".into()).into());
    }
    let url = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let row = Row {
        remote: strip_credentials(&url),
        commit: rec.snapshot.commit.clone(),
        refs: vec![],
        verdict: "passed".into(),
        kind: "record".into(),
        dirty: false,
        run_id: rec.id.clone(),
        steps_hash: rec.steps_hash.clone(),
        gshank_build: rec.gshank_build.clone(),
    };
    match post_row(&row) {
        Ok(()) => println!("recorded the pass for {} as {run_id}", &row.commit[..8], run_id = row.run_id),
        Err(PostError::Down) => {
            queue(store, &row)?;
            eprintln!("gshank: the server cannot be reached; the record is queued for the next hook");
        }
        Err(PostError::Refused(why)) => return Err(Refusal(format!("the server refused the record: {why}")).into()),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;

    /// A Unix-socket server that answers every request with one fixed HTTP response.
    fn fake_server(sock: &std::path::Path, status: String, body: String) {
        let l = UnixListener::bind(sock).unwrap();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                serve_one(s, &status, &body);
            }
        });
        std::thread::sleep(std::time::Duration::from_millis(50));
    }

    /// Read one HTTP request (to its end-of-headers) and answer it.
    fn serve_one(s: std::os::unix::net::UnixStream, status: &str, body: &str) {
        serve_counting(s, status, body, None)
    }

    /// Answers one request; counts it first in `posts` if it is a push-check post. Only those
    /// count: another test in the binary may reach the socket while this one has it set.
    fn serve_counting(mut s: std::os::unix::net::UnixStream, status: &str, body: &str, posts: Option<&std::sync::atomic::AtomicUsize>) {
        let mut req = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match s.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => req.extend_from_slice(&buf[..n]),
            }
            // Read the whole request, headers and body: closing with unread bytes queued
            // resets the connection, and the client then loses its reply.
            let Some(hd) = req.windows(4).position(|w| w == b"\r\n\r\n") else { continue };
            let head = String::from_utf8_lossy(&req[..hd]).to_string();
            let need = head.lines().find_map(|l| l.strip_prefix("Content-Length: ")).and_then(|n| n.trim().parse().ok()).unwrap_or(0) + hd;
            if req.len() >= need {
                break;
            }
        }
        if let Some(n) = posts
            && req.starts_with(b"POST /v1/push-checks ")
        {
            n.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        let _ = write!(s, "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
    }

    fn test_row(n: u8) -> Row {
        Row {
            remote: format!("git@github.com:o/r{n}.git"),
            commit: "a".repeat(40),
            refs: vec!["refs/heads/main".into()],
            verdict: "passed".into(),
            kind: "cached".into(),
            dirty: false,
            run_id: format!("c-20261020-00000{n}-aaaa"),
            steps_hash: "h".into(),
            gshank_build: "b".into(),
        }
    }

    #[test]
    fn the_start_lock_lives_in_runs_with_mode_600_and_refuses_a_symlink() {
        use std::os::unix::fs::MetadataExt;
        let d = tempfile::tempdir().unwrap();
        let store = Store { home: d.path().join("home") };
        std::fs::create_dir_all(store.home.join("runs")).unwrap();
        let sha = "a".repeat(40);
        let lock = start_lock(&store, &sha).unwrap();
        assert!(lock.is_some(), "it takes the lock at once");
        let path = store.home.join("runs").join(format!(".start-{sha}.lock"));
        assert!(path.is_file(), "the lock file is runs/.start-<sha>.lock");
        let mode = std::fs::metadata(&path).unwrap().mode() & 0o777;
        assert_eq!(mode, 0o600, "only the owner can touch it: {mode:o}");

        // A symlink at a lock name is not a lock: O_NOFOLLOW refuses it, and the target is left alone.
        let other = "b".repeat(40);
        let link = store.home.join("runs").join(format!(".start-{other}.lock"));
        std::os::unix::fs::symlink(&path, &link).unwrap();
        let e = start_lock(&store, &other).unwrap_err();
        assert!(format!("{e:#}").contains("cannot open the start lock"), "{e:#}");
        assert!(path.is_file(), "the file it points at is left alone");
    }

    #[test]
    fn peel_takes_a_tag_to_its_commit_and_refuses_the_rest() {
        let d = tempfile::tempdir().unwrap();
        let git = |args: &[&str]| {
            let o = std::process::Command::new("git")
                .arg("-C")
                .arg(d.path())
                .args(args)
                .env("GIT_AUTHOR_NAME", "t")
                .env("GIT_AUTHOR_EMAIL", "t@t")
                .env("GIT_COMMITTER_NAME", "t")
                .env("GIT_COMMITTER_EMAIL", "t@t")
                .output()
                .unwrap();
            assert!(o.status.success(), "{args:?} {}", String::from_utf8_lossy(&o.stderr));
            o
        };
        git(&["init", "-q", "-b", "main"]);
        std::fs::write(d.path().join("f"), "x").unwrap();
        git(&["add", "f"]);
        git(&["commit", "-q", "-m", "c1"]);
        let sha = String::from_utf8_lossy(&git(&["rev-parse", "HEAD"]).stdout).trim().to_string();
        // An annotated tag: what git sends for the push is the tag object, not the commit.
        git(&["tag", "-a", "-m", "v1", "v1"]);
        let tag = String::from_utf8_lossy(&git(&["rev-parse", "v1^{tag}"]).stdout).trim().to_string();
        assert_ne!(tag, sha, "the tag object is its own sha");
        assert_eq!(peel(d.path(), &tag, "the tag v1").unwrap(), sha, "the tag comes down to its commit");
        assert_eq!(peel(d.path(), &sha, "refs/heads/main").unwrap(), sha, "a commit peels to itself");
        let e = peel(d.path(), &"f".repeat(40), "refs/heads/nowhere").unwrap_err();
        assert!(e.to_string().contains("does not point at a commit"), "{e}");
    }

    #[test]
    fn the_queue_file_names_the_run_and_the_commit_and_round_trips() {
        let d = tempfile::tempdir().unwrap();
        let home = d.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        let store = Store { home: home.clone() };
        let row = test_row(9);
        queue(&store, &row).unwrap();
        let files: Vec<_> = std::fs::read_dir(home.join("unsent")).unwrap().flatten().map(|e| e.path()).collect();
        assert_eq!(files.len(), 1, "{files:?}");
        let name = files[0].file_name().unwrap().to_string_lossy().to_string();
        let tail = format!("-{}-{}.json", row.run_id, row.commit);
        assert!(name.ends_with(tail.as_str()), "the run id and the commit are in the name: {name:?}");
        let head = name[..name.len() - tail.len()].split('-').collect::<Vec<_>>();
        assert_eq!(head.len(), 2, "two fields before the run id: {name:?}");
        assert!(head.iter().all(|h| !h.is_empty() && h.bytes().all(|b| b.is_ascii_digit())), "both are numeric: {name:?}");
        assert_eq!(head[1], std::process::id().to_string(), "the pid is in the name, so two hooks never claim one file");
        assert_eq!(gshank_core::fsutil::read_json::<serde_json::Value>(files[0].as_path()).unwrap(), serde_json::to_value(&row).unwrap(), "the row round-trips");
    }

    #[test]
    fn queue_and_flush_send_each_record_once() {
        // Tests that set GSHANK_SOCKET hold SOCKET_ENV (hook.rs's whoami test is the other);
        // this one restores the environment at the end.
        let _env = crate::client::SOCKET_ENV.lock().unwrap_or_else(|e| e.into_inner());
        let old = std::env::var_os("GSHANK_SOCKET");
        let d = tempfile::tempdir().unwrap();
        let home = d.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        let store = Store { home: home.clone() };

        queue(&store, &test_row(1)).unwrap();
        queue(&store, &test_row(2)).unwrap();
        // An unreadable file would block the queue forever: it is moved aside.
        std::fs::write(home.join("unsent").join("0-bad.json"), "not json").unwrap();

        // No server: both stay queued, the broken one is set aside and still counted.
        unsafe { std::env::set_var("GSHANK_SOCKET", d.path().join("absent.sock")) };
        assert_eq!(flush(&store).unwrap(), 3);
        assert!(home.join("unsent").join("0-bad.broken").exists());
        assert_eq!(std::fs::read_dir(home.join("unsent")).unwrap().count(), 3);

        // A server that takes both rows.
        let sock = d.path().join("ok.sock");
        fake_server(&sock, "201 CREATED".into(), "{}".into());
        unsafe { std::env::set_var("GSHANK_SOCKET", &sock) };
        assert_eq!(flush(&store).unwrap(), 0, "both rows sent and deleted");
        let left_files: Vec<_> = std::fs::read_dir(home.join("unsent")).unwrap().flatten().map(|e| e.file_name()).collect();
        assert_eq!(left_files, vec![std::ffi::OsString::from("0-bad.broken")], "only the set-aside file remains");

        // A refused row is set aside, not retried for ever.
        queue(&store, &test_row(3)).unwrap();
        let sock2 = d.path().join("refused.sock");
        fake_server(&sock2, "400 BAD REQUEST".into(), "{\"error\":\"remote must be a plain git URL\"}".into());
        unsafe { std::env::set_var("GSHANK_SOCKET", &sock2) };
        assert!(matches!(post_row(&test_row(3)), Err(PostError::Refused(m)) if m.contains("plain git URL")));
        assert_eq!(flush(&store).unwrap(), 0, "a refused row is not retried");
        let refused = std::fs::read_dir(home.join("unsent")).unwrap().flatten().filter(|e| e.path().extension().is_some_and(|x| x == "refused")).count();
        assert_eq!(refused, 1, "it is set aside as .refused");

        // A file a killed flush had claimed (its pid is gone) is put back and sent.
        let row = test_row(4);
        let stale = home.join("unsent").join(format!("1-x-{}-{}.sending-4294967294", row.run_id, row.commit));
        gshank_core::fsutil::write_json_atomic(&stale, &row).unwrap();
        unsafe { std::env::set_var("GSHANK_SOCKET", &sock) };
        assert_eq!(flush(&store).unwrap(), 0);
        assert!(!stale.exists() && !stale.with_extension("json").exists(), "the stale claim was sent and removed");

        // A server error (5xx) is no answer about the row: it goes back to the queue and the
        // round stops at the first failure, so a stuck server costs one timeout, not one per file.
        for n in 5..=7 {
            queue(&store, &test_row(n)).unwrap();
        }
        let seen = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen2 = seen.clone();
        let sock3 = d.path().join("err.sock");
        {
            let l = UnixListener::bind(&sock3).unwrap();
            std::thread::spawn(move || {
                for s in l.incoming().flatten() {
                    serve_counting(s, "500 INTERNAL SERVER ERROR", "{}", Some(&seen2));
                }
            });
        }
        unsafe { std::env::set_var("GSHANK_SOCKET", &sock3) };
        assert_eq!(flush(&store).unwrap(), 3, "all three stay queued");
        assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 1, "the first failure stops the round");
        let jsons: Vec<_> = std::fs::read_dir(home.join("unsent")).unwrap().flatten().filter(|e| e.path().extension().is_some_and(|x| x == "json")).collect();
        assert_eq!(jsons.len(), 3, "nothing claimed or lost: {jsons:?}");
        // And the server comes back: the next flush sends all three, each once.
        let sent = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let sent2 = sent.clone();
        let sock4 = d.path().join("ok2.sock");
        {
            let l = UnixListener::bind(&sock4).unwrap();
            std::thread::spawn(move || {
                for s in l.incoming().flatten() {
                    serve_counting(s, "201 CREATED", "{}", Some(&sent2));
                }
            });
        }
        unsafe { std::env::set_var("GSHANK_SOCKET", &sock4) };
        assert_eq!(flush(&store).unwrap(), 0);
        assert_eq!(sent.load(std::sync::atomic::Ordering::SeqCst), 3, "each queued record is sent exactly once");

        // The release pattern: from the server, by this remote's key, or none at all.
        let body = r#"[{"repo":"git@github.com:o/other.git","release_tags":"v*"},{"repo":"git@github.com:o/r5.git","release_tags":null},{"repo":"git@github.com:o/r6.git","release_tags":"v*"}]"#;
        let sock5 = d.path().join("projects.sock");
        fake_server(&sock5, "200 OK".into(), body.into());
        unsafe { std::env::set_var("GSHANK_SOCKET", &sock5) };
        assert_eq!(release_pattern("git@github.com:o/r6.git").as_deref(), Some("v*"), "the pattern of the project this remote belongs to");
        assert_eq!(release_pattern("https://x@github.com/o/r6.git").as_deref(), Some("v*"), "credentials do not change the key");
        assert_eq!(release_pattern("git@github.com:o/r5.git"), None, "release_tags null is no pattern");
        assert_eq!(release_pattern("git@github.com:o/r1.git"), None, "a remote with no project row has no pattern");
        let sock6 = d.path().join("err2.sock");
        fake_server(&sock6, "500 INTERNAL SERVER ERROR".into(), "{}".into());
        unsafe { std::env::set_var("GSHANK_SOCKET", &sock6) };
        assert_eq!(release_pattern("git@github.com:o/r6.git"), None, "a server error is no answer");
        unsafe { std::env::set_var("GSHANK_SOCKET", d.path().join("absent2.sock")) };
        assert_eq!(release_pattern("git@github.com:o/r6.git"), None, "no server is no answer");

        if let Some(p) = old {
            unsafe { std::env::set_var("GSHANK_SOCKET", p) };
        } else {
            unsafe { std::env::remove_var("GSHANK_SOCKET") };
        }
    }
}
