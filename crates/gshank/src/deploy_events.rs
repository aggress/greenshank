//! `gshank deploy-events`: tell each project, through the program `$GSHANK_NOTIFY` names,
//! when one of its deploys is approved, ends deployed, or is refused
//! or fails, so its session stops telling the approver it waits on a deploy they have already approved.
//! One run reads the recent deployments, sends one line per new event, and remembers what it
//! sent; a user timer on the build host runs it every minute. Best effort: a message that can't be sent
//! is tried again on the next runs for up to an hour, and nothing here touches a deploy.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::client;

/// How long a message that couldn't be sent is tried again.
const RETRY_MS: i64 = 3_600_000;
/// Deployments looked at on each run; older ones are forgotten.
const LOOK: u32 = 50;

/// What has been sent for each deployment, by id.
#[derive(Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Seen {
    pub deployments: BTreeMap<i64, Sent>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq)]
pub struct Sent {
    /// The project that owns it (from its build), once known.
    pub project: Option<String>,
    pub approved: bool,
    pub finished: bool,
    /// The outcome last told, so `unknown` settled later is told again.
    #[serde(default)]
    pub told_outcome: Option<String>,
}

/// One message to send.
#[derive(Debug, PartialEq)]
pub struct Event {
    pub id: i64,
    pub build: Option<i64>,
    pub line: String,
    /// The event's own time, for giving up on retries.
    pub at_ms: i64,
    pub finishes: bool,
    pub outcome: Option<String>,
}

/// The events in `list` (newest first, as the server gives them) that `seen` hasn't sent.
pub fn events(list: &[Value], seen: &Seen) -> Vec<Event> {
    let mut out = Vec::new();
    for d in list.iter().rev() {
        let Some(id) = d["id"].as_i64() else { continue };
        let s = seen.deployments.get(&id).cloned().unwrap_or_default();
        if s.finished {
            continue;
        }
        let head = format!("greenshank: deployment {id}, {} {} to {}", project_or(&s, d), client::line(&d["release"]), client::line(&d["env"]));
        let by = d["decided_by"].as_str().map(client::line_str);
        let outcome = d["outcome"].as_str();
        match outcome {
            Some(o) if s.told_outcome.as_deref() == Some(o) => {}
            Some(o) => {
                let msg = client::line(&d["message"]);
                let mut line = format!("{head}: {}", o.to_uppercase());
                if !msg.is_empty() {
                    line.push_str(&format!(" ({})", short(&msg)));
                }
                if let (Some(b), false, false) = (&by, s.approved, o == "rejected") {
                    line.push_str(&format!("; approved by {b}"));
                }
                out.push(Event {
                    id,
                    build: d["build"].as_i64(),
                    line,
                    at_ms: d["finished_ms"].as_i64().or(d["created_ms"].as_i64()).unwrap_or(0),
                    finishes: o != "unknown",
                    outcome: Some(o.to_string()),
                });
            }
            None if !s.approved && by.is_some() && d["state"].as_str() != Some("waiting_approval") => {
                let line = format!("{head}: APPROVED by {}; deploying now", by.unwrap_or_default());
                out.push(Event { id, build: d["build"].as_i64(), line, at_ms: d["created_ms"].as_i64().unwrap_or(0), finishes: false, outcome: None });
            }
            None => {}
        }
    }
    out
}

fn project_or(s: &Sent, d: &Value) -> String {
    s.project.clone().or_else(|| d["project"].as_str().map(client::line_str)).unwrap_or_else(|| "?".into())
}

/// A server message cut to one short clause.
fn short(m: &str) -> String {
    const MAX: usize = 200;
    if m.chars().count() <= MAX { m.to_string() } else { format!("{}…", m.chars().take(MAX).collect::<String>()) }
}

/// Mark what was sent.
pub fn record(seen: &mut Seen, e: &Event) {
    let s = seen.deployments.entry(e.id).or_default();
    s.approved = true;
    s.finished |= e.finishes;
    if e.outcome.is_some() {
        s.told_outcome.clone_from(&e.outcome);
    }
}

/// Seed from a first look: everything already there counts as sent, so a new timer doesn't
/// replay the history.
pub fn seed(list: &[Value]) -> Seen {
    let mut seen = Seen::default();
    for d in list {
        if let Some(id) = d["id"].as_i64() {
            let outcome = d["outcome"].as_str().map(str::to_string);
            let done = outcome.is_some();
            let approved = done || (!d["decided_by"].is_null() && d["state"].as_str() != Some("waiting_approval"));
            let finished = done && outcome.as_deref() != Some("unknown");
            seen.deployments.insert(id, Sent { project: None, approved, finished, told_outcome: outcome });
        }
    }
    seen
}

fn state_path() -> Result<PathBuf> {
    let base = match std::env::var_os("XDG_STATE_HOME") {
        Some(p) if !p.is_empty() => PathBuf::from(p),
        _ => PathBuf::from(std::env::var_os("HOME").context("HOME is not set")?).join(".local/state"),
    };
    Ok(base.join("gshank/deploy-events.json"))
}

fn load(p: &Path) -> Result<Option<Seen>> {
    match std::fs::read(p) {
        Ok(b) => Ok(Some(serde_json::from_slice(&b).with_context(|| format!("{} is not valid; move it aside to start again", p.display()))?)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading {}", p.display())),
    }
}

fn save(p: &Path, seen: &Seen) -> Result<()> {
    let dir = p.parent().context("state path has no folder")?;
    std::fs::create_dir_all(dir)?;
    let tmp = p.with_extension("json.new");
    std::fs::write(&tmp, serde_json::to_vec_pretty(seen)?)?;
    std::fs::rename(&tmp, p)?;
    Ok(())
}

/// The notify program's path, from `$GSHANK_NOTIFY`; unset or empty is an error, never a
/// guessed default.
fn notify_path(v: Option<std::ffi::OsString>) -> Result<std::ffi::OsString> {
    v.filter(|p| !p.is_empty()).context("GSHANK_NOTIFY isn't set: deploy-events runs that program as `<program> <project> <line>`, so name its path there")
}

/// Send one line to a project: run `$GSHANK_NOTIFY <project> <line>`, which delivers it however
/// the host passes messages to a project's session. There is no default program.
fn send(project: &str, line: &str) -> Result<()> {
    let prog = notify_path(std::env::var_os("GSHANK_NOTIFY"))?;
    let mut child = Command::new(&prog)
        .args([project, line])
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("starting {}", Path::new(&prog).display()))?;
    for _ in 0..200 {
        if let Some(st) = child.try_wait()? {
            if st.success() {
                return Ok(());
            }
            let mut err = String::new();
            if let Some(mut e) = child.stderr.take() {
                use std::io::Read;
                let _ = e.read_to_string(&mut err);
            }
            anyhow::bail!("notify {project}: {}", client::line_str(err.trim()));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    let _ = child.wait();
    anyhow::bail!("notify {project}: no answer in 10 s")
}

/// `gshank deploy-events`: one pass. Exits 0 even when a message couldn't be sent (it says so).
pub fn run(dry_run: bool) -> Result<()> {
    let (code, v) = client::call("GET", &format!("/v1/deployments?limit={LOOK}"), None)?;
    anyhow::ensure!(code == 200, "the server refused the list: {}", client::line(&v["error"]));
    let list = v.as_array().cloned().unwrap_or_default();
    let path = state_path()?;
    let Some(mut seen) = load(&path)? else {
        let seen = seed(&list);
        if !dry_run {
            save(&path, &seen)?;
        }
        println!("started: {} deployment(s) already there count as told; new events are sent from now on", seen.deployments.len());
        return Ok(());
    };
    // Without a notify program nothing can be sent: fail the run now, keeping every event
    // pending, rather than let each one time out after an hour while the timer still shows green.
    if !dry_run {
        notify_path(std::env::var_os("GSHANK_NOTIFY"))?;
    }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0);
    for e in events(&list, &seen) {
        let project = match seen.deployments.get(&e.id).and_then(|s| s.project.clone()) {
            Some(p) => p,
            None => match e.build.map(|b| client::call("GET", &format!("/v1/builds/{b}"), None)) {
                Some(Ok((200, b))) if b["project"].is_string() => client::line(&b["project"]),
                _ => {
                    eprintln!("deployment {}: can't tell its project; trying again next time", e.id);
                    continue;
                }
            },
        };
        seen.deployments.entry(e.id).or_default().project = Some(project.clone());
        let line = e.line.replacen(" ? ", &format!(" {project} "), 1);
        if dry_run {
            println!("would send {project}: {line}");
            continue;
        }
        match send(&project, &line) {
            Ok(()) => {
                println!("sent {project}: {line}");
                record(&mut seen, &e);
                save(&path, &seen)?;
            }
            Err(err) if now - e.at_ms > RETRY_MS => {
                eprintln!("gave up on deployment {} after an hour: {err:#}", e.id);
                record(&mut seen, &e);
                save(&path, &seen)?;
            }
            Err(err) => eprintln!("not sent yet (deployment {}): {err:#}", e.id),
        }
    }
    let keep: Vec<i64> = list.iter().filter_map(|d| d["id"].as_i64()).collect();
    seen.deployments.retain(|id, _| keep.contains(id));
    if !dry_run {
        save(&path, &seen)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn notify_has_no_default_path() {
        for v in [None, Some("".into())] {
            let e = notify_path(v).unwrap_err().to_string();
            assert!(e.contains("GSHANK_NOTIFY isn't set"), "{e}");
        }
        assert_eq!(notify_path(Some("/opt/notify".into())).unwrap(), "/opt/notify");
    }

    fn d(id: i64, state: &str, outcome: Option<&str>, by: Option<&str>) -> Value {
        json!({"id": id, "build": 56, "env": "build1-wiki-agents", "release": "v0.11.13", "state": state, "outcome": outcome,
               "message": outcome.map(|_| "v0.11.13 is running"), "decided_by": by, "created_ms": 1000, "finished_ms": outcome.map(|_| 2000)})
    }

    #[test]
    fn a_new_deploy_is_told_once_when_it_finishes() {
        let mut seen = seed(&[]);
        assert!(events(&[d(33, "waiting_approval", None, None)], &seen).is_empty(), "waiting is not an event");
        let list = [d(33, "done", Some("deployed"), None)];
        let e = events(&list, &seen);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].line, "greenshank: deployment 33, ? v0.11.13 to build1-wiki-agents: DEPLOYED (v0.11.13 is running)");
        record(&mut seen, &e[0]);
        assert!(events(&list, &seen).is_empty(), "never twice");
    }

    #[test]
    fn approval_then_outcome_are_two_messages() {
        let mut seen = seed(&[]);
        let e = events(&[d(33, "running", None, Some("alice"))], &seen);
        assert_eq!(e.len(), 1);
        assert!(e[0].line.ends_with(": APPROVED by alice; deploying now"), "{}", e[0].line);
        assert!(!e[0].finishes);
        record(&mut seen, &e[0]);
        let e = events(&[d(33, "done", Some("deployed"), Some("alice"))], &seen);
        assert_eq!(e.len(), 1);
        assert!(e[0].line.ends_with("DEPLOYED (v0.11.13 is running)"), "the approval isn't repeated: {}", e[0].line);
    }

    #[test]
    fn an_approval_seen_only_once_finished_is_one_message() {
        let e = events(&[d(33, "done", Some("deployed"), Some("alice"))], &seed(&[]));
        assert_eq!(e.len(), 1);
        assert!(e[0].line.ends_with("DEPLOYED (v0.11.13 is running); approved by alice"), "{}", e[0].line);
    }

    #[test]
    fn refused_and_rejected_are_told_without_an_approval() {
        let mut r = d(31, "done", Some("refused"), None);
        r["message"] = json!("nothing changed: helper check failed: group \"msg-share\"\nsecond line");
        // Newest first, as the server lists them; events come oldest first.
        let e = events(&[d(34, "done", Some("rejected"), Some("alice")), r], &seed(&[]));
        assert_eq!(e.len(), 2);
        assert!(e[0].line.contains(": REFUSED (nothing changed: helper check failed"), "{}", e[0].line);
        assert!(!e[0].line.contains('\n'), "one line");
        assert!(e[1].line.ends_with(": REJECTED (v0.11.13 is running)"), "{}", e[1].line);
    }

    #[test]
    fn the_first_run_replays_nothing() {
        let list = [d(33, "done", Some("deployed"), Some("alice")), d(34, "running", None, Some("alice")), d(35, "waiting_approval", None, None)];
        let seen = seed(&list);
        assert!(events(&list, &seen).is_empty());
        let later = [d(35, "running", None, Some("alice"))];
        assert_eq!(events(&later, &seen).len(), 1, "a later approval is still told");
    }

    #[test]
    fn unknown_then_settled_is_told_twice() {
        let mut seen = seed(&[]);
        let e = events(&[d(40, "finished", Some("unknown"), None)], &seen);
        assert_eq!(e.len(), 1);
        record(&mut seen, &e[0]);
        assert!(events(&[d(40, "finished", Some("unknown"), None)], &seen).is_empty(), "unknown isn't told twice");
        let e = events(&[d(40, "finished", Some("deployed"), None)], &seen);
        assert_eq!(e.len(), 1, "the settled outcome is told");
        record(&mut seen, &e[0]);
        assert!(events(&[d(40, "finished", Some("deployed"), None)], &seen).is_empty());
        // Seeded while unknown: the settled outcome is still told.
        let seen = seed(&[d(41, "finished", Some("unknown"), None)]);
        assert!(events(&[d(41, "finished", Some("unknown"), None)], &seen).is_empty());
        assert_eq!(events(&[d(41, "finished", Some("rolled_back"), None)], &seen).len(), 1);
    }

    #[test]
    fn long_messages_are_cut() {
        let mut r = d(31, "done", Some("failed"), None);
        r["message"] = json!("x".repeat(500));
        let e = events(&[r], &seed(&[]));
        assert!(e[0].line.chars().count() < 300, "{}", e[0].line.len());
    }
}
