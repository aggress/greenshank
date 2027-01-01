//! Background work, one job at a time per kind: a deploy worker (each target machine has
//! one sequence counter, and a slow target must not tie up the server's async threads) and
//! a build worker. Queues are bounded: when one is full, new requests are told to retry.
//! A panic in a job is caught and recorded; nothing is left looking "in progress".

use std::collections::BTreeMap;
use std::panic::AssertUnwindSafe;
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex};

use gshank_core::time::now_ms;
use rusqlite::{Connection, OptionalExtension};

use crate::build::{Dirs, Runner};
use crate::buildhost::{BuildHost, Local};
use crate::ciaudit::{self, AuditKind, AuditLine, State};
use crate::db;
use crate::deploy::{self, Transport};

/// Requests that may wait in each queue.
pub const QUEUE: usize = 16;
/// A message to the build worker meaning "look for new release tags now".
pub const POLL_NOW: i64 = -1;

#[derive(Clone)]
pub struct Workers {
    deploys: SyncSender<i64>,
    builds: SyncSender<i64>,
}

pub enum Queued {
    Yes,
    Full,
}

impl Workers {
    pub fn start(
        db: Arc<Mutex<Connection>>,
        transport: Arc<dyn Transport>,
        host: Option<Arc<dyn BuildHost>>,
        artifacts: Arc<std::path::PathBuf>,
        poll: Option<std::time::Duration>,
        audit: Option<std::time::Duration>,
    ) -> Workers {
        let (dtx, drx) = sync_channel(QUEUE);
        let (btx, brx) = sync_channel(QUEUE);
        // The push audit: its own 15-minute timer, never queued behind builds. It
        // needs the deploy keys, so it runs only when there is a build section.
        if let (Some(every), Some(ahost)) = (audit, host.clone()) {
            let adb = db.clone();
            std::thread::Builder::new().name("gshank-audit".into()).spawn(move || audit_loop(adb, ahost, every)).expect("a thread spawn fails only on resource exhaustion");
        }
        let (d2, wt, rt) = (db.clone(), transport.clone(), transport.clone());
        std::thread::Builder::new()
            .name("gshank-deploys".into())
            .spawn(move || deploy_loop(drx, d2, transport, artifacts))
            .expect("a thread spawn fails only on resource exhaustion");
        // The watcher: asks the machines about the deploys they are applying, at once and
        // every 15 seconds. A panic or error in a pass is logged and the next pass runs.
        let wdb = db.clone();
        std::thread::Builder::new()
            .name("gshank-watch".into())
            .spawn(move || {
                loop {
                    let pass = std::panic::catch_unwind(AssertUnwindSafe(|| watch_once(&wdb, wt.as_ref(), now_ms())));
                    match pass {
                        Ok(Ok(_)) => {}
                        Ok(Err(e)) => eprintln!("gshank-server: watch pass: {e:#}"),
                        Err(_) => eprintln!("gshank-server: watch pass panicked"),
                    }
                    std::thread::sleep(std::time::Duration::from_secs(15));
                }
            })
            .expect("a thread spawn fails only on resource exhaustion");
        // The root-step watcher: once a minute, apart from the deploy watcher.
        let rdb = db.clone();
        std::thread::Builder::new()
            .name("gshank-root-steps".into())
            .spawn(move || {
                loop {
                    match std::panic::catch_unwind(AssertUnwindSafe(|| watch_root_steps(&rdb, rt.as_ref(), now_ms()))) {
                        Ok(Ok(_)) => {}
                        Ok(Err(e)) => eprintln!("gshank-server: root-step pass: {e:#}"),
                        Err(_) => eprintln!("gshank-server: root-step pass panicked"),
                    }
                    std::thread::sleep(std::time::Duration::from_secs(60));
                }
            })
            .expect("a thread spawn fails only on resource exhaustion");
        std::thread::Builder::new().name("gshank-builds".into()).spawn(move || build_loop(brx, db, host, poll)).expect("a thread spawn fails only on resource exhaustion");
        Workers { deploys: dtx, builds: btx }
    }

    /// Workers that never run anything (`gshank-server demo`): no threads, and every
    /// queue answers Full, so no build starts and no deploy is sent.
    pub(crate) fn idle() -> Workers {
        let (deploys, _) = sync_channel(1);
        let (builds, _) = sync_channel(1);
        Workers { deploys, builds }
    }

    pub fn deploy(&self, id: i64) -> Queued {
        queue(&self.deploys, id)
    }

    pub fn build(&self, id: i64) -> Queued {
        queue(&self.builds, id)
    }

    /// Ask the build worker to look for new release tags as soon as it's free.
    pub fn poll_tags(&self) -> Queued {
        queue(&self.builds, POLL_NOW)
    }
}

fn queue(tx: &SyncSender<i64>, id: i64) -> Queued {
    match tx.try_send(id) {
        Ok(()) => Queued::Yes,
        Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => Queued::Full,
    }
}

fn lock(db: &Mutex<Connection>) -> std::sync::MutexGuard<'_, Connection> {
    db.lock().unwrap_or_else(|e| e.into_inner())
}

/// A deploy held back while its machine is busy (docs/deploy-busy-wait.md).
struct Held {
    id: i64,
    host: String,
    /// Approved with the approver's passkey: it goes first on its host.
    gated: bool,
}

/// How a held deployment's message starts; the web page and CLI show it as waiting.
pub const HELD: &str = "waiting for ";
/// How often held deploys are looked at again, in ms.
static HOLD_POLL_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(15_000);
/// A host stays busy this long after one of this server's deploys there finished: the apply
/// unit is still stopping (docs/deploy-busy-wait.md, "Today").
static GRACE_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(30_000);

/// For tests only: shorter waits, so a test's second deploy isn't held for 30 s. The server
/// never calls it.
pub fn set_hold_timing_for_tests(poll_ms: u64, grace_ms: u64) {
    HOLD_POLL_MS.store(poll_ms, std::sync::atomic::Ordering::Relaxed);
    GRACE_MS.store(grace_ms, std::sync::atomic::Ordering::Relaxed);
}
/// The longest an ungated deploy waits, from when it was asked for.
const UNGATED_CAP_MS: u64 = 60 * 60_000;
/// A held gated deploy is given up when its approval has less than this left.
const GATED_MARGIN_S: u64 = 300;
/// A status call while holding may take this long; the send itself keeps its own limit.
const STATUS_LIMIT: std::time::Duration = std::time::Duration::from_secs(15);

/// What became of one look at a queued deployment.
enum Step {
    /// Sent, finished or gone: nothing more to do here.
    Done,
    /// Still waiting for its machine.
    Hold(Held),
}

fn deploy_loop(rx: Receiver<i64>, db: Arc<Mutex<Connection>>, t: Arc<dyn Transport>, artifacts: Arc<std::path::PathBuf>) {
    use std::sync::mpsc::RecvTimeoutError;
    let mut held: Vec<Held> = vec![];
    let mut probing = Probes::default();
    loop {
        let next = if held.is_empty() {
            rx.recv().map_err(|_| RecvTimeoutError::Disconnected)
        } else {
            rx.recv_timeout(std::time::Duration::from_millis(HOLD_POLL_MS.load(std::sync::atomic::Ordering::Relaxed)))
        };
        match next {
            Ok(id) => {
                // A new arrival waits behind any deploy already held for its machine.
                let behind = deployment_host(&lock(&db), id).filter(|h| held.iter().any(|x| &x.host == h));
                let step = match behind {
                    Some(host) => hold(&db, id, &host, &format!("{HELD}{host}: an earlier deploy to it is waiting")),
                    None => look(&db, &t, &artifacts, &mut probing, id, false),
                };
                if let Step::Hold(h) = step {
                    held.push(h);
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        // One held deploy per host per pass: approved ones first, then oldest first.
        held.sort_by_key(|h| (!h.gated, h.id));
        let mut seen = std::collections::HashSet::new();
        let hosts: Vec<String> = held.iter().map(|h| h.host.clone()).filter(|h| seen.insert(h.clone())).collect();
        for host in hosts {
            let Some(i) = held.iter().position(|h| h.host == host) else { continue };
            let h = held.remove(i);
            if let Step::Hold(h) = look(&db, &t, &artifacts, &mut probing, h.id, true) {
                held.push(h);
            }
        }
    }
}

/// Look at one queued deployment: hold it while its machine is busy, give it up if it has waited
/// too long, or claim and send it. `was_held`: it has been held before, so its caps apply.
fn look(db: &Mutex<Connection>, t: &Arc<dyn Transport>, artifacts: &std::path::Path, probing: &mut Probes, id: i64, was_held: bool) -> Step {
    let r = std::panic::catch_unwind(AssertUnwindSafe(|| decide(db, t, probing, id, was_held)));
    match r {
        Ok(Ok(Decision::Send)) => {}
        Ok(Ok(Decision::Hold(h))) => return Step::Hold(h),
        Ok(Ok(Decision::Skip)) => return Step::Done,
        Ok(Err(e)) => {
            let _ = db::finish_queued(&lock(db), id, "not_sent", &format!("{e:#}"), now_ms());
            return Step::Done;
        }
        Err(_) => {
            let _ = db::finish_queued(&lock(db), id, "not_sent", "Greenshank failed internally while waiting to send", now_ms());
            return Step::Done;
        }
    }
    // Claimed once (`queued` -> `sending`); a withdrawn or already-sent row is left alone.
    match db::claim_deployment(&lock(db), id) {
        Ok(true) => {}
        _ => return Step::Done,
    }
    send(db, t.as_ref(), artifacts, id);
    Step::Done
}

enum Decision {
    Send,
    Hold(Held),
    Skip,
}

fn decide(db: &Mutex<Connection>, t: &Arc<dyn Transport>, probing: &mut Probes, id: i64, was_held: bool) -> anyhow::Result<Decision> {
    let (d, env) = {
        let c = lock(db);
        let Some(d) = db::deployments(&c, Some(id), 1)?.into_iter().next() else { return Ok(Decision::Skip) };
        if d.state != "queued" {
            return Ok(Decision::Skip); // withdrawn, or the restart sweep closed it
        }
        let env = db::env(&c, &d.env)?.ok_or_else(|| anyhow::anyhow!("env {} is gone", d.env))?;
        (d, env)
    };
    let host = env.host.clone();
    let gated = d.statement.is_some() && db::approval(&lock(db), id)?.is_some();
    let signed = if gated { d.statement.as_deref().and_then(|s| gshank_statement::Statement::parse(s).ok()) } else { None };
    let signed = match signed {
        Some(gshank_statement::Statement::Deploy(s)) => Some(s),
        _ => None,
    };
    let now = now_ms();
    // The caps, once it has waited.
    if was_held {
        if let Some(s) = &signed
            && now / 1000 + GATED_MARGIN_S >= s.not_after
        {
            db::finish_queued(&lock(db), id, "not_sent", &format!("your approval ran out while {host} was busy; nothing was sent: ask again"), now)?;
            return Ok(Decision::Skip);
        }
        if !gated && now.saturating_sub(d.created_ms as u64) >= UNGATED_CAP_MS {
            db::finish_queued(&lock(db), id, "not_sent", &format!("{host} was busy for an hour; nothing was sent: ask again"), now)?;
            return Ok(Decision::Skip);
        }
    }
    // The machine's own word, within 15 s.
    let reply = match status_within(t, probing, &host) {
        Ok(r) => r,
        // Wait and ask again, within the caps. Sending blind would make an approved deploy
        // "unknown", and the send's own status call can take 30 minutes on a hung host,
        // stalling every other host's deploys.
        Err(e) => return Ok(Decision::Hold(held(db, id, &host, gated, &format!("{HELD}{host}: it didn't answer ({e:#})"))?)),
    };
    let detail = &reply["detail"];
    let now_s = now / 1000;
    // Worked out first, so the lock is released before `held` takes it again.
    // A machine seen busy stays busy for the grace after it is first seen idle: its apply
    // unit may still be stopping, and a deploy may have been run there by hand.
    let grace = GRACE_MS.load(std::sync::atomic::Ordering::Relaxed);
    let busy = match busy_on_machine(detail, now_s, &env.name) {
        Some(why) => {
            probing.busy_ms.insert(host.clone(), now);
            Some(why)
        }
        None if probing.busy_ms.get(&host).is_some_and(|b| now < b + grace) => Some("it has only just finished applying".to_string()),
        None => busy_in_db(&lock(db), &host, id, now)?,
    };
    if let Some(why) = busy {
        return Ok(Decision::Hold(held(db, id, &host, gated, &format!("{HELD}{host}: {why}"))?));
    }
    // A held approved deploy the machine has moved past can't succeed: say so, send nothing.
    if was_held && let Some(s) = &signed {
        let last = detail["last_seq"].as_u64();
        let current = detail["envs"][&env.name]["current_hash"].as_str().map(str::to_string);
        if last.is_some_and(|l| s.target_seq <= l) || current != s.from {
            db::finish_queued(
                &lock(db),
                id,
                "not_sent",
                &format!("{host} moved on while it was busy (another change reached it first), so your approval no longer fits; nothing was sent: ask again"),
                now,
            )?;
            return Ok(Decision::Skip);
        }
    }
    Ok(Decision::Send)
}

/// Record that `id` waits, and return it as held.
fn held(db: &Mutex<Connection>, id: i64, host: &str, gated: bool, message: &str) -> anyhow::Result<Held> {
    eprintln!("gshank-server: deployment {id} held: {}", message.escape_debug());
    db::hold_deployment(&lock(db), id, message)?;
    Ok(Held { id, host: host.to_string(), gated })
}

/// `held` for a new arrival waiting behind another (no machine call).
fn hold(db: &Mutex<Connection>, id: i64, host: &str, message: &str) -> Step {
    let c = lock(db);
    let gated = db::deployments(&c, Some(id), 1).ok().and_then(|d| d.into_iter().next()).is_some_and(|d| d.state == "queued" && d.statement.is_some())
        && db::approval(&c, id).ok().flatten().is_some();
    match db::hold_deployment(&c, id, message) {
        Ok(true) => Step::Hold(Held { id, host: host.to_string(), gated }),
        _ => Step::Done,
    }
}

/// Why the machine is busy by its own status, if it is: an env applying (not only waiting for a
/// root step), or `env` in quiet hours.
fn busy_on_machine(detail: &serde_json::Value, now_s: u64, env: &str) -> Option<String> {
    if let Some(envs) = detail["envs"].as_object() {
        for (name, e) in envs {
            if e["idle"] == false && e["waiting_root"].is_null() {
                return Some(format!("{name} is applying"));
            }
        }
    }
    let e = &detail["envs"][env];
    if let Some(until) = e["quiet"]["until"].as_u64().filter(|u| now_s < *u) {
        return Some(format!("{env} is in quiet hours until {}", gshank_statement::format_time(until)));
    }
    // Quiet hours that begin before the deploy could finish: the machine would refuse it.
    // An older receiver gives no `max_apply_secs`; it refuses such a deploy itself, as before.
    let start = e["quiet"]["next_start"].as_u64()?;
    let secs = e["max_apply_secs"].as_u64()?;
    (start < now_s + secs).then(|| format!("{env}'s quiet hours start at {}, before a deploy could finish", gshank_statement::format_time(start)))
}

/// Why the server's own records say the host is busy: another deployment there is being sent or
/// applied (not only waiting for a root step), or one finished there in the last 30 s.
fn busy_in_db(c: &Connection, host: &str, id: i64, now: u64) -> anyhow::Result<Option<String>> {
    let other: Option<i64> = c
        .query_row(
            "SELECT d.id FROM deployments d JOIN envs e ON e.name = d.env WHERE e.host = ?1 AND d.id != ?2 AND \
             (d.state = 'sending' OR (d.state = 'running' AND d.waiting_root = 0) OR (d.watch_seq IS NOT NULL AND d.finished_ms > ?3)) \
             ORDER BY d.id LIMIT 1",
            rusqlite::params![host, id, now.saturating_sub(GRACE_MS.load(std::sync::atomic::Ordering::Relaxed)) as i64],
            |r| r.get(0),
        )
        .optional()?;
    Ok(other.map(|o| format!("deployment {o} is applying or just finished")))
}

/// The host's status within STATUS_LIMIT. A call that hangs is left to finish on its own thread;
/// while it does, the host isn't asked again.
/// Per host: whether a status call is still out, and when the machine was last seen busy.
#[derive(Default)]
struct Probes {
    flags: std::collections::HashMap<String, Arc<std::sync::atomic::AtomicBool>>,
    busy_ms: std::collections::HashMap<String, u64>,
}

fn status_within(t: &Arc<dyn Transport>, probing: &mut Probes, host: &str) -> anyhow::Result<serde_json::Value> {
    use std::sync::atomic::Ordering::SeqCst;
    let flag = probing.flags.entry(host.to_string()).or_default().clone();
    if flag.swap(true, SeqCst) {
        anyhow::bail!("an earlier status call is still waiting");
    }
    let (tx, rx) = std::sync::mpsc::channel();
    let (t, h, f) = (t.clone(), host.to_string(), flag.clone());
    /// Clears the flag however the call ends, a panic included.
    struct Done(Arc<std::sync::atomic::AtomicBool>);
    impl Drop for Done {
        fn drop(&mut self) {
            self.0.store(false, std::sync::atomic::Ordering::SeqCst);
        }
    }
    let spawned = std::thread::Builder::new().name("gshank-status".into()).spawn(move || {
        let done = Done(f);
        let r = t.call(&h, "status", &mut std::io::empty());
        drop(done); // cleared before the answer, so the next look never finds it still set
        let _ = tx.send(r);
    });
    if let Err(e) = spawned {
        flag.store(false, SeqCst);
        return Err(e.into());
    }
    match rx.recv_timeout(STATUS_LIMIT) {
        Ok(r) => r,
        Err(_) => anyhow::bail!("no answer within {} s", STATUS_LIMIT.as_secs()),
    }
}

/// Send one claimed deployment and record what came of it.
fn send(db: &Mutex<Connection>, t: &dyn Transport, artifacts: &std::path::Path, id: i64) {
    {
        let r = std::panic::catch_unwind(AssertUnwindSafe(|| deploy_one(db, t, artifacts, id)));
        let d = match r {
            Ok(Ok(d)) => d,
            Ok(Err(e)) => deploy::Delivered { statement: None, outcome: "not_sent".into(), message: format!("{e:#}"), detail: None },
            Err(_) => {
                // Whether it got as far as the target is unknown if a statement was made.
                let had = db::deployments(&lock(db), Some(id), 1).ok().and_then(|d| d.into_iter().next()).and_then(|d| d.statement).is_some();
                deploy::Delivered {
                    statement: None,
                    outcome: (if had { "unknown" } else { "not_sent" }).into(),
                    message: "Greenshank failed internally while sending".into(),
                    detail: None,
                }
            }
        };
        {
            let c = lock(db);
            if let Err(e) = record_delivered(&c, id, &d, now_ms()) {
                // record_delivered itself failed: close the deployment honestly, not as unknown
                // twice with an empty story.
                if let Err(e2) = db::finish_deployment(&c, id, "unknown", &e.to_string(), now_ms()) {
                    eprintln!("gshank-server: cannot record deployment {id}: {e:#} (and the fallback: {e2:#})");
                }
            }
        }
        // An accepted deploy: look once straight away (a quick machine may already be done),
        // then the watcher carries on every 15 seconds.
        let host = (d.outcome == "accepted").then(|| deployment_host(&lock(db), id)).flatten();
        if let Some(host) = host
            && let Err(e) = watch_hosts(db, t, now_ms(), Some(&host))
        {
            eprintln!("gshank-server: watch after deploy {id}: {e:#}");
        }
    }
}

/// The host of a deployment's env.
fn deployment_host(c: &Connection, id: i64) -> Option<String> {
    c.query_row("SELECT e.host FROM deployments d JOIN envs e ON e.name = d.env WHERE d.id = ?1", [id], |r| r.get(0)).ok()
}

fn deploy_one(db: &Mutex<Connection>, t: &dyn Transport, artifacts: &std::path::Path, id: i64) -> anyhow::Result<deploy::Delivered> {
    let (d, env) = {
        let c = lock(db);
        let d = db::deployments(&c, Some(id), 1)?.into_iter().next().ok_or_else(|| anyhow::anyhow!("no deployment {id}"))?;
        let env = db::env(&c, &d.env)?.ok_or_else(|| anyhow::anyhow!("env {} is gone", d.env))?;
        (d, env)
    };
    // The "same build first" gate, checked again just before sending: an approval can't
    // outlive a rule change. Refusing here leaves the deployment as not_sent, plainly.
    if let Some(other) = &env.needs_same_build
        && db::healthy_deployment_of(&lock(db), other, &d.artifact)?.is_none()
    {
        anyhow::bail!("{} hasn't been deployed healthy to {} yet; nothing was sent", d.release, other);
    }
    // The "at least build" gate, the same re-check.
    if let Some(g) = db::AtLeastGate::load(&lock(db), &env)?
        && !g.met()
    {
        anyhow::bail!("{}; nothing was sent", g.refusal());
    }
    let req = deploy::Request {
        id,
        project: &env.project,
        env: &env.name,
        host: &env.host,
        app: &env.app,
        release: &d.release,
        commit: &d.commit,
        artifact: &d.artifact,
        hotfix: d.hotfix,
    };
    // An approved gated deployment is sent exactly as the approver signed it.
    let approval = db::approval(&lock(db), id)?;
    if let (Some(approval), Some(statement)) = (approval, d.statement.as_deref()) {
        let approval: serde_json::Value = serde_json::from_str(&approval)?;
        return Ok(deploy::deliver_approved(t, artifacts, &req, statement, &approval));
    }
    Ok(deploy::deliver(t, artifacts, &req, |text| {
        let _ = db::set_statement(&lock(db), id, text);
    }))
}

/// Builds one at a time. Between builds, and every `poll` when set, it looks for new release
/// tags and builds them too.
fn build_loop(rx: Receiver<i64>, db: Arc<Mutex<Connection>>, host: Option<Arc<dyn BuildHost>>, poll: Option<std::time::Duration>) {
    use std::sync::mpsc::RecvTimeoutError;
    let mut failing = std::collections::HashSet::new();
    loop {
        let next = match poll {
            Some(every) => match rx.recv_timeout(every) {
                Ok(id) => id,
                Err(RecvTimeoutError::Timeout) => POLL_NOW,
                Err(RecvTimeoutError::Disconnected) => return,
            },
            None => match rx.recv() {
                Ok(id) => id,
                Err(_) => return,
            },
        };
        if next == POLL_NOW {
            let new = std::panic::catch_unwind(AssertUnwindSafe(|| poll_tags(&db, host.as_deref(), &mut failing))).unwrap_or_default();
            for id in new {
                run_build(&db, host.as_deref(), id);
            }
            continue;
        }
        run_build(&db, host.as_deref(), next);
    }
}

/// New tags built per project per look. More than this waits for the next look, so a repo
/// that pushes hundreds of tags can't hold the builder for days.
pub const TAGS_PER_POLL: usize = 3;

/// Look at each watched project's tags; record new ones, and return the builds made for the
/// new tags that match its pattern. The first look only records (no backlog of builds); a tag
/// that moved to another commit is reported once and never built. `failing` remembers which
/// projects couldn't be listed, so a failure is audited when it starts and when it ends.
fn poll_tags(db: &Mutex<Connection>, host: Option<&dyn BuildHost>, failing: &mut std::collections::HashSet<String>) -> Vec<i64> {
    let Some(host) = host else { return vec![] };
    let watched = db::tag_watched(&lock(db)).unwrap_or_default();
    let mut builds = vec![];
    for (project, repo, pattern, baselined) in watched {
        let tags = host.tags(&project, &repo, &pattern);
        let c = lock(db);
        let tags = match tags {
            Ok(t) => {
                if failing.remove(&project) {
                    let _ = db::audit(&c, now_ms(), "tag-poller", "server", "tags listed again", &project, 200);
                }
                t
            }
            Err(e) => {
                if failing.insert(project.clone()) {
                    let _ = db::audit(&c, now_ms(), "tag-poller", "server", "can't list tags", &format!("{project}: {e:#}"), 500);
                }
                continue;
            }
        };
        match record_tags(&c, &project, &pattern, baselined, tags) {
            Ok(mut ids) => builds.append(&mut ids),
            Err(e) => eprintln!("gshank-server: can't record the tags of {project}: {e:#}"),
        }
    }
    builds
}

/// One transaction per project, so a baseline of thousands of tags is one write, not thousands.
pub fn record_tags(c: &Connection, project: &str, pattern: &str, baselined: bool, tags: Vec<(String, String)>) -> anyhow::Result<Vec<i64>> {
    let tx = c.unchecked_transaction()?;
    let (mut builds, mut over) = (vec![], 0);
    for (tag, commit) in tags {
        // Untrusted names: check them before anything else touches them.
        if !crate::api::release_name_ok(&tag) || !crate::build::tag_matches(pattern, &tag) {
            continue;
        }
        if !(matches!(commit.len(), 40 | 64) && commit.bytes().all(|b| b.is_ascii_hexdigit())) {
            continue;
        }
        match db::seen_tag(&tx, project, &tag)? {
            Some(seen) if seen != commit => {
                db::audit(&tx, now_ms(), "tag-poller", "server", "tag moved", &format!("{project} {tag}: was {seen}, now {commit}; not built"), 409)?;
                db::moved_tag(&tx, project, &tag, &commit)?;
                continue;
            }
            Some(_) => continue,
            None => {}
        }
        if !baselined {
            db::add_seen_tag(&tx, project, &tag, &commit, now_ms())?;
            continue;
        }
        if builds.len() >= TAGS_PER_POLL {
            over += 1; // not recorded, so the next look picks it up
            continue;
        }
        db::add_seen_tag(&tx, project, &tag, &commit, now_ms())?;
        // The newest release tag's gauge (docs/push-checks.md §3): set it checked or not,
        // and note an unchecked one once. The last new tag in the look is the one kept.
        let tag_unchecked = !db::passed_any(&tx, &commit)?;
        db::set_tag_state(&tx, project, &tag, tag_unchecked)?;
        if tag_unchecked {
            db::audit(&tx, now_ms(), "tag-poller", "server", "tag unchecked", &format!("{project} {tag}: its commit has no passing check"), 409)?;
        }
        if db::release_used(&tx, project, &tag)? {
            db::audit(&tx, now_ms(), "tag-poller", "server", "tag not built", &format!("{project} {tag}: a build named {tag} already exists"), 409)?;
            continue;
        }
        let id = db::new_build(&tx, project, &commit, &tag, "tag-poller", now_ms())?;
        db::audit(&tx, now_ms(), "tag-poller", "server", "POST build", &format!("{project} {tag} at {commit}: build {id}"), 202)?;
        builds.push(id);
    }
    if over > 0 {
        db::audit(&tx, now_ms(), "tag-poller", "server", "tags waiting", &format!("{project}: {over} more new tags; built {TAGS_PER_POLL} per look"), 202)?;
    }
    if !baselined {
        db::set_baselined(&tx, project)?;
    }
    tx.commit()?;
    Ok(builds)
}

fn run_build(db: &Mutex<Connection>, host: Option<&dyn BuildHost>, id: i64) {
    {
        let r = std::panic::catch_unwind(AssertUnwindSafe(|| build_one(db, host, id)));
        let res = match r {
            // Cancelled while it waited: already finished, nothing to record.
            Ok(Ok(None)) => return,
            Ok(Ok(Some(b))) => Ok(b),
            Ok(Err(e)) => Err(e),
            Err(_) => Err(anyhow::anyhow!("Greenshank failed internally during the build")),
        };
        let c = lock(db);
        let recorded = record_build(&c, id, res);
        if let Err(e) = recorded {
            eprintln!("gshank-server: cannot record build {id}: {e:#}");
        }
    }
}

/// Record one build's outcome: the toolchain, the release's [deploy] declarations, and the
/// finish. A failure while recording the declarations fails the build — a release whose
/// flags Greenshank couldn't write down is not marked built, because the approval page
/// must show them.
fn record_build(c: &Connection, id: i64, res: anyhow::Result<(crate::build::Built, String)>) -> anyhow::Result<()> {
    match res {
        Ok((b, log)) => {
            let glibc = b.glibc.map(|(x, y)| format!("{x}.{y}"));
            // A build whose toolchain or fetched files Greenshank couldn't write down is not
            // marked built, for the same reason as the flags below.
            if let Err(e) = db::set_build_toolchain(c, id, &b.toolchain) {
                return db::finish_build(c, id, false, None, None, &format!("built, but its toolchain could not be recorded: {e:#}"), now_ms());
            }
            if let Err(e) = db::set_build_fetch(c, id, &b.fetch) {
                return db::finish_build(c, id, false, None, None, &format!("built, but its fetched files could not be recorded: {e:#}"), now_ms());
            }
            if let Err(e) = db::set_build_hashes(c, id, b.sha256.as_deref(), &b.files) {
                return db::finish_build(c, id, false, None, None, &format!("built, but its files' hashes could not be recorded: {e:#}"), now_ms());
            }
            if let Err(e) = db::set_build_checks(c, id, b.check_fp.as_deref(), b.checks.as_deref()) {
                return db::finish_build(c, id, false, None, None, &format!("built, but what defines passing could not be recorded: {e:#}"), now_ms());
            }
            // The release's [deploy] section, so the approval page can show its flags.
            match db::set_build_release_flags(c, id, b.migrations.as_deref(), &b.notes) {
                Ok(()) => db::finish_build(c, id, true, Some(&b.artifact), glibc.as_deref(), &log, now_ms()),
                Err(e) => db::finish_build(c, id, false, None, None, &format!("built, but its release flags could not be recorded: {e:#}"), now_ms()),
            }
        }
        Err(e) => db::finish_build(c, id, false, None, None, &format!("{e:#}"), now_ms()),
    }
}

/// `None`: the build was cancelled before it could start.
fn build_one(db: &Mutex<Connection>, host: Option<&dyn BuildHost>, id: i64) -> anyhow::Result<Option<(crate::build::Built, String)>> {
    let (b, repo, test, host, bases) = {
        let c = lock(db);
        let b = db::builds(&c, Some(id), 1)?.into_iter().next().ok_or_else(|| anyhow::anyhow!("no build {id}"))?;
        if b.state != "queued" {
            return Ok(None);
        }
        let host = host.ok_or_else(|| anyhow::anyhow!("server.toml has no [build] section, so releases can't be built"))?;
        let p = db::project(&c, &b.project)?.ok_or_else(|| anyhow::anyhow!("project {} is gone", b.project))?;
        if !db::start_build(&c, id, now_ms())? {
            return Ok(None);
        }
        // How this project's tests run (owner-set per project, with defaults).
        let test = crate::build::TestSettings::new(p.test_minutes, p.test_jobs, p.test_tz);
        // Root's line, when this server checks them: with what each env last deployed.
        let bases = match host.line_key() {
            Some(_) => Some(line_bases(&c, &b.project)?),
            None => None,
        };
        (b, p.repo, test, host, bases)
    };
    let mut log: Vec<String> = vec![];
    let (mut lines, mut bytes) = (0usize, 0usize);
    let built = host.build(id, &b.project, &repo, &b.commit, &b.release, &test, bases.as_deref(), &mut |l| {
        // Saved as it comes, so `gshank build --follow` and the build page show it live, up to
        // a cap so a flood of lines can't keep the database busy; the finish saves them all.
        // Each line with the time it came, and to the journal, where the monitoring can see a build stall.
        let l = format!("{} {l}", hms(now_ms()));
        eprintln!("gshank-server: build {id}: {}", l.escape_debug());
        if lines < LIVE_LINES && bytes < LIVE_BYTES {
            (lines, bytes) = (lines + 1, bytes + l.len() + 1);
            if let Err(e) = db::add_build_line(&lock(db), id, &l) {
                eprintln!("gshank-server: build {id}: cannot save a log line: {e:#}");
            }
        }
        log.push(l);
    });
    // A failure keeps the log so far, so what was followed live doesn't vanish at the end.
    let built = built.map_err(|e| if log.is_empty() { e } else { anyhow::anyhow!("{}\n{e:#}", log.join("\n")) })?;
    if built.line.is_some() || built.line_sig.is_some() {
        let check = check_line(host.line_key(), &b, &built, bases.as_deref().unwrap_or_default());
        db::set_build_line(&lock(db), id, built.line.as_deref(), built.line_sig.as_deref(), Some(&check))
            .map_err(|e| anyhow::anyhow!("{}\nbuilt, but its build line could not be recorded: {e:#}", log.join("\n")))?;
    }
    Ok(Some((built, log.join("\n"))))
}

/// Each env of `project` and what was last deployed there (its newest deploy the target
/// accepted) with the build of it, in name order, as many as a line holds
/// (docs/cedar-signer-receiver.md §1b). An env whose name a line can't hold is left out; one
/// whose last deploy has a commit a line can't hold, or no build of this project, goes with no L.
pub fn line_bases(c: &Connection, project: &str) -> anyhow::Result<Vec<crate::line::Base>> {
    let mut out: Vec<crate::line::Base> = Vec::new();
    for e in db::envs(c)?.into_iter().filter(|e| e.project == project && crate::line::env_ok(&e.name)) {
        let last = db::deployed_deployment(c, &e.name)?;
        // The deploy's build must be this project's: an env name once used by another
        // project must not lend this one its L.
        let ours = |d: &db::Deployment| -> anyhow::Result<bool> {
            Ok(match d.build.filter(|n| *n >= 1) {
                Some(n) => db::builds(c, Some(n), 1)?.first().is_some_and(|b| b.project == project),
                None => false,
            })
        };
        let (commit, build) = match last {
            Some(d) if d.commit.len() == 40 && d.commit.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) && ours(&d)? => (Some(d.commit), d.build),
            _ => (None, None),
        };
        out.push(crate::line::Base { env: e.name, last: commit, last_build: build });
    }
    out.sort_by(|a, b| a.env.cmp(&b.env));
    out.truncate(gshank_statement::MAX_LINE_ENVS);
    Ok(out)
}

/// This server's check of root's line for build `b`: signed by the key in server.toml, and
/// about this build (project, number, commit, release and the artifact received) and the
/// envs and commits it was asked with. `verified (key <id>)`, or `not verified: <why>`.
pub fn check_line(key: Option<&[u8]>, b: &db::Build, built: &crate::build::Built, bases: &[crate::line::Base]) -> String {
    let why = (|| -> Result<String, String> {
        let (Some(text), Some(sig)) = (&built.line, &built.line_sig) else { return Err("the build host sent a line without its signature, or a signature alone".into()) };
        let Some(key) = key else { return Err("server.toml sets no [build_host] line_key".into()) };
        crate::line::verify(key, text, sig).map_err(|e| format!("{e:#}"))?;
        let l = gshank_statement::BuildLine::parse(text).map_err(|e| format!("the line doesn't parse: {e}"))?;
        let id = crate::line::key_id(key);
        if l.key != id {
            return Err(format!("the line names key {}, not {id}", l.key));
        }
        if l.project != b.project || l.build != b.id as u64 || l.commit != b.commit || l.release != b.release || l.artifact != built.artifact {
            return Err("the line is for another build (project, number, commit, release or artifact)".into());
        }
        if l.bases.len() != bases.len() || l.bases.iter().zip(bases).any(|(l, a)| l.env != a.env || l.base != a.last || l.base_build != a.last_build.map(|n| n as u64)) {
            return Err("the line's envs, commits and builds aren't the ones asked for".into());
        }
        Ok(id)
    })();
    match why {
        Ok(id) => format!("verified (key {id})"),
        Err(e) => format!("not verified: {e}"),
    }
}

/// `HH:MM:SS` in UTC, the time a build log line came.
pub fn hms(ms: u64) -> String {
    let (_, _, _, h, m, s) = gshank_core::time::civil(ms / 1000);
    format!("{h:02}:{m:02}:{s:02}")
}

/// The most log lines, and bytes, a running build saves as they come.
const LIVE_LINES: usize = 500;
const LIVE_BYTES: usize = 256 << 10;

/// What a deploy's delivery comes to (docs/receiver-wiring.md). Any outcome but `accepted`
/// finishes the deployment as before. `accepted` means the machine is applying it on its
/// own: the deployment becomes `running`, watched for the outcome of the sequence number in
/// the reply's detail, until `max_apply_secs` + 5 minutes from `now_ms`. An `accepted`
/// reply without a usable seq or `max_apply_secs` finishes as `unknown`. A root change the
/// machine is holding for the approver (`waiting_root`, docs/apply-root.md §5) is watched until
/// its `wait_until` + `max_apply_secs` + 5 minutes instead: `wait_until` must be a whole
/// number of seconds strictly ahead of now and within two days, or the deploy finishes as
/// `unknown` like any other unusable reply. Without `waiting_root`, `wait_until` is ignored.
pub fn record_delivered(c: &Connection, id: i64, d: &crate::deploy::Delivered, now_ms: u64) -> anyhow::Result<()> {
    if d.outcome != "accepted" {
        return db::finish_deployment(c, id, &d.outcome, &machine_message(&d.message), now_ms);
    }
    // `accepted` is watchable only with a usable sequence number and apply time.
    let watch = d.detail.as_ref().and_then(|x| {
        let seq = x["seq"].as_u64().filter(|s| *s <= i64::MAX as u64)?;
        let secs = x["max_apply_secs"].as_u64().filter(|s| (1..=86400).contains(s))?;
        Some((seq, secs))
    });
    let Some((seq, secs)) = watch else {
        return db::finish_deployment(c, id, "unknown", "the machine accepted, but sent nothing usable to watch", now_ms);
    };
    let waiting = d.detail.as_ref().is_some_and(|x| x["waiting_root"].as_bool() == Some(true));
    let until = if waiting {
        let now_s = now_ms / 1000;
        let Some(wait_until) = d.detail.as_ref().and_then(|x| x["wait_until"].as_u64()).filter(|w| now_s < *w && *w <= now_s + 2 * 86400) else {
            return db::finish_deployment(c, id, "unknown", "the machine accepted a root change, but sent no usable wait deadline", now_ms);
        };
        wait_until.saturating_mul(1000).saturating_add(secs * 1000 + 300_000).min(i64::MAX as u64) as i64
    } else {
        // The machine's own time plus 5 minutes of slack.
        now_ms.saturating_add((secs + 300) * 1000).min(i64::MAX as u64) as i64
    };
    let message = machine_message(&format!("{} (applying seq {seq})", d.message));
    db::start_watch(c, id, seq as i64, until, &message, waiting)
}

/// One pass of the watcher: for each `running` deployment, ask its host's receiver for
/// `status` and finish it when the env's `outcome` names its sequence number, or as
/// `unknown` once its time is up. A failed status call leaves it running. Returns how many
/// deployments it finished.
pub fn watch_once(db: &Mutex<Connection>, t: &dyn Transport, now_ms: u64) -> anyhow::Result<usize> {
    watch_hosts(db, t, now_ms, None)
}

/// `watch_once`, asking only `only`'s receiver when it is given (the deploy worker's look
/// straight after an accept, so another host that hangs can't hold up the deploy queue).
pub fn watch_hosts(db: &Mutex<Connection>, t: &dyn Transport, now_ms: u64, only: Option<&str>) -> anyhow::Result<usize> {
    // 1. Expire, with no machine calls.
    let mut finished = 0;
    {
        let c = lock(db);
        let mut st = c.prepare("SELECT id, watch_seq FROM deployments WHERE state = 'running' AND watch_until_ms IS NOT NULL AND watch_until_ms < ?1")?;
        let expired = st.query_map([now_ms as i64], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Option<i64>>(1)?)))?.collect::<std::result::Result<Vec<_>, _>>()?;
        for (id, seq) in expired {
            if db::finish_watch(&c, id, seq, "unknown", "no outcome by its deadline: check the machine with `gshank env` and its receiver's status", now_ms)? {
                finished += 1;
            }
        }
    }
    // 2. List the rest with their env's host, and release the lock.
    let watches = db::running_watches(&lock(db))?;
    if watches.is_empty() {
        return Ok(finished);
    }
    // 3. Ask each distinct host for `status` once, in host order, with no lock held. A
    // failed call or a reply of the wrong shape leaves that host's deployments running.
    // Known limit: one ssh call can take up to 30 minutes (deploy::CALL_LIMIT), so it delays
    // this pass while it runs.
    let mut hosts: Vec<String> = watches.iter().map(|(_, h, _, _)| h.clone()).filter(|h| only.is_none_or(|o| o == h)).collect();
    hosts.sort();
    hosts.dedup();
    let calls = hosts.into_iter().map(|h| (h.clone(), t.call(&h, "status", &mut std::io::empty()))).collect::<Vec<_>>();
    // 4. For each deployment, look at its host's answer for its own env.
    let c = lock(db);
    for (id, host, env, seq) in watches {
        let Some(Ok(reply)) = calls.iter().find_map(|(h, r)| (h == &host).then_some(r)) else {
            continue; // this host's call failed; its deployments keep running
        };
        let outcome = &reply["detail"]["envs"][&env]["outcome"];
        if outcome.is_null() {
            note_step(&c, id, seq, &env, reply);
            continue;
        }
        let (Some(want), Some(got)) = (seq.and_then(|s| u64::try_from(s).ok()), outcome["seq"].as_u64()) else {
            note_step(&c, id, seq, &env, reply);
            continue; // not a usable sequence number: leave it running
        };
        if got < want {
            note_step(&c, id, seq, &env, reply);
            continue; // an older deploy's outcome is not this one's
        }
        if got > want {
            if db::finish_watch(&c, id, seq, "unknown", &format!("the machine has moved on to seq {got}; check its status"), now_ms)? {
                finished += 1;
            }
            continue;
        }
        let word = outcome["outcome"].as_str().filter(|w| KNOWN_OUTCOMES.contains(w)).unwrap_or("unknown");
        if db::finish_watch(&c, id, seq, word, &machine_message(outcome["message"].as_str().unwrap_or("")), now_ms)? {
            finished += 1;
        }
    }
    Ok(finished)
}

/// When each host last answered `status` with its record of how root steps ended
/// (`detail.root_steps_done`, a list on receivers from v0.3.36): such a host closes its steps
/// itself, so the step's page needn't offer "I've run it". In memory: after a restart, the button
/// shows until the next pass (a minute), never the other way round.
static ENDINGS_SEEN: Mutex<BTreeMap<String, u64>> = Mutex::new(BTreeMap::new());

/// How long a host's last report of its endings counts (auth, 30 Dec: the button after 3 minutes
/// without one).
pub const ENDINGS_FRESH_MS: u64 = 3 * 60 * 1000;

/// Record that `host` reported its endings at `now_ms`.
pub fn note_endings_seen(host: &str, now_ms: u64) {
    ENDINGS_SEEN.lock().unwrap_or_else(|e| e.into_inner()).insert(host.to_string(), now_ms);
}

/// Whether `host` reported its endings in the last [`ENDINGS_FRESH_MS`].
pub fn reports_endings(host: &str, now_ms: u64) -> bool {
    ENDINGS_SEEN.lock().unwrap_or_else(|e| e.into_inner()).get(host).is_some_and(|t| now_ms.saturating_sub(*t) < ENDINGS_FRESH_MS)
}

/// One pass of the root-step watcher: ask each host that has a step which may have
/// ended there for `status`, and close each step its host reports as ran, failed or declined.
/// Its own thread, once a minute, so a host that hangs never delays the deployment watcher.
/// A failed call or DB write is logged and skipped. Returns how many steps it closed.
pub fn watch_root_steps(db: &Mutex<Connection>, t: &dyn Transport, now_ms: u64) -> anyhow::Result<usize> {
    // Steps that can no longer be approved (their window, or their deployment ended) close here
    // too, so none reads as waiting or counts in the approval alert.
    if let Err(e) = db::expire_root_steps(&lock(db), now_ms, crate::api::root_step_expiry_ms()) {
        eprintln!("gshank-server: root steps: closing those that can't run: {e:#}");
    }
    let all = db::root_steps(&lock(db), None, 200)?;
    // Hosts with a step still waiting for approval or being sent are asked too, so whether they
    // report their endings is known when the step's page first shows it as sent.
    let coming: Vec<String> = all.iter().filter(|r| matches!(r.state.as_str(), "waiting_approval" | "sending")).map(|r| r.host.clone()).collect();
    let steps: Vec<(i64, String)> = all.into_iter().filter(|r| r.may_end_on_host(now_ms)).map(|r| (r.id, r.host)).collect();
    let mut hosts: Vec<&str> = steps.iter().map(|(_, h)| h.as_str()).chain(coming.iter().map(String::as_str)).collect();
    hosts.sort();
    hosts.dedup();
    let mut closed = 0;
    for host in hosts {
        let reply = match t.call(host, "status", &mut std::io::empty()) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("gshank-server: root steps: {host}'s status: {e:#}");
                continue;
            }
        };
        if reply["detail"]["root_steps_done"].is_array() {
            note_endings_seen(host, now_ms);
        }
        let c = lock(db);
        for (id, _) in steps.iter().filter(|(_, h)| h == host) {
            let Some((ending, at)) = host_ending(&reply, *id) else { continue };
            let (exit, summary, copied) = host_ending_detail(&reply, *id);
            match db::host_ended_root_step_with(&c, *id, host, ending, at.saturating_mul(1000), now_ms, exit, summary, copied) {
                Ok(true) => closed += 1,
                Ok(false) => {}
                Err(e) => eprintln!("gshank-server: root step {id}: {e:#}"),
            }
        }
    }
    Ok(closed)
}

/// How the host's status says root step `id` ended, if it does: `ran`, `failed` or `declined`,
/// with the host's time (`detail.root_steps_done`). `shown` (still at its question, or the
/// session was lost) doesn't close it.
fn host_ending(reply: &serde_json::Value, id: i64) -> Option<(&'static str, u64)> {
    let list = reply["detail"]["root_steps_done"].as_array()?;
    let e = list.iter().find(|e| e["step"].as_i64() == Some(id))?;
    let word = ["ran", "failed", "declined"].into_iter().find(|w| e["outcome"].as_str() == Some(*w))?;
    Some((word, e["at"].as_u64()?))
}

/// The script's exit and last `SUMMARY` line for root step `id`, as the host passed them;
/// cleaned and checked by [`db::ending_note`].
fn host_ending_detail(reply: &serde_json::Value, id: i64) -> (Option<&str>, Option<&str>, Option<bool>) {
    let Some(e) = reply["detail"]["root_steps_done"].as_array().and_then(|l| l.iter().find(|e| e["step"].as_i64() == Some(id))) else { return (None, None, None) };
    (e["exit"].as_str(), e["summary"].as_str(), e["copied"].as_bool())
}

/// While a deploy is still running, show how far the machine has got. A root change held
/// for the approver (`detail.envs.<env>.waiting_root` naming this deploy's sequence number) sets
/// the message to the line they run, worked out from the build host's own database, never from the
/// machine's text (docs/apply-root.md §4). Otherwise, if `applying` names this deploy's
/// sequence number with a sane step, the message becomes `applying seq <N>: <step>`. Only
/// while the row is still `running` with the same seq, like `finish_watch`; nothing changes
/// if the step is missing or odd. (The final outcome message replaces this when it arrives.)
fn note_step(c: &Connection, id: i64, seq: Option<i64>, env: &str, reply: &serde_json::Value) {
    let wr = &reply["detail"]["envs"][env]["waiting_root"];
    if let (Some(want), Some(got)) = (seq, wr["seq"].as_i64())
        && want == got
        && let Ok(host) = c.query_row("SELECT e.host FROM deployments d JOIN envs e ON e.name = d.env WHERE d.id = ?1", [id], |r| r.get::<_, String>(0))
    {
        let _ = db::set_watch_message(c, id, seq, &format!("waiting for you on {host} (seq {got}): run sudo /services/greenshank-receive/bin/gshank-apply-root {env}"));
        return;
    }
    let a = &reply["detail"]["envs"][env]["applying"];
    let (Some(want), Some(got)) = (seq, a["seq"].as_i64()) else {
        return;
    };
    if want != got {
        return;
    }
    let Some(step) = a["step"].as_str() else {
        return;
    };
    if !(1..=32).contains(&step.len()) || !step.bytes().all(|b| b.is_ascii_lowercase() || b == b'-') {
        return;
    }
    let _ = db::set_watch_message(c, id, seq, &format!("applying seq {got}: {step}"));
}

/// A poll's machine call failed (as opposed to a fault in Greenshank itself).
#[derive(Debug)]
pub struct NoAnswer(pub String);

impl std::fmt::Display for NoAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for NoAnswer {}

/// What polling a deploy left `unknown` came to (`gshank deployment <id> --poll`).
#[derive(Debug, PartialEq)]
pub enum Polled {
    /// The machine's outcome for the deploy's sequence number was recorded in place of
    /// `unknown`: the outcome word.
    Recorded(String),
    /// Nothing changed, and why, in a sentence for the approver.
    Unchanged(String),
    /// There is no such deployment.
    NoSuchDeployment,
}

/// Settle a deploy left `unknown`: ask its env's host for `status` (with no database lock
/// held) and, when the env's `outcome` names the deployment's watched sequence number with
/// an outcome word Greenshank knows, record it, with the machine's message and a note that
/// it was found later. Only a finished deployment whose outcome is `unknown` and which has a
/// watched sequence number is asked about; any other is `Unchanged`, with no machine call.
/// A failed status call is an error, and changes nothing.
pub fn poll_deployment(db: &Mutex<Connection>, t: &dyn Transport, id: i64, now_ms: u64) -> anyhow::Result<Polled> {
    let _ = now_ms;
    // 1. With the lock held briefly: it must be finished as `unknown` with a watched seq, and
    // no later deploy of the same env may be watched. A machine's sequence numbers can start
    // again if its state is reset, so an old `unknown` must not be settled by a newer deploy's
    // outcome with the same number.
    let (env, host, seq) = {
        let c = lock(db);
        let d = match db::deployments(&c, Some(id), 1)?.into_iter().next() {
            Some(d) => d,
            None => return Ok(Polled::NoSuchDeployment),
        };
        if d.state != "finished" || d.outcome.as_deref() != Some("unknown") {
            return Ok(Polled::Unchanged("it isn't an unknown deploy, so there is nothing to settle".into()));
        }
        let Some(seq) = db::watch_seq(&c, id)? else {
            return Ok(Polled::Unchanged("it has no sequence number to settle by".into()));
        };
        if db::later_deploy_reached(&c, id, &d.env)? {
            return Ok(Polled::Unchanged("a newer deploy of this env may have reached the machine since; look at its status".into()));
        }
        let e = db::env(&c, &d.env)?.ok_or_else(|| anyhow::anyhow!("env {} is gone", d.env))?;
        (d.env, e.host, seq)
    };
    // 2. Ask the machine, with no lock held. A failed call changes nothing.
    let reply = t.call(&host, "status", &mut std::io::empty()).map_err(|e| anyhow::Error::new(NoAnswer(format!("{host} did not answer: {e:#}"))))?;
    // 3. Only this env's part of the reply matters; the machine's text never reaches a
    // reason, apart from the checked step and the seq numbers.
    let e = &reply["detail"]["envs"][&env];
    let Some(want) = u64::try_from(seq).ok() else {
        return Ok(Polled::Unchanged(format!("it has no usable seq {seq}")));
    };
    if e["applying"]["seq"].as_u64() == Some(want) {
        let step = e["applying"]["step"].as_str().filter(|s| (1..=32).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')).unwrap_or("?");
        return Ok(Polled::Unchanged(format!("still applying seq {seq}: {step}")));
    }
    let Some(got) = e["outcome"]["seq"].as_u64() else {
        return Ok(Polled::Unchanged("the machine has no outcome to report".into()));
    };
    if got > want {
        return Ok(Polled::Unchanged(format!("the machine has moved on to seq {got}; its status shows the newer outcome")));
    }
    if got < want {
        return Ok(Polled::Unchanged(format!("the machine has no outcome for seq {seq} yet")));
    }
    let Some(word) = e["outcome"]["outcome"].as_str().filter(|w| KNOWN_OUTCOMES.contains(w) && *w != "unknown") else {
        return Ok(Polled::Unchanged("the machine's outcome word isn't one Greenshank knows".into()));
    };
    // 4. Record it, but only while the row is still finished as `unknown` with this seq.
    const NOTE: &str = " (found later by poll)";
    let mut message = machine_message(e["outcome"]["message"].as_str().unwrap_or(""));
    message.truncate(message.floor_char_boundary(4096 - NOTE.len()));
    message.push_str(NOTE);
    let changed = db::settle_unknown(&lock(db), id, seq, word, &message)?;
    if changed { Ok(Polled::Recorded(word.to_string())) } else { Ok(Polled::Unchanged("it changed while asking; look again".into())) }
}

/// The outcome words a receiver's status can report (docs/receiver-wiring.md,
/// docs/apply-root.md §5 for `dropped`, `expired` and `superseded`); anything else is
/// recorded as `unknown`.
const KNOWN_OUTCOMES: &[&str] = &["deployed", "rolled_back", "locked_in_place", "refused", "rollback_failed", "stuck", "dropped", "expired", "superseded"];

/// A message a target sent: tabs and newlines become spaces, invisible characters are
/// dropped, and it is cut to at most 4096 bytes, at a character boundary.
pub(crate) fn machine_message(m: &str) -> String {
    let s: String = m
        .chars()
        .map(|c| match c {
            '\n' | '\t' => ' ',
            c => c,
        })
        .filter(|c| !gshank_core::text::is_invisible(*c))
        .collect();
    let mut b = s.into_bytes();
    if b.len() > 4096 {
        b.truncate(4096);
        while b.last().is_some_and(|b| *b >= 0x80) {
            b.pop(); // a cut character: back to the boundary before it
        }
    }
    String::from_utf8_lossy(&b).into_owned()
}

/// At server start: deployments still `running` were being watched by a server that is gone.
/// They become `unknown`, with a message saying to check the machine, except a root change
/// still inside its deadline (it may wait up to a day; docs/apply-root.md §5): those keep
/// being watched. Returns how many.
pub fn give_up_on_running(c: &Connection, now_ms: u64) -> anyhow::Result<usize> {
    Ok(c.execute(
        "UPDATE deployments SET state = 'finished', outcome = 'unknown', message = 'the server restarted while waiting for this deploy''s outcome: check the machine''s status', finished_ms = ?1 WHERE state = 'running' AND (waiting_root = 0 OR watch_until_ms IS NULL OR watch_until_ms <= ?1)",
        [now_ms as i64],
    )?)
}

/// The audit thread: one `list_main` round at a time, on its own timer. A round's error is
/// logged and the next round still runs; the previous round's state stays in the database.
/// The database lock is held only to read the projects and to save the round, never across
/// `ls-remote`, which can take minutes per repo while the API waits on the same lock.
fn audit_loop(db: Arc<Mutex<Connection>>, host: Arc<dyn BuildHost>, every: std::time::Duration) {
    loop {
        let r = std::panic::catch_unwind(AssertUnwindSafe(|| -> anyhow::Result<()> {
            let projects = db::projects(&lock(&db))?;
            let looks = audit_look_on(host.as_ref(), &projects);
            audit_finish(&mut lock(&db), looks, now_ms())
        }));
        match r {
            Ok(Ok(())) => {}
            Ok(Err(e)) => eprintln!("gshank-server: audit round: {e:#}"),
            Err(_) => eprintln!("gshank-server: audit round panicked"),
        }
        // Each round leaves one job folder per project: prune here too, not only at start.
        host.prune();
        std::thread::sleep(every);
    }
}

/// What one round saw of a project's `main`: `None` when there is no deploy key (skipped),
/// else `ls-remote`'s answer, a failure kept as text for the judge ("unaudited").
pub type AuditLook = (String, Option<Result<Option<String>, String>>);

/// One `list_main` round (docs/push-checks.md §3) on one connection, for tests: the looks,
/// then the judging and saving.
pub fn audit_round(c: &mut Connection, runner: &Arc<dyn Runner>, dirs: &Arc<Dirs>, now: u64) -> anyhow::Result<()> {
    let looks = audit_look(runner, dirs, &db::projects(c)?);
    audit_finish(c, looks, now)
}

/// Reach each project's `main` (`git ls-remote` with the deploy key) or skip it. No database.
pub fn audit_look(runner: &Arc<dyn Runner>, dirs: &Arc<Dirs>, projects: &[db::Project]) -> Vec<AuditLook> {
    audit_look_on(&Local { runner: runner.clone(), dirs: dirs.clone() }, projects)
}

/// `audit_look` on any build host (the one that holds the deploy keys).
pub fn audit_look_on(host: &dyn BuildHost, projects: &[db::Project]) -> Vec<AuditLook> {
    projects.iter().filter(|p| !p.repo.is_empty()).map(|p| (p.name.clone(), host.ls_remote(&p.name, &p.repo).map(|r| r.map_err(|e| format!("{e:#}"))))).collect()
}

/// Judge each look against the recorded passes, note a changed state in the audit log once,
/// recheck the newest release tag (a `check --commit --record` clears it), and save. The
/// state and the log lines commit together, so a round that fails halfway leaves the previous
/// one intact; a database error fails the round and never reads as "unchecked". The gauges go
/// into `greenshank.prom` by the regular metrics writer, not here.
pub fn audit_finish(c: &mut Connection, looks: Vec<AuditLook>, now: u64) -> anyhow::Result<()> {
    let tx = c.transaction()?;
    let prev_all = db::load_audit_states(&tx)?;
    for (name, ls) in looks {
        let prev = prev_all.get(&name).cloned().unwrap_or_else(State::fresh);
        let mut needed: Vec<String> = prev.main_commit.iter().cloned().collect();
        if let Some(Ok(Some(commit))) = &ls {
            needed.push(commit.clone());
        }
        let passed = passed_map(&tx, &needed)?;
        let is_passed = |cm: &str| passed.get(cm).copied().unwrap_or(false);
        let (st, line) = match ls {
            Some(r) => ciaudit::judge(&name, now, r, is_passed, &prev),
            None => ciaudit::skipped(&name, is_passed, &prev),
        };
        db::save_main_state(&tx, &name, &st)?;
        if let Some(line) = line {
            db::audit(&tx, now, "list_main", "server", line.kind_action(), &line.message(), line.kind_outcome())?;
        }
    }
    for (name, st) in &prev_all {
        let Some(tag) = &st.tag else { continue };
        if let Some(commit) = db::seen_tag(&tx, name, &tag.name)? {
            let unchecked = !db::passed_any(&tx, &commit)?;
            if unchecked != tag.unchecked {
                db::set_tag_state(&tx, name, &tag.name, unchecked)?;
            }
        }
    }
    tx.commit()?;
    Ok(())
}

/// Whether a set of commits has any passing check, fetched once per commit so the judge
/// closures stay pure and a database error fails the round (not each call).
fn passed_map(c: &Connection, commits: &[String]) -> anyhow::Result<BTreeMap<String, bool>> {
    let mut m = BTreeMap::new();
    for commit in commits.iter().filter(|x| !x.is_empty()) {
        m.insert(commit.clone(), db::passed_any(c, commit)?);
    }
    Ok(m)
}

impl AuditLine {
    /// The short `action` word for the audit log.
    fn kind_action(&self) -> &'static str {
        match self.kind {
            AuditKind::Unchecked => "main unchecked",
            AuditKind::Unaudited => "main unaudited",
            AuditKind::Skipped => "main skipped",
        }
    }
    /// The outcome code for the audit log: a known problem, not a server fault.
    fn kind_outcome(&self) -> u16 {
        match self.kind {
            AuditKind::Unchecked => 409,
            AuditKind::Unaudited => 503,
            AuditKind::Skipped => 404,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_log_line_time_is_utc_hours_minutes_seconds() {
        assert_eq!(hms(0), "00:00:00");
        assert_eq!(hms(((20_000 * 86_400) + 7 * 3600 + 5 * 60 + 9) * 1000 + 999), "07:05:09");
    }

    #[test]
    fn a_build_is_failed_when_its_flags_cannot_be_recorded() {
        let d = tempfile::tempdir().unwrap();
        let c = db::open(&d.path().join("g.db")).unwrap();
        db::add_project(&c, "hello", "git@x:hello.git", 1, "alice").unwrap();
        let id = db::new_build(&c, "hello", &"a".repeat(40), "v1", "alice", 1).unwrap();
        // Make only the flag-recording fail: the notes column is gone (SQLite >= 3.35).
        c.execute("ALTER TABLE builds DROP COLUMN notes", []).unwrap();
        let built = crate::build::Built {
            artifact: "blake3:ab".into(),
            glibc: None,
            toolchain: "rustc 1.85".into(),
            migrations: Some("moves the vault".into()),
            notes: vec![],
            fetch: vec![],
            sha256: None,
            files: vec![],
            check_fp: None,
            checks: None,
            line: None,
            line_sig: None,
        };
        record_build(&c, id, Ok((built, "ok".into()))).unwrap();
        let (ok, message): (Option<i64>, String) = c.query_row("SELECT ok, message FROM builds WHERE id = ?1", [id], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
        assert_eq!(ok, Some(0), "the build is failed, not built: {message}");
        assert!(message.contains("notes"), "the recording error is in the build's message: {message}");
    }

    #[test]
    fn a_build_is_failed_when_its_fetched_files_cannot_be_recorded() {
        let d = tempfile::tempdir().unwrap();
        let c = db::open(&d.path().join("g.db")).unwrap();
        db::add_project(&c, "hello", "git@x:hello.git", 1, "alice").unwrap();
        let id = db::new_build(&c, "hello", &"a".repeat(40), "v1", "alice", 1).unwrap();
        // Make only the fetch-recording fail: the fetch column is gone (SQLite >= 3.35).
        c.execute("ALTER TABLE builds DROP COLUMN fetch", []).unwrap();
        let built = crate::build::Built {
            artifact: "blake3:ab".into(),
            glibc: None,
            toolchain: "rustc 1.85".into(),
            migrations: None,
            notes: vec![],
            fetch: vec![],
            sha256: None,
            files: vec![],
            check_fp: None,
            checks: None,
            line: None,
            line_sig: None,
        };
        record_build(&c, id, Ok((built, "ok".into()))).unwrap();
        let (ok, message): (Option<i64>, String) = c.query_row("SELECT ok, message FROM builds WHERE id = ?1", [id], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
        assert_eq!(ok, Some(0), "the build is failed, not built: {message}");
        assert!(message.contains("fetched files"), "the recording error is in the build's message: {message}");
    }

    fn acts(c: &Connection) -> Vec<(String, i64)> {
        db::recent_audit(c, 100).unwrap().into_iter().map(|a| (a.action, a.outcome)).collect()
    }

    fn pcx(commit: &str) -> db::NewPushCheck {
        db::NewPushCheck {
            actor: "alice".into(),
            remote: "git@x:hello.git".into(),
            commit: commit.to_string(),
            refs: vec!["refs/heads/main".into()],
            verdict: "passed".into(),
            kind: "push".into(),
            dirty: false,
            run_id: "c-1".into(),
            steps_hash: "h".into(),
            gshank_build: "dev".into(),
        }
    }

    #[test]
    fn record_tags_marks_the_baseline_then_builds_only_the_new() {
        let d = tempfile::tempdir().unwrap();
        let c = db::open(&d.path().join("g.db")).unwrap();
        db::add_project(&c, "hello", "git@x:hello.git", 1, "alice").unwrap();
        db::set_release_tags(&c, "hello", Some("v*")).unwrap();
        let c1 = "a".repeat(40);
        let c2 = "b".repeat(40);
        let c3 = "c".repeat(40);
        let c4 = "d".repeat(40);
        let c5 = "e".repeat(40);
        let c6 = "f".repeat(40);
        // The first look baselines: nothing is built, even for good names.
        let built = record_tags(&c, "hello", "v*", false, vec![("v1".into(), c1.clone()), ("v2".into(), c2.clone())]).unwrap();
        assert!(built.is_empty(), "the baseline builds nothing: {built:?}");
        assert_eq!(db::seen_tag(&c, "hello", "v1").unwrap().as_deref(), Some(c1.as_str()));
        assert_eq!(db::seen_tag(&c, "hello", "v2").unwrap().as_deref(), Some(c2.as_str()));
        assert!(db::tag_watched(&c).unwrap()[0].3, "the baseline is recorded");
        assert!(acts(&c).is_empty(), "the baseline notes nothing: {:?}", acts(&c));
        // A bad name and a short commit are skipped without being recorded.
        record_tags(&c, "hello", "v*", true, vec![("bad name".into(), c3.clone()), ("v3".into(), "xyz".into())]).unwrap();
        assert!(db::seen_tag(&c, "hello", "bad name").unwrap().is_none());
        assert!(db::seen_tag(&c, "hello", "v3").unwrap().is_none());
        // The next look: a known tag is left alone, a moved one is noted and kept out of the
        // builds, and the new ones build until the per-look cap. v3 and v4 share a commit
        // with a passing check, so their gauges are set checked.
        db::add_push_check(&c, 1, &pcx(&c4)).unwrap();
        let built = record_tags(
            &c,
            "hello",
            "v*",
            true,
            vec![
                ("v1".into(), c1.clone()), // known
                ("v2".into(), c3.clone()), // moved from c2
                ("v3".into(), c4.clone()), // new, checked
                ("v4".into(), c4.clone()), // new, checked
                ("v5".into(), c5.clone()), // new: the third build
                ("v6".into(), c6.clone()), // new: over the cap, left for the next look
            ],
        )
        .unwrap();
        assert_eq!(built.len(), 3, "{built:?}");
        let mut releases: Vec<String> = db::builds(&c, None, 10).unwrap().into_iter().map(|b| b.release).collect();
        releases.sort();
        assert_eq!(releases, vec!["v3", "v4", "v5"], "{releases:?}");
        // The moved tag points at the new commit and is not built.
        assert_eq!(db::seen_tag(&c, "hello", "v2").unwrap().as_deref(), Some(c3.as_str()));
        let a = acts(&c);
        assert!(a.iter().any(|(x, o)| x == "tag moved" && *o == 409), "{a:?}");
        assert!(a.iter().any(|(x, o)| x == "POST build" && *o == 202), "{a:?}");
        assert!(a.iter().any(|(x, o)| x == "tags waiting" && *o == 202), "{a:?}");
        // The newest release tag's gauge: the last new one (v5), unchecked.
        let st = db::load_audit_states(&c).unwrap();
        assert_eq!(st.get("hello").and_then(|s| s.tag.as_ref()).map(|t| (t.name.as_str(), t.unchecked)), Some(("v5", true)));
        // The over-the-cap tag is still unseen, and a name a build already uses is never built.
        db::new_build(&c, "hello", &"9".repeat(40), "v7", "alice", 2).unwrap();
        let built = record_tags(&c, "hello", "v*", true, vec![("v6".into(), c6.clone()), ("v7".into(), c4.clone())]).unwrap();
        assert_eq!(built.len(), 1, "{built:?}");
        let a = acts(&c);
        assert!(a.iter().any(|(x, _)| x == "tag not built"), "{a:?}");
        assert!(a.iter().any(|(x, o)| x == "tag unchecked" && *o == 409), "{a:?}");
        assert_eq!(db::seen_tag(&c, "hello", "v7").unwrap().as_deref(), Some(c4.as_str()), "the name is still seen");
    }

    #[test]
    fn audit_finish_notes_each_state_change_once_and_rechecks_the_tag() {
        let d = tempfile::tempdir().unwrap();
        let mut c = db::open(&d.path().join("g.db")).unwrap();
        db::add_project(&c, "hello", "git@x:hello.git", 1, "alice").unwrap();
        db::add_project(&c, "quiet", "", 2, "alice").unwrap();
        let c1 = "a".repeat(40);
        let c2 = "b".repeat(40);
        let c3 = "c".repeat(40);
        // The newest release tag, seen and noted unchecked.
        db::set_tag_state(&c, "hello", "v9", true).unwrap();
        db::add_seen_tag(&c, "hello", "v9", &c3, 1).unwrap();
        let look = |m: &str, v: Option<Result<Option<String>, String>>| (m.to_string(), v);
        let seen = |cm: &str| Some(Ok(Some(cm.to_string())));
        // Round 1: main at an unchecked commit, one project without a deploy key.
        audit_finish(&mut c, vec![look("hello", seen(&c1)), look("quiet", None)], 1000).unwrap();
        let a = acts(&c);
        assert!(a.iter().any(|(x, o)| x == "main unchecked" && *o == 409), "{a:?}");
        assert!(a.iter().any(|(x, o)| x == "main skipped" && *o == 404), "{a:?}");
        let st = db::load_audit_states(&c).unwrap();
        assert!(st["hello"].unchecked && st["hello"].main_commit.as_deref() == Some(c1.as_str()));
        assert_eq!(st["hello"].tag.as_ref().map(|t| (t.name.as_str(), t.unchecked)), Some(("v9", true)), "the tag stays unchecked");
        let n1 = db::recent_audit(&c, 100).unwrap().len();
        // The same look again: the state is unchanged, so nothing is noted.
        audit_finish(&mut c, vec![look("hello", seen(&c1)), look("quiet", None)], 2000).unwrap();
        assert_eq!(db::recent_audit(&c, 100).unwrap().len(), n1, "an unchanged state is not re-noted");
        // main moves to another unchecked commit: the note follows the new commit.
        audit_finish(&mut c, vec![look("hello", seen(&c2))], 3000).unwrap();
        let lines: Vec<_> = db::recent_audit(&c, 100).unwrap().into_iter().filter(|x| x.action == "main unchecked").collect();
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert_eq!(db::load_audit_states(&c).unwrap()["hello"].main_commit.as_deref(), Some(c2.as_str()));
        // A passing check of the live commit: the alert clears, with no line.
        db::add_push_check(&c, 4, &pcx(&c2)).unwrap();
        let n2 = db::recent_audit(&c, 100).unwrap().len();
        audit_finish(&mut c, vec![look("hello", seen(&c2))], 4000).unwrap();
        let st = db::load_audit_states(&c).unwrap();
        assert!(!st["hello"].unchecked && st["hello"].audited_ok);
        assert_eq!(db::recent_audit(&c, 100).unwrap().len(), n2, "a cleared alert is not noted");
        // The tag's commit now has a passing check: the gauge flips on the next round.
        db::add_push_check(&c, 5, &pcx(&c3)).unwrap();
        audit_finish(&mut c, vec![look("hello", seen(&c2))], 5000).unwrap();
        assert_eq!(db::load_audit_states(&c).unwrap()["hello"].tag.as_ref().map(|t| t.unchecked), Some(false), "the tag gauge is rechecked");
        // A round that can't reach main: unaudited, noted once; a repeat is quiet.
        let failed: Option<Result<Option<String>, String>> = Some(Err("timeout".into()));
        audit_finish(&mut c, vec![look("hello", failed)], 6000).unwrap();
        let a = acts(&c);
        assert!(a.iter().any(|(x, o)| x == "main unaudited" && *o == 503), "{a:?}");
        let n3 = db::recent_audit(&c, 100).unwrap().len();
        let failed: Option<Result<Option<String>, String>> = Some(Err("timeout".into()));
        audit_finish(&mut c, vec![look("hello", failed)], 7000).unwrap();
        assert_eq!(db::recent_audit(&c, 100).unwrap().len(), n3, "an unchanged unaudited state is not re-noted");
        // The error never clears a firing alert: the held commit is judged, and this one passes.
        assert!(!db::load_audit_states(&c).unwrap()["hello"].unchecked, "the held commit has a passing check");
    }

    // ---- what the watcher makes of a target's answers (docs/receiver-wiring.md) ----

    /// A machine whose `status` replies come from a list, one per call.
    struct Machine(Mutex<Vec<serde_json::Value>>);

    impl Transport for Machine {
        fn call(&self, _host: &str, _command: &str, _input: &mut dyn std::io::Read) -> anyhow::Result<serde_json::Value> {
            Ok(self.0.lock().unwrap().remove(0))
        }
    }

    /// A deployment of build v2 to `prod` on `web1`, accepted and watched at seq 7.
    fn watching() -> (tempfile::TempDir, Mutex<Connection>, i64) {
        let d = tempfile::tempdir().unwrap();
        let c = db::open(&d.path().join("g.db")).unwrap();
        db::add_project(&c, "hello", "git@x:hello.git", 1, "alice").unwrap();
        let env = db::Env {
            name: "prod".into(),
            host: "web1".into(),
            project: "hello".into(),
            app: "hello".into(),
            gated: false,
            needs_same_build: None,
            needs_at_least_env: None,
            needs_at_least_build: None,
        };
        db::add_env(&c, &env).unwrap();
        let b = db::new_build(&c, "hello", &"a".repeat(40), "v2", "alice", 1).unwrap();
        db::finish_build(&c, b, true, Some("blake3:aa"), None, "ok", 2).unwrap();
        let b = db::builds(&c, Some(b), 1).unwrap()[0].clone();
        let id = db::new_deployment(&c, "prod", &b, false, "sending", "alice", 3).unwrap();
        let delivered = crate::deploy::Delivered {
            statement: None,
            outcome: "accepted".into(),
            message: "prod: accepted".into(),
            detail: Some(serde_json::json!({ "seq": 7, "max_apply_secs": 600 })),
        };
        record_delivered(&c, id, &delivered, 1_000_000).unwrap();
        (d, Mutex::new(c), id)
    }

    #[test]
    fn a_host_s_report_of_a_root_step_is_read_only_for_its_own_step_and_known_words() {
        let r = serde_json::json!({"detail": {"root_steps_done": [
            {"step": 60, "outcome": "shown", "at": 5}, {"step": 59, "outcome": "ran", "at": 7}, {"step": 58, "outcome": "approved", "at": 8}
        ]}});
        assert_eq!(host_ending(&r, 59), Some(("ran", 7)));
        assert_eq!(host_ending(&r, 60), None, "shown is not an ending");
        assert_eq!(host_ending(&r, 58), None, "an unknown word");
        assert_eq!(host_ending(&r, 57), None);
        assert_eq!(host_ending(&serde_json::json!({"detail": {}}), 59), None, "an older host");
        let with = serde_json::json!({"detail": {"root_steps_done": [{"step": 61, "outcome": "ran", "at": 9, "exit": "exit 0", "summary": "SUMMARY: OK"}]}});
        assert_eq!(host_ending_detail(&with, 61), (Some("exit 0"), Some("SUMMARY: OK"), None));
        assert_eq!(host_ending_detail(&r, 59), (None, None, None), "an older host passes neither");
        let bare = serde_json::json!({"detail": {"root_steps_done": [{"step": 62, "outcome": "ran", "at": 9, "exit": "exit 0", "copied": false}]}});
        assert_eq!(host_ending_detail(&bare, 62), (Some("exit 0"), None, Some(false)));
    }

    /// A host per name: its status reply, or a failed call.
    struct Hosts(std::collections::HashMap<&'static str, Option<serde_json::Value>>, Mutex<Vec<String>>);
    impl Transport for Hosts {
        fn call(&self, host: &str, command: &str, _: &mut dyn std::io::Read) -> anyhow::Result<serde_json::Value> {
            assert_eq!(command, "status");
            self.1.lock().unwrap().push(host.to_string());
            self.0.get(host).cloned().flatten().ok_or_else(|| anyhow::anyhow!("{host} did not answer"))
        }
    }

    // If this failed, a step that ran would read "waiting" until someone pressed
    // "I've run it", or a host that can't answer would stop the others' steps closing.
    #[test]
    fn the_root_step_watcher_closes_steps_from_each_host_s_own_reply() {
        let d = tempfile::tempdir().unwrap();
        let c = db::open(&d.path().join("g.db")).unwrap();
        db::add_project(&c, "p", "git@x:p.git", 1, "alice").unwrap();
        let now = gshank_core::time::now_ms();
        let sent = |host: &str| {
            let (id, _) = db::new_root_step(&c, "p", host, &"a".repeat(40), "s.sh", "", "agent", now, |id| {
                gshank_statement::RootStep {
                    step: id as u64,
                    project: "p".into(),
                    host: host.into(),
                    commit: "a".repeat(40),
                    script: "s.sh".into(),
                    args: vec![],
                    not_before: now / 1000,
                    not_after: now / 1000 + 86_400,
                    nonce: "0".repeat(32),
                }
                .to_text()
            })
            .unwrap()
            .unwrap();
            assert!(db::approve_root_step(&c, id, "{}", "alice", now).unwrap());
            db::finish_root_step(&c, id, "root_step_waiting", "", now).unwrap();
            id
        };
        let (a, b, x) = (sent("h1"), sent("h2"), sent("h3"));
        let at = now / 1000 + 5;
        let says = |id: i64| serde_json::json!({"detail": {"root_steps_done": [{"step": id, "outcome": "ran", "at": at}]}});
        // h3 claims h1's step: it isn't h3's to close.
        let t = Hosts([("h1", Some(says(a))), ("h2", None), ("h3", Some(says(a)))].into(), Mutex::new(vec![]));
        let c = Mutex::new(c);
        assert_eq!(watch_root_steps(&c, &t, now + 60_000).unwrap(), 1);
        let st = |id| db::root_steps(&c.lock().unwrap(), Some(id), 1).unwrap().remove(0);
        assert_eq!((st(a).status.as_str(), st(a).done_by.as_deref()), ("run", Some("host:h1")));
        assert_eq!((st(b).status.as_str(), st(x).status.as_str()), ("waiting_on_host", "waiting_on_host"));
        assert_eq!(*t.1.lock().unwrap(), ["h1", "h2", "h3"], "each host once, past a failed one");
        // h1 and h3 answered with their endings, so their steps close themselves; h2 didn't
        // answer. A report counts for three minutes.
        let then = now + 60_000;
        assert!(reports_endings("h1", then) && reports_endings("h3", then) && !reports_endings("h2", then));
        assert!(!reports_endings("h1", then + ENDINGS_FRESH_MS), "stale after three minutes");
        // A host whose only step still waits for approval is asked too.
        let (h4, _) = db::new_root_step(&c.lock().unwrap(), "p", "h4", &"a".repeat(40), "s.sh", "", "agent", now, |id| {
            gshank_statement::RootStep {
                step: id as u64,
                project: "p".into(),
                host: "h4".into(),
                commit: "a".repeat(40),
                script: "s.sh".into(),
                args: vec![],
                not_before: now / 1000,
                not_after: now / 1000 + 86_400,
                nonce: "1".repeat(32),
            }
            .to_text()
        })
        .unwrap()
        .unwrap();
        let _ = h4;
        let t4 = Hosts([("h4", Some(serde_json::json!({"detail": {"root_steps_done": []}})))].into(), Mutex::new(vec![]));
        assert_eq!(watch_root_steps(&c, &t4, then).unwrap(), 0);
        assert!(reports_endings("h4", then), "asked before its step was approved");
        // Closed steps aren't asked about again; a host whose step's window ended over two hours
        // ago isn't asked at all.
        t.1.lock().unwrap().clear();
        let late = now + 86_400_000 + db::ENDING_GRACE_MS + 1000;
        assert_eq!(watch_root_steps(&c, &t, late).unwrap(), 0);
        assert!(t.1.lock().unwrap().is_empty());
    }

    fn row(c: &Mutex<Connection>, id: i64) -> db::Deployment {
        db::deployments(&c.lock().unwrap(), Some(id), 1).unwrap().remove(0)
    }

    #[test]
    fn each_known_outcome_finishes_the_row_with_its_word_and_message() {
        for word in KNOWN_OUTCOMES.iter().copied() {
            let (_d, c, id) = watching();
            let m = Machine(Mutex::new(vec![
                serde_json::json!({ "detail": { "envs": { "prod": { "outcome": { "seq": 7, "outcome": word, "message": format!("machine says {word}") } } } } }),
            ]));
            assert_eq!(watch_hosts(&c, &m, 1_010_000, None).unwrap(), 1, "{word}");
            let r = row(&c, id);
            assert_eq!((r.state.as_str(), r.outcome.as_deref()), ("finished", Some(word)), "{word}");
            assert_eq!(r.message.as_deref(), Some(format!("machine says {word}").as_str()), "{word}");
        }
    }

    #[test]
    fn an_outcome_word_greenshank_does_not_know_finishes_as_unknown() {
        for (what, outcome) in
            [("an unknown word", serde_json::json!("all good, trust me")), ("a non-string word", serde_json::json!(42)), ("a missing word", serde_json::Value::Null)]
        {
            let (_d, c, id) = watching();
            let mut o = serde_json::json!({ "seq": 7, "message": "the machine's text" });
            if !outcome.is_null() {
                o["outcome"] = outcome;
            }
            let m = Machine(Mutex::new(vec![serde_json::json!({ "detail": { "envs": { "prod": { "outcome": o } } } })]));
            assert_eq!(watch_hosts(&c, &m, 1_010_000, None).unwrap(), 1, "{what}");
            let r = row(&c, id);
            assert_eq!((r.state.as_str(), r.outcome.as_deref()), ("finished", Some("unknown")), "{what}");
            assert_eq!(r.message.as_deref(), Some("the machine's text"), "{what}");
        }
    }

    #[test]
    fn an_outcome_for_a_higher_seq_finishes_unknown_saying_the_machine_moved_on() {
        let (_d, c, id) = watching();
        let m = Machine(Mutex::new(vec![serde_json::json!({ "detail": { "envs": { "prod": { "outcome": { "seq": 9, "outcome": "deployed", "message": "v9 is running" } } } } })]));
        assert_eq!(watch_hosts(&c, &m, 1_010_000, None).unwrap(), 1);
        let r = row(&c, id);
        assert_eq!((r.state.as_str(), r.outcome.as_deref()), ("finished", Some("unknown")));
        assert_eq!(r.message.as_deref(), Some("the machine has moved on to seq 9; check its status"));
    }

    #[test]
    fn a_null_outcome_leaves_the_row_running() {
        let (_d, c, id) = watching();
        let m = Machine(Mutex::new(vec![serde_json::json!({ "detail": { "envs": { "prod": { "idle": true } } } })]));
        assert_eq!(watch_hosts(&c, &m, 1_010_000, None).unwrap(), 0);
        assert_eq!(row(&c, id).state, "running");
    }

    #[test]
    fn machine_messages_are_cleaned_and_cut_to_4096_bytes() {
        assert_eq!(machine_message("a\tb\nc"), "a b c");
        assert_eq!(machine_message("a\u{1b}[31mred\u{202E}line"), "a[31mredline");
        assert_eq!(machine_message(&"\u{e9}".repeat(2048)).len(), 4096, "exactly the limit fits");
        let s = machine_message(&format!("{}\u{e9}", "x".repeat(4095)));
        assert_eq!(s.len(), 4095, "the cut never lands inside a character");
    }
}
