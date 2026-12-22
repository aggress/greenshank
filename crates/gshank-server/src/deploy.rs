//! Deploying to a target (design §4.5). The target is the authority: before each
//! statement the server asks it what is installed and which sequence number it used last,
//! then builds the exact statement, sends it with the artifact, and records the target's
//! own verdict. Gated envs wait for the approver's passkey approval instead.

use std::io::{Read, Seek, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use gshank_statement::{Deploy, Statement};
use serde_json::Value;

use crate::config::SshConfig;

/// How the server talks to a target's receiver.
pub trait Transport: Send + Sync {
    /// Run `command` on `host`'s receiver with `input` on its stdin (the header line and,
    /// for a deploy, the artifact), and return its one JSON report.
    fn call(&self, host: &str, command: &str, input: &mut dyn Read) -> Result<Value>;
}

/// How long one call to a target may take, all in: a deploy includes install, restarts
/// (up to 5 minutes each) and the health check.
const CALL_LIMIT: Duration = Duration::from_secs(30 * 60);
/// The most of a target's reply kept: a report is one short JSON line.
const MAX_REPLY: u64 = 1 << 20;

/// Production: ssh with the one key each receiver accepts and pinned host keys. No other
/// ssh configuration is read: not the system's or the user's config files, not the system
/// known-hosts file, no agent, proxies or shared connections.
pub struct Ssh(pub SshConfig);

impl Ssh {
    fn command(&self, host: &str, command: &str) -> Command {
        let c = &self.0;
        let mut cmd = Command::new("/usr/bin/ssh");
        cmd.args(["-F", "none", "-i"]).arg(&c.key);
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
            "ServerAliveInterval=15",
            "ServerAliveCountMax=4",
        ] {
            cmd.args(["-o", o]);
        }
        cmd.arg("-o").arg(format!("UserKnownHostsFile={}", c.known_hosts.display()));
        // A mapped address keeps the machine's name for its pinned host key.
        let mut address = host.to_string();
        if let Some(a) = c.addresses.get(host) {
            let (addr, port) = match a.rsplit_once(':') {
                Some((h, p)) if p.parse::<u16>().is_ok() => (h.to_string(), Some(p.to_string())),
                _ => (a.clone(), None),
            };
            cmd.arg("-o").arg(format!("HostKeyAlias={host}"));
            if let Some(p) = port {
                cmd.args(["-p", &p]);
            }
            address = addr;
        }
        cmd.args(["-T", "--"]).arg(format!("{}@{address}", c.user)).arg(command);
        cmd.env_remove("SSH_AUTH_SOCK");
        cmd
    }
}

impl Transport for Ssh {
    fn call(&self, host: &str, command: &str, input: &mut dyn Read) -> Result<Value> {
        let mut child = self.command(host, command).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().context("cannot start ssh")?;
        let capped = |r: Box<dyn Read + Send>| {
            std::thread::spawn(move || {
                let mut r = r;
                let mut kept = Vec::new();
                let _ = (&mut r).take(MAX_REPLY).read_to_end(&mut kept);
                let _ = std::io::copy(&mut r, &mut std::io::sink());
                String::from_utf8_lossy(&kept).into_owned()
            })
        };
        let out = capped(Box::new(child.stdout.take().expect("stdout was set to piped at spawn")));
        let err = capped(Box::new(child.stderr.take().expect("stderr was set to piped at spawn")));
        let mut stdin = child.stdin.take().expect("stdin was set to piped at spawn");
        let copied = std::io::copy(input, &mut stdin);
        drop(stdin);
        let deadline = Instant::now() + CALL_LIMIT;
        let status = loop {
            if let Some(st) = child.try_wait()? {
                break st;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                bail!("{host} did not answer within {} minutes", CALL_LIMIT.as_secs() / 60);
            }
            std::thread::sleep(Duration::from_millis(200));
        };
        let (out, err) = (out.join().unwrap_or_default(), err.join().unwrap_or_default());
        // The report first: a receiver that refused early closes its stdin, so a failed
        // copy is expected then, and its own message is the useful one.
        let last = out.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("");
        if let Ok(v) = serde_json::from_str::<Value>(last) {
            return Ok(v);
        }
        copied.context("sending to the target")?;
        bail!("no report from {host} ({status}): {}", err.lines().last().unwrap_or("no message"))
    }
}

pub struct Request<'a> {
    pub id: i64,
    pub project: &'a str,
    pub env: &'a str,
    pub host: &'a str,
    pub app: &'a str,
    pub release: &'a str,
    pub commit: &'a str,
    pub artifact: &'a str,
    pub hotfix: bool,
}

#[derive(Debug)]
pub struct Delivered {
    pub statement: Option<String>,
    pub outcome: String,
    pub message: String,
    /// The receiver's `detail`, when it sent one. For `accepted`: `{"seq": N,
    /// "max_apply_secs": S}` (docs/receiver-wiring.md).
    pub detail: Option<Value>,
}

/// Open the stored artifact for a fingerprint, check it really has that fingerprint, and
/// return the same handle rewound, with its size: the bytes sent are the bytes checked.
pub fn open_artifact(store: &Path, artifact: &str) -> Result<(std::fs::File, u64)> {
    let hex = artifact.strip_prefix("blake3:").filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()));
    let hex = hex.ok_or_else(|| anyhow!("{artifact:?} is not a blake3: fingerprint"))?;
    let path = store.join(format!("{hex}.tar.zst"));
    // Never through a link: only gshank writes the store, but nothing here needs one.
    let mut f = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(&path)
    }
    .with_context(|| format!("no artifact {artifact} in the store"))?;
    let mut h = blake3::Hasher::new();
    let size = std::io::copy(&mut f, &mut h)?;
    if format!("blake3:{}", h.finalize().to_hex()) != artifact {
        bail!("the stored artifact {artifact} does not match its fingerprint");
    }
    f.rewind()?;
    Ok((f, size))
}

pub(crate) fn nonce() -> Result<String> {
    let mut b = [0u8; 16];
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b)).context("cannot read /dev/urandom for a nonce")?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

fn now_s() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Ask the target, build the statement, send it with the artifact, and return the target's
/// verdict. Callers run one at a time (the deploy worker), because each target machine has
/// a single sequence counter. `statement_sent` runs once the statement exists, before it is
/// sent, so the record shows it even if the server dies mid-send.
pub fn deliver(t: &dyn Transport, store: &Path, r: &Request, statement_sent: impl FnOnce(&str)) -> Delivered {
    let mut sent = false;
    match try_deliver(t, store, r, &mut sent, statement_sent) {
        Ok(d) => d,
        // Once the statement may have reached the target, a failure here says nothing about
        // what the target did: it is the authority, and its status will say.
        Err(e) if sent => {
            Delivered { statement: None, outcome: "unknown".into(), message: format!("{e:#}; the target may have acted: check its status before retrying"), detail: None }
        }
        Err(e) => Delivered { statement: None, outcome: "not_sent".into(), message: format!("{e:#}"), detail: None },
    }
}

/// For a gated env: ask the target what it runs and its last sequence number, and build
/// the statement the approver's passkey will sign. Its window is 50 minutes, from now.
pub fn prepare_gated(t: &dyn Transport, store: &Path, r: &Request) -> Result<String> {
    open_artifact(store, r.artifact)?;
    let status = t.call(r.host, "status", &mut std::io::empty())?;
    let detail = status.get("detail").ok_or_else(|| anyhow!("{} gave no status: {}", r.host, status["message"]))?;
    let env = &detail["envs"][r.env];
    if env.is_null() {
        bail!("{} does not know env {}", r.host, r.env);
    }
    if env["gated"].as_bool() != Some(true) {
        bail!("{} says env {} is not gated; deploy it from the CLI instead", r.host, r.env);
    }
    if env["app"].as_str() != Some(r.app) {
        bail!("{} says env {} runs {}, not {}", r.host, r.env, env["app"], r.app);
    }
    let last_seq = detail["last_seq"].as_u64().ok_or_else(|| anyhow!("{} gave no sequence number", r.host))?;
    let now = now_s();
    let text = Statement::Deploy(Deploy {
        target_seq: last_seq.checked_add(1).ok_or_else(|| anyhow!("{} reports an impossible sequence number", r.host))?,
        deployment: r.id as u64,
        project: r.project.into(),
        env: r.env.into(),
        host: r.host.into(),
        app: r.app.into(),
        release: r.release.into(),
        commit: r.commit.into(),
        artifact: r.artifact.into(),
        from: env["current_hash"].as_str().map(str::to_string),
        not_before: now.saturating_sub(60),
        not_after: now + 3000,
        hotfix: r.hotfix,
        nonce: nonce()?,
    })
    .to_text();
    Statement::parse(&text).map_err(|e| anyhow!("built a bad statement: {e}"))?;
    Ok(text)
}

/// The target's view, for checking a prepared statement is still current: its last sequence
/// number and what is installed in the env now.
pub fn target_view(t: &dyn Transport, r: &Request) -> Result<(u64, Option<String>)> {
    let status = t.call(r.host, "status", &mut std::io::empty())?;
    let detail = status.get("detail").ok_or_else(|| anyhow!("{} gave no status", r.host))?;
    let last = detail["last_seq"].as_u64().ok_or_else(|| anyhow!("{} gave no sequence number", r.host))?;
    Ok((last, detail["envs"][r.env]["current_hash"].as_str().map(str::to_string)))
}

/// A machine's lock state for one env, from its own status.
#[derive(Debug, Clone, serde::Serialize)]
pub struct LockView {
    pub last_seq: u64,
    /// (lock's sequence number, reason, end time or none) while a lock holds.
    pub locked: Option<(u64, String, Option<u64>)>,
    pub frozen: bool,
    pub gated: bool,
}

pub fn lock_view(t: &dyn Transport, host: &str, env: &str) -> Result<LockView> {
    let status = t.call(host, "status", &mut std::io::empty())?;
    let detail = status.get("detail").ok_or_else(|| anyhow!("{host} gave no status"))?;
    let e = &detail["envs"][env];
    if e.is_null() {
        bail!("{host} does not know env {env}");
    }
    let locked = e["locked"]
        .as_object()
        .map(|l| (l.get("seq").and_then(Value::as_u64).unwrap_or(0), l.get("reason").and_then(Value::as_str).unwrap_or("").to_string(), l.get("until").and_then(Value::as_u64)));
    Ok(LockView {
        last_seq: detail["last_seq"].as_u64().ok_or_else(|| anyhow!("{host} gave no sequence number"))?,
        locked,
        frozen: e["frozen"].as_bool().unwrap_or(false),
        gated: e["gated"].as_bool().unwrap_or(true),
    })
}

/// A lock statement for `env` on `host`, from the machine's own state: no deploys until
/// `until`. Its signing window is 10 minutes.
pub fn prepare_lock(t: &dyn Transport, host: &str, env: &str, reason: &str, until: u64) -> Result<(String, LockView)> {
    let v = lock_view(t, host, env)?;
    let now = now_s();
    let text = Statement::Lock(gshank_statement::Lock {
        target_seq: v.last_seq.checked_add(1).ok_or_else(|| anyhow!("impossible sequence number"))?,
        env: env.into(),
        host: host.into(),
        reason: reason.into(),
        until,
        not_before: now.saturating_sub(60),
        not_after: now + 600,
        nonce: nonce()?,
    })
    .to_text();
    Statement::parse(&text).map_err(|e| anyhow!("{e}"))?;
    Ok((text, v))
}

/// An unlock statement naming the lock in place now, which must be the one the approver was shown.
pub fn prepare_unlock(t: &dyn Transport, host: &str, env: &str, shown: Option<u64>) -> Result<String> {
    let v = lock_view(t, host, env)?;
    let (lock_seq, _, _) = v.locked.ok_or_else(|| anyhow!("{env} on {host} isn't locked any more; reload the page"))?;
    if shown.is_some_and(|s| s != lock_seq) {
        bail!("the lock on {host} changed since this page loaded (it is now lock {lock_seq}); reload the page");
    }
    let now = now_s();
    let text = Statement::Unlock(gshank_statement::Unlock {
        target_seq: v.last_seq.checked_add(1).ok_or_else(|| anyhow!("impossible sequence number"))?,
        env: env.into(),
        host: host.into(),
        lock_seq,
        not_before: now.saturating_sub(60),
        not_after: now + 600,
        nonce: nonce()?,
    })
    .to_text();
    Statement::parse(&text).map_err(|e| anyhow!("{e}"))?;
    Ok(text)
}

/// Send a signed lock or unlock (`command` is "lock" or "unlock") and return the machine's
/// report: (outcome, message).
pub fn send_signed(t: &dyn Transport, host: &str, command: &str, statement: &str, approval: &Value) -> Result<(String, String)> {
    let mut header = serde_json::to_vec(&serde_json::json!({ "statement": statement, "approval": approval }))?;
    header.write_all(b"\n")?;
    let r = t.call(host, command, &mut std::io::Cursor::new(header))?;
    Ok((r["outcome"].as_str().unwrap_or("unknown").to_string(), r["message"].as_str().unwrap_or("").to_string()))
}

/// Send a root step the approver approved (docs/root-step.md), with its commit's bundle, to the
/// host's receiver: it checks it and keeps it for `gshank-apply-root run <n>`. Returns the
/// receiver's (outcome, message); `unknown` once the bytes may have reached it.
pub fn deliver_root_step(t: &dyn Transport, host: &str, statement: &str, approval: &Value, bundle: &[u8]) -> (String, String) {
    let mut header = match serde_json::to_vec(&serde_json::json!({ "statement": statement, "approval": approval, "artifact_bytes": bundle.len() })) {
        Ok(h) => h,
        Err(e) => return ("not_sent".into(), e.to_string()),
    };
    header.push(b'\n');
    let mut input = std::io::Cursor::new(header).chain(bundle);
    match t.call(host, "root-step", &mut input) {
        Ok(r) => (r["outcome"].as_str().unwrap_or("unknown").to_string(), r["message"].as_str().unwrap_or("").to_string()),
        Err(e) => ("unknown".into(), format!("{e:#}; the host may have it: run gshank-apply-root there to see")),
    }
}

/// Send a statement the approver approved, with their passkey's assertion, exactly as signed.
pub fn deliver_approved(t: &dyn Transport, store: &Path, r: &Request, statement: &str, approval: &Value) -> Delivered {
    let mut sent = false;
    let res = (|| -> Result<Delivered> {
        let (file, size) = open_artifact(store, r.artifact)?;
        let mut header = serde_json::to_vec(&serde_json::json!({ "statement": statement, "approval": approval, "artifact_bytes": size }))?;
        header.write_all(b"\n")?;
        let mut input = std::io::Cursor::new(header).chain(file);
        sent = true;
        let verdict = t.call(r.host, "deploy", &mut input)?;
        Ok(Delivered {
            statement: Some(statement.to_string()),
            outcome: verdict["outcome"].as_str().unwrap_or("unknown").to_string(),
            message: verdict["message"].as_str().unwrap_or("").to_string(),
            detail: verdict.get("detail").filter(|d| d.is_object()).cloned(),
        })
    })();
    match res {
        Ok(d) => d,
        Err(e) if sent => Delivered { statement: None, outcome: "unknown".into(), message: format!("{e:#}; the target may have acted: check its status"), detail: None },
        Err(e) => Delivered { statement: None, outcome: "not_sent".into(), message: format!("{e:#}"), detail: None },
    }
}

fn try_deliver(t: &dyn Transport, store: &Path, r: &Request, sent: &mut bool, statement_sent: impl FnOnce(&str)) -> Result<Delivered> {
    let (file, size) = open_artifact(store, r.artifact)?;
    let status = t.call(r.host, "status", &mut std::io::empty())?;
    let detail = status.get("detail").ok_or_else(|| anyhow!("{} gave no status: {}", r.host, status["message"]))?;
    let env = &detail["envs"][r.env];
    if env.is_null() {
        bail!("{} does not know env {}", r.host, r.env);
    }
    if env["gated"].as_bool() != Some(false) {
        bail!("{} says env {} is gated, so it needs passkey approval", r.host, r.env);
    }
    if env["app"].as_str() != Some(r.app) {
        bail!("{} says env {} runs {}, not {}", r.host, r.env, env["app"], r.app);
    }
    let last_seq = detail["last_seq"].as_u64().ok_or_else(|| anyhow!("{} gave no sequence number", r.host))?;
    let target_seq = last_seq.checked_add(1).ok_or_else(|| anyhow!("{} reports an impossible sequence number", r.host))?;
    // The clock is read now, after any wait in the queue, so the window is all still ahead.
    let now = now_s();
    let statement = Statement::Deploy(Deploy {
        target_seq,
        deployment: r.id as u64,
        project: r.project.into(),
        env: r.env.into(),
        host: r.host.into(),
        app: r.app.into(),
        release: r.release.into(),
        commit: r.commit.into(),
        artifact: r.artifact.into(),
        from: env["current_hash"].as_str().map(str::to_string),
        not_before: now.saturating_sub(60), // a little slack for clock skew
        not_after: now + 1800,
        hotfix: r.hotfix,
        nonce: nonce()?,
    })
    .to_text();
    // Re-parse: the server must never send what the target's parser would refuse.
    Statement::parse(&statement).map_err(|e| anyhow!("built a bad statement: {e}"))?;
    statement_sent(&statement);

    let mut header = serde_json::to_vec(&serde_json::json!({ "statement": statement, "artifact_bytes": size }))?;
    header.write_all(b"\n")?;
    let mut input = std::io::Cursor::new(header).chain(file);
    *sent = true;
    let verdict = t.call(r.host, "deploy", &mut input)?;
    Ok(Delivered {
        statement: Some(statement),
        outcome: verdict["outcome"].as_str().unwrap_or("unknown").to_string(),
        message: verdict["message"].as_str().unwrap_or("").to_string(),
        detail: verdict.get("detail").filter(|d| d.is_object()).cloned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    /// A target that answers status, then takes the whole deploy input and drops the line.
    struct DropsAfterSending;

    impl Transport for DropsAfterSending {
        fn call(&self, _: &str, command: &str, input: &mut dyn Read) -> Result<Value> {
            if command == "status" {
                return Ok(serde_json::json!({"detail": {"last_seq": 4, "envs": {"e": {"gated": false, "app": "a", "current_hash": null}}}}));
            }
            std::io::copy(input, &mut std::io::sink())?;
            bail!("connection reset")
        }
    }

    #[test]
    fn a_failure_after_sending_is_unknown_not_not_sent() {
        let d = tempfile::tempdir().unwrap();
        let bytes = b"artifact";
        let fp = format!("blake3:{}", blake3::hash(bytes).to_hex());
        std::fs::write(d.path().join(format!("{}.tar.zst", fp.trim_start_matches("blake3:"))), bytes).unwrap();
        let r = Request { id: 1, project: "p", env: "e", host: "h", app: "a", release: "v1", commit: &"a".repeat(40), artifact: &fp, hotfix: false };
        let mut seen = None;
        let out = deliver(&DropsAfterSending, d.path(), &r, |s| seen = Some(s.to_string()));
        assert_eq!(out.outcome, "unknown", "{out:?}");
        assert!(seen.unwrap().contains("target_seq=5\n"));

        // Before anything is sent (a missing artifact), it really is not sent.
        let r = Request { artifact: &format!("blake3:{}", "0".repeat(64)), ..r };
        assert_eq!(deliver(&DropsAfterSending, d.path(), &r, |_| {}).outcome, "not_sent");
    }

    /// A target that answers `status` with a fixed report and, for anything else, keeps the
    /// whole input (the header line plus whatever follows it) and answers with a fixed report.
    #[derive(Default)]
    struct Scripted {
        status: Value,
        report: Value,
        captured: std::sync::Mutex<Vec<u8>>,
    }

    impl Transport for Scripted {
        fn call(&self, _: &str, command: &str, input: &mut dyn Read) -> Result<Value> {
            if command == "status" {
                return Ok(self.status.clone());
            }
            std::io::copy(input, &mut *self.captured.lock().unwrap())?;
            Ok(self.report.clone())
        }
    }

    const COMMIT: &str = "a91e3c24e3257fb6677e111ac1c179b028581415";
    const FROM: &str = "blake3:77d0f9c4987336991c60f3fbab3f311bd0c053906831d7fa9268a127e0448604";
    const SIGNED: &str = "greenshank-deploy/1\ntarget_seq=5\ndeployment=1\nproject=p\nenv=e\nhost=h\napp=a\nrelease=v1\ncommit=a91e3c24e3257fb6677e111ac1c179b028581415\nartifact=blake3:9f2c41d70b88e81abcf815325242c586636d56a7d60a45e2490f2ce83279a3de\nfrom=none\nnot_before=2026-10-21T00:00:00Z\nnot_after=2026-10-21T00:30:00Z\nlock_override=none\nnonce=0123456789abcdef0123456789abcdef\n";

    /// One artifact in a store, plus the request that would deploy it.
    struct Store {
        dir: tempfile::TempDir,
        artifact: String,
    }

    impl Store {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let bytes = b"artifact";
            let hex = blake3::hash(bytes).to_hex().to_string();
            std::fs::write(dir.path().join(format!("{hex}.tar.zst")), bytes).unwrap();
            Self { dir, artifact: format!("blake3:{hex}") }
        }
        fn request(&self, hotfix: bool) -> Request<'_> {
            Request { id: 1, project: "p", env: "e", host: "h", app: "a", release: "v1", commit: COMMIT, artifact: &self.artifact, hotfix }
        }
        fn open_status(&self, gated: bool, app: &str, current_hash: Option<&str>) -> Value {
            serde_json::json!({ "detail": { "last_seq": 4, "envs": { "e": { "gated": gated, "app": app, "current_hash": current_hash } } } })
        }
    }

    /// The value of `key=…` in a statement, as unix seconds when it is a time line.
    fn secs(s: &str, key: &str) -> u64 {
        let l = s.lines().find(|l| l.starts_with(key)).unwrap();
        gshank_statement::parse_time(&l[key.len() + 1..]).unwrap()
    }

    /// Split captured input at its first newline: (the header JSON, the bytes after it).
    fn split_header(inb: &[u8]) -> (Value, &[u8]) {
        let nl = inb.iter().position(|&b| b == b'\n').unwrap();
        (serde_json::from_slice(&inb[..nl]).unwrap(), &inb[nl + 1..])
    }

    #[test]
    fn the_statement_and_header_line_say_what_the_target_will_do() {
        let store = Store::new();
        let t = Scripted {
            status: store.open_status(false, "a", None),
            report: serde_json::json!({ "outcome": "accepted", "message": "ok", "detail": { "seq": 5 } }),
            ..Default::default()
        };
        let r = store.request(false);
        let now0 = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let mut seen = String::new();
        let out = deliver(&t, store.dir.path(), &r, |s| seen = s.to_string());
        assert_eq!(out.outcome, "accepted");
        assert_eq!(out.detail, Some(serde_json::json!({ "seq": 5 })));
        let s = out.statement.unwrap();
        assert_eq!(s, seen, "statement_sent sees the very text that is sent");
        assert_eq!(s.lines().next().unwrap(), "greenshank-deploy/1");
        let commit_line = format!("commit={COMMIT}");
        let artifact_line = format!("artifact={}", store.artifact);
        for line in
            ["target_seq=5", "deployment=1", "project=p", "env=e", "host=h", "app=a", "release=v1", commit_line.as_str(), artifact_line.as_str(), "from=none", "lock_override=none"]
        {
            assert!(s.contains(&format!("{line}\n")), "missing {line} in:\n{s}");
        }
        // A 30-minute window from now, backdated a minute for clock skew: not_after is
        // 30 minutes ahead, not_before a minute behind.
        let (nb, na) = (secs(&s, "not_before"), secs(&s, "not_after"));
        assert!((now0.saturating_sub(60)..=now0 + 2).contains(&nb), "not_before {nb}, now {now0}");
        assert!((now0 + 1800 - 2..=now0 + 1800 + 2).contains(&na), "not_after {na}, now {now0}");
        Statement::parse(&s).unwrap();

        // The header line is JSON: the statement and the artifact's size; the bytes after
        // it are the artifact itself.
        let captured = t.captured.lock().unwrap();
        let (header, body) = split_header(&captured);
        assert_eq!(header, serde_json::json!({ "statement": s, "artifact_bytes": 8 }));
        assert_eq!(body, b"artifact");
    }

    #[test]
    fn the_from_line_names_the_installed_release_and_hotfix_says_so() {
        let store = Store::new();
        let t = Scripted { status: store.open_status(false, "a", Some(FROM)), report: serde_json::json!({ "outcome": "accepted" }), ..Default::default() };
        let out = deliver(&t, store.dir.path(), &store.request(true), |_| {});
        let s = out.statement.unwrap();
        assert!(s.contains(&format!("from={FROM}\n")), "\n{s}");
        assert!(s.contains("lock_override=hotfix\n"), "\n{s}");
        Statement::parse(&s).unwrap();
    }

    #[test]
    fn every_refusal_before_sending_is_not_sent() {
        let store = Store::new();
        let r = store.request(false);
        let cases: [(Value, &str); 5] = [
            (serde_json::json!({ "message": "down" }), "gave no status"),
            (serde_json::json!({ "detail": { "last_seq": 4, "envs": {} } }), "does not know env"),
            (store.open_status(true, "a", None), "gated"),
            (store.open_status(false, "b", None), "not a"),
            (serde_json::json!({ "detail": { "envs": { "e": { "gated": false, "app": "a" } } } }), "no sequence number"),
        ];
        for (status, why) in cases {
            let t = Scripted { status, ..Default::default() };
            let out = deliver(&t, store.dir.path(), &r, |_| {});
            assert_eq!(out.outcome, "not_sent", "{why}");
            assert!(out.message.contains(why), "{why}: {out:?}");
            assert!(out.statement.is_none(), "{why}");
            assert!(t.captured.lock().unwrap().is_empty(), "{why}: nothing may be sent");
        }
    }

    #[test]
    fn a_stored_artifact_with_the_wrong_bytes_is_not_sent() {
        let d = tempfile::tempdir().unwrap();
        let other = blake3::hash(b"not the artifact").to_hex().to_string();
        std::fs::write(d.path().join(format!("{other}.tar.zst")), b"artifact").unwrap();
        let r = Request { id: 1, project: "p", env: "e", host: "h", app: "a", release: "v1", commit: COMMIT, artifact: &format!("blake3:{other}"), hotfix: false };
        let t = Scripted { status: Store::new().open_status(false, "a", None), ..Default::default() };
        let out = deliver(&t, d.path(), &r, |_| {});
        assert_eq!(out.outcome, "not_sent");
        assert!(out.message.contains("does not match its fingerprint"), "{out:?}");
    }

    #[test]
    fn prepare_gated_builds_the_statement_alice_will_sign() {
        let store = Store::new();
        let t = Scripted { status: store.open_status(true, "a", Some(FROM)), ..Default::default() };
        let s = prepare_gated(&t, store.dir.path(), &store.request(false)).unwrap();
        assert_eq!(s.lines().next().unwrap(), "greenshank-deploy/1");
        assert!(s.contains("target_seq=5\n"), "\n{s}");
        assert!(s.contains(&format!("from={FROM}\n")), "\n{s}");
        // A 50-minute window from now, backdated a minute for skew.
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let (nb, na) = (secs(&s, "not_before"), secs(&s, "not_after"));
        assert!((now.saturating_sub(62)..=now.saturating_sub(58)).contains(&nb), "not_before {nb}, now {now}");
        assert!((now + 2998..=now + 3002).contains(&na), "not_after {na}, now {now}");
        Statement::parse(&s).unwrap();
    }

    #[test]
    fn prepare_gated_refuses_envs_that_are_not_its_business() {
        let store = Store::new();
        let r = store.request(false);
        let cases: [(Value, &str); 4] = [
            (serde_json::json!({ "detail": { "last_seq": 4, "envs": {} } }), "does not know env"),
            (store.open_status(false, "a", None), "not gated"),
            (store.open_status(true, "b", None), "not a"),
            (serde_json::json!({ "detail": { "envs": { "e": { "gated": true, "app": "a" } } } }), "no sequence number"),
        ];
        for (status, why) in cases {
            let t = Scripted { status, ..Default::default() };
            let e = prepare_gated(&t, store.dir.path(), &r).unwrap_err().to_string();
            assert!(e.contains(why), "{why}: {e}");
        }
        // A missing artifact is refused before the target is even asked.
        let empty = tempfile::tempdir().unwrap();
        let t = Scripted { status: store.open_status(true, "a", None), ..Default::default() };
        assert!(prepare_gated(&t, empty.path(), &r).is_err());
    }

    #[test]
    fn deliver_approved_sends_the_signed_statement_and_the_artifact() {
        let store = Store::new();
        let t = Scripted { report: serde_json::json!({ "outcome": "accepted", "message": "ok", "detail": { "seq": 5, "max_apply_secs": 900 } }), ..Default::default() };
        let approval = serde_json::json!({ "signature": "sig", "user": "alice" });
        let out = deliver_approved(&t, store.dir.path(), &store.request(false), SIGNED, &approval);
        assert_eq!(out.outcome, "accepted");
        assert_eq!(out.statement.as_deref(), Some(SIGNED));
        assert_eq!(out.detail, Some(serde_json::json!({ "seq": 5, "max_apply_secs": 900 })));
        let captured = t.captured.lock().unwrap();
        let (header, body) = split_header(&captured);
        assert_eq!(header, serde_json::json!({ "statement": SIGNED, "approval": approval, "artifact_bytes": 8 }));
        assert_eq!(body, b"artifact");
    }

    #[test]
    fn deliver_approved_reports_not_sent_or_unknown() {
        let store = Store::new();
        let missing = Request { artifact: &format!("blake3:{}", "0".repeat(64)), ..store.request(false) };
        let approval = serde_json::json!(null);
        assert_eq!(deliver_approved(&Scripted::default(), store.dir.path(), &missing, SIGNED, &approval).outcome, "not_sent");
        // After the statement has reached the target, a drop says nothing: unknown.
        let out = deliver_approved(&DropsAfterSending, store.dir.path(), &store.request(false), SIGNED, &approval);
        assert_eq!(out.outcome, "unknown");
        assert!(out.message.contains("the target may have acted"), "{out:?}");
    }

    #[test]
    fn each_hostile_status_reply_is_refused_with_its_message() {
        let store = Store::new();
        let r = store.request(false);
        let max = u64::MAX;
        let cases: [(Value, &str); 7] = [
            (serde_json::json!({ "detail": "nope" }), "does not know env"),
            (serde_json::json!({ "detail": null }), "does not know env"),
            (serde_json::json!({ "detail": { "last_seq": "4", "envs": { "e": { "gated": false, "app": "a" } } } }), "no sequence number"),
            (serde_json::json!({ "detail": { "last_seq": max, "envs": { "e": { "gated": false, "app": "a" } } } }), "impossible sequence number"),
            (serde_json::json!({ "detail": { "last_seq": 4, "envs": { "e": { "gated": "yes", "app": "a" } } } }), "gated"),
            (serde_json::json!({ "detail": { "last_seq": 4, "envs": { "e": { "gated": false } } } }), "not a"),
            (serde_json::json!({ "detail": { "last_seq": 4, "envs": {} } }), "does not know env"),
        ];
        for (status, why) in &cases {
            let t = Scripted { status: status.clone(), ..Default::default() };
            let out = deliver(&t, store.dir.path(), &r, |_| {});
            assert_eq!(out.outcome, "not_sent", "{why}");
            assert!(out.message.contains(why), "{why}: {out:?}");
            assert!(t.captured.lock().unwrap().is_empty(), "{why}: nothing may be sent");
        }
        // A current_hash of the wrong type is not a refusal: it just means from=none.
        let t = Scripted {
            status: serde_json::json!({ "detail": { "last_seq": 4, "envs": { "e": { "gated": false, "app": "a", "current_hash": 7 } } } }),
            report: serde_json::json!({ "outcome": "accepted" }),
            ..Default::default()
        };
        let out = deliver(&t, store.dir.path(), &r, |_| {});
        assert_eq!(out.outcome, "accepted");
        assert!(out.statement.as_deref().unwrap().contains("from=none\n"));
        // prepare_gated: the same hostile replies, its own messages.
        let cases: [(Value, &str); 3] = [
            (serde_json::json!({ "detail": { "last_seq": 4, "envs": { "e": { "gated": "yes", "app": "a" } } } }), "not gated"),
            (serde_json::json!({ "detail": { "last_seq": "4", "envs": { "e": { "gated": true, "app": "a" } } } }), "no sequence number"),
            (serde_json::json!({ "detail": { "last_seq": 4, "envs": { "e": { "gated": true } } } }), "not a"),
        ];
        for (status, why) in &cases {
            let t = Scripted { status: status.clone(), ..Default::default() };
            let e = prepare_gated(&t, store.dir.path(), &r).unwrap_err().to_string();
            assert!(e.contains(why), "{why}: {e}");
        }
    }

    #[test]
    fn a_verdict_or_lock_reply_it_cannot_read_degrades_to_said_values() {
        let store = Store::new();
        // The deploy verdict: a missing or wrong-typed field falls back, never crashes.
        for (report, want_outcome, want_message, want_detail) in [
            (Value::Null, "unknown", "", false),
            (serde_json::json!({ "outcome": 5, "message": "x" }), "unknown", "x", false),
            (serde_json::json!({ "outcome": "accepted", "message": 7 }), "accepted", "", false),
            (serde_json::json!({ "outcome": "accepted", "message": "ok", "detail": [1] }), "accepted", "ok", false),
            (serde_json::json!({ "outcome": "accepted", "message": "ok", "detail": { "seq": 5 } }), "accepted", "ok", true),
        ] {
            let t = Scripted { status: store.open_status(false, "a", None), report: report.clone(), ..Default::default() };
            let out = deliver(&t, store.dir.path(), &store.request(false), |_| {});
            assert_eq!(out.outcome, want_outcome, "{report}");
            assert_eq!(out.message, want_message, "{report}");
            assert_eq!(out.detail.is_some(), want_detail, "{report}");
        }
        // The lock view: a locked that is not an object is no lock; a wrong-typed frozen
        // falls back to false and a wrong-typed gated to true (the safe default).
        let status = serde_json::json!({ "detail": { "last_seq": 2, "envs": { "e": { "locked": "x", "frozen": "yes", "gated": 0 } } } });
        let v = lock_view(&Scripted { status, ..Default::default() }, "h", "e").unwrap();
        assert_eq!(v.last_seq, 2);
        assert_eq!(v.locked, None);
        assert!(!v.frozen, "a wrong-typed frozen falls back to false");
        assert!(v.gated, "a wrong-typed gated falls back to true");
        // prepare_unlock then says the env is not locked...
        let status = serde_json::json!({ "detail": { "last_seq": 2, "envs": { "e": { "locked": "x" } } } });
        let e = prepare_unlock(&Scripted { status, ..Default::default() }, "h", "e", None).unwrap_err().to_string();
        assert!(e.contains("isn't locked any more"), "{e}");
        // ...and a lock without a readable seq reads as seq 0 with an empty reason, not an error.
        let status = serde_json::json!({ "detail": { "last_seq": 2, "envs": { "e": { "locked": { "seq": "3", "reason": 9 } } } } });
        let v = lock_view(&Scripted { status, ..Default::default() }, "h", "e").unwrap();
        assert_eq!(v.locked, Some((0, String::new(), None)));
        // An unknown env is an error for lock_view...
        let status = serde_json::json!({ "detail": { "last_seq": 2, "envs": {} } });
        let e = lock_view(&Scripted { status: status.clone(), ..Default::default() }, "h", "e").unwrap_err().to_string();
        assert!(e.contains("does not know env e"), "{e}");
        // ...but not for target_view, which just has no current hash to report.
        let r = store.request(false);
        assert_eq!(target_view(&Scripted { status: status.clone(), ..Default::default() }, &r).unwrap(), (2, None));
        let status = serde_json::json!({ "message": "down" });
        assert!(target_view(&Scripted { status, ..Default::default() }, &r).unwrap_err().to_string().contains("gave no status"));
        let status = serde_json::json!({ "detail": { "envs": {} } });
        assert!(target_view(&Scripted { status, ..Default::default() }, &r).unwrap_err().to_string().contains("no sequence number"));
    }

    #[test]
    fn a_lock_statement_is_built_from_the_machines_own_state() {
        let status =
            serde_json::json!({ "detail": { "last_seq": 2, "envs": { "e": { "locked": { "seq": 3, "reason": "clean run", "until": 1_791_584_130 }, "frozen": false } } } });
        let t = Scripted { status, ..Default::default() };
        let (s, v) = prepare_lock(&t, "h", "e", "clean-run period", 1_791_584_130).unwrap();
        assert_eq!(s.lines().next().unwrap(), "greenshank-lock/1");
        assert!(s.contains("target_seq=3\n"), "the statement follows the sequence, not the lock: \n{s}");
        assert!(s.contains("env=e\nhost=h\n"), "\n{s}");
        assert!(s.contains("reason=clean-run period\n"), "\n{s}");
        // A ten-minute window from now, backdated a minute for skew.
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let (nb, na) = (secs(&s, "not_before"), secs(&s, "not_after"));
        assert!((now.saturating_sub(62)..=now.saturating_sub(58)).contains(&nb), "not_before {nb}, now {now}");
        assert!((now + 598..=now + 602).contains(&na), "not_after {na}, now {now}");
        Statement::parse(&s).unwrap();
        assert_eq!(v.last_seq, 2);
        assert_eq!(v.locked, Some((3, "clean run".into(), Some(1_791_584_130))));
        assert!(!v.frozen && v.gated, "an absent gated flag means gated");
    }

    #[test]
    fn an_unlock_names_the_lock_in_place_and_refuses_stale_pages() {
        let status = serde_json::json!({ "detail": { "last_seq": 2, "envs": { "e": { "locked": { "seq": 3, "reason": "clean run" } } } } });
        let t = Scripted { status, ..Default::default() };
        let s = prepare_unlock(&t, "h", "e", Some(3)).unwrap();
        assert_eq!(s.lines().next().unwrap(), "greenshank-unlock/1");
        assert!(s.contains("lock_seq=3\n"), "\n{s}");
        assert!(s.contains("target_seq=3\n"), "\n{s}");
        let e = prepare_unlock(&t, "h", "e", Some(2)).unwrap_err().to_string();
        assert!(e.contains("changed since this page loaded"), "{e}");
        let t2 = Scripted { status: serde_json::json!({ "detail": { "last_seq": 2, "envs": { "e": {} } } }), ..Default::default() };
        assert!(prepare_unlock(&t2, "h", "e", None).unwrap_err().to_string().contains("isn't locked any more"));
    }

    #[test]
    fn send_signed_sends_only_the_statement_and_the_approval() {
        let t = Scripted { report: serde_json::json!({ "outcome": "accepted", "message": "locked" }), ..Default::default() };
        let approval = serde_json::json!({ "user": "alice" });
        assert_eq!(send_signed(&t, "h", "lock", SIGNED, &approval).unwrap(), ("accepted".into(), "locked".into()));
        let captured = t.captured.lock().unwrap();
        let (header, body) = split_header(&captured);
        assert_eq!(header, serde_json::json!({ "statement": SIGNED, "approval": approval }));
        assert!(body.is_empty(), "a lock carries no artifact");
        // A report with no usable fields is (unknown, empty), not a crash.
        let t2 = Scripted { report: Value::Null, ..Default::default() };
        assert_eq!(send_signed(&t2, "h", "unlock", SIGNED, &Value::Null).unwrap(), ("unknown".into(), String::new()));
    }
}
