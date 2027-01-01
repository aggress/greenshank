//! `gshank-server demo [--port N]`: the real web UI on example data, for a one-minute try.
//!
//! It makes a fresh temp folder, seeds a store in it (three example projects, builds that
//! passed, failed and are still running, deploys that are live, waiting for approval,
//! refused and rolled back, on two example machines), and serves the web pages on
//! `http://127.0.0.1:<port>` only. The folder is removed on exit.
//!
//! What keeps it harmless:
//! - It listens on 127.0.0.1 alone, and answers only requests addressed to
//!   `127.0.0.1:<port>` or `localhost:<port>` (so another site can't reach it by renaming itself).
//! - Every change (any method but GET and HEAD) is refused before it reaches a page.
//! - The machines are canned answers in this process: nothing is sent anywhere, no ssh.
//! - The workers are idle: no build starts and no deploy is sent.
//! - The approval page shows Approve switched off, and says why.
//!
//! The seed is fixed: names, releases, logs and diffs are the same on every run, and only
//! the times move (each is so long before the start).

use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, bail};
use axum::extract::{Request, State};
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use rusqlite::Connection;
use serde_json::{Value, json};

use crate::api::AppState;
use crate::build::{Built, Changes, TestSettings};
use crate::buildhost::BuildHost;
use crate::config::WebConfig;
use crate::db;
use crate::deploy::Transport;

/// The port when none is given.
pub const DEFAULT_PORT: u16 = 8090;
/// The approver the demo signs everyone in as.
pub const APPROVER: &str = "alice";
/// The coding agent's account, which asks for every build and deploy.
const AGENT: &str = "dev-agent";

const USAGE: &str = "usage: gshank-server demo [--port N]\n  Serves the web UI on example data at http://127.0.0.1:N (default 8090), on this computer only.";

/// `demo`'s arguments: only `--port N` (0 picks a free port).
pub fn parse_args(args: &[String]) -> Result<u16> {
    let mut port = DEFAULT_PORT;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--port" => {
                let v = it.next().with_context(|| format!("--port needs a number\n{USAGE}"))?;
                port = v.parse().with_context(|| format!("--port takes a number from 0 to 65535, not {v:?}"))?;
            }
            "-h" | "--help" => bail!("{USAGE}"),
            _ => bail!("unknown argument {a:?}: the demo listens on 127.0.0.1 only, and takes only --port\n{USAGE}"),
        }
    }
    Ok(port)
}

/// The ids the seed made, for the printed hints and for tests.
#[derive(Debug, Clone)]
pub struct Seeded {
    /// web 2.4.1 to web-prod, waiting for approval (the one to look at first).
    pub waiting: i64,
    /// api 1.9.1 to api-prod, waiting too: a root change, a migration and dependency updates.
    pub waiting_api: i64,
    /// docs 0.13.0 to docs-prod: refused by the machine.
    pub refused: i64,
    /// api 1.9.0 to api-prod: failed its health check and rolled back.
    pub rolled_back: i64,
    /// A live deploy: web 2.4.0 on web-prod.
    pub deployed: i64,
    /// The build that passed, failed and is still running.
    pub build_ok: i64,
    pub build_failed: i64,
    pub build_running: i64,
}

impl Seeded {
    /// Every page the demo has, each answering 200.
    pub fn pages(&self) -> Vec<String> {
        let mut p: Vec<String> = ["/", "/deploys", "/deploys?project=api", "/builds", "/builds?project=docs", "/locks", "/passkeys"].iter().map(|s| s.to_string()).collect();
        for b in [self.build_ok, self.build_failed, self.build_running] {
            p.push(format!("/b/{b}"));
        }
        for d in [self.waiting, self.waiting_api, self.refused, self.rolled_back, self.deployed] {
            p.push(format!("/d/{d}"));
        }
        p
    }
}

/// A running demo: its address, its folder and what it seeded. Stop it with [`Demo::stop`];
/// dropping it also removes the folder.
pub struct Demo {
    pub addr: SocketAddr,
    pub seeded: Seeded,
    stop: tokio::sync::watch::Sender<bool>,
    task: tokio::task::JoinHandle<std::io::Result<()>>,
    // Last, so it goes after the server.
    dir: tempfile::TempDir,
}

impl Demo {
    /// The temp folder everything is written to.
    pub fn dir(&self) -> &Path {
        self.dir.path()
    }

    /// Stop serving, wait for the server to end, and remove the folder.
    pub async fn stop(self) -> Result<()> {
        let _ = self.stop.send(true);
        self.task.await??;
        self.dir.close().context("removing the demo's folder")
    }
}

/// Seed a store in a new temp folder under `parent` (the system's temp folder if `None`) and
/// serve it on 127.0.0.1:`port`.
pub async fn start(parent: Option<&Path>, port: u16) -> Result<Demo> {
    let mut b = tempfile::Builder::new();
    b.prefix("gshank-demo-");
    let dir = match parent {
        Some(p) => b.tempdir_in(p),
        None => b.tempdir(),
    }
    .context("making the demo's temp folder")?;
    // Loopback only, whatever the caller passed: there is no way to ask for another address.
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await.with_context(|| format!("listening on 127.0.0.1:{port} (try another --port)"))?;
    let addr = listener.local_addr()?;
    if !addr.ip().is_loopback() {
        bail!("refusing to serve the demo on {addr}: loopback only");
    }
    let (conn, seeded, machines) = seed(dir.path(), gshank_core::time::now_ms())?;
    let artifacts = dir.path().join("artifacts");
    let cfg = WebConfig {
        socket: dir.path().join("web.sock"),
        socket_group: None,
        origin: format!("http://127.0.0.1:{}", addr.port()),
        approver: APPROVER.into(),
        house_apps: None,
        theme_dir: None,
        house_kit: None,
        theme_names: Default::default(),
        every_session_projects: vec![],
    };
    let state = AppState {
        db: Arc::new(Mutex::new(conn)),
        users: Arc::new(HashMap::new()),
        roles: Arc::new(BTreeMap::new()),
        root_grants: Arc::new(BTreeMap::new()),
        build_reads: Arc::new(None),
        artifacts: Arc::new(artifacts),
        workers: crate::worker::Workers::idle(),
        transport: Arc::new(Machines(machines)),
        host: Some(Arc::new(DemoHost)),
        web: Some(cfg.clone()),
        first_key_code: Arc::new(Mutex::new(None)),
        mesh: None,
        downloads: crate::download::Slots::default(),
    };
    let hosts = Arc::new(vec![format!("127.0.0.1:{}", addr.port()), format!("localhost:{}", addr.port())]);
    let app = crate::web::demo_router(state, cfg)?.layer(middleware::from_fn_with_state(hosts, demo_guard));
    let (stop, mut rx) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = rx.wait_for(|v| *v).await;
            })
            .await
    });
    Ok(Demo { addr, seeded, stop, task, dir })
}

/// In front of every page: the right Host, reads only, and the demo's approver signed in.
async fn demo_guard(State(hosts): State<Arc<Vec<String>>>, mut req: Request, next: Next) -> Response {
    let host = req.headers().get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("");
    if !hosts.iter().any(|h| h == host) {
        return (StatusCode::MISDIRECTED_REQUEST, format!("The demo answers only at http://{}/.", hosts[0])).into_response();
    }
    if req.method() != Method::GET && req.method() != Method::HEAD {
        return (StatusCode::FORBIDDEN, [(header::CONTENT_TYPE, "text/plain; charset=utf-8")], "This is a demo: nothing can be changed here.").into_response();
    }
    // The sign-in in front of a real server sets exactly one user; here it is always the approver.
    let h = req.headers_mut();
    h.remove("remote-user");
    h.insert("remote-user", HeaderValue::from_static(APPROVER));
    next.run(req).await
}

/// `gshank-server demo [--port N]`: start, print the address, and serve until Ctrl-C or SIGTERM.
pub async fn run(args: &[String]) -> Result<()> {
    let port = parse_args(args)?;
    let demo = start(None, port).await?;
    let url = format!("http://127.0.0.1:{}", demo.addr.port());
    let s = &demo.seeded;
    println!("Greenshank demo: {url}/");
    println!("  Example data only. Nothing reaches a machine, and approving is off.");
    println!("  Try: {url}/builds, then {url}/deploys, then a deploy waiting for you at {url}/d/{}", s.waiting);
    println!("  Its files are in {} until you stop it (Ctrl-C).", demo.dir().display());
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
    demo.stop().await?;
    println!("Greenshank demo: stopped, its folder removed.");
    Ok(())
}

// --- The machines and the build host: canned answers, in this process ---------------------

/// The example machines' status reports, by host. Only "status" is answered.
struct Machines(BTreeMap<String, Value>);

impl Transport for Machines {
    fn call(&self, host: &str, command: &str, _input: &mut dyn Read) -> Result<Value> {
        match (command, self.0.get(host)) {
            ("status", Some(v)) => Ok(v.clone()),
            _ => bail!("this is a demo: nothing is sent to {host}"),
        }
    }
}

/// Builds nothing and fetches nothing; shows each project's example changes.
struct DemoHost;

impl BuildHost for DemoHost {
    fn build(&self, _: i64, _: &str, _: &str, _: &str, _: &str, _: &TestSettings, _: Option<&[crate::line::Base]>, _: &mut dyn FnMut(&str)) -> Result<Built> {
        bail!("this is a demo: it builds nothing")
    }
    fn changes(&self, _deployment: i64, project: &str, _from: Option<&str>, _to: &str) -> Result<Changes> {
        Ok(changes(project))
    }
    fn tags(&self, _: &str, _: &str, _: &str) -> Result<Vec<(String, String)>> {
        Ok(vec![])
    }
    fn ls_remote(&self, _: &str, _: &str) -> Option<Result<Option<String>>> {
        None
    }
}

/// What a release changes since the live one, as the approval page shows it.
fn changes(project: &str) -> Changes {
    let commits = |list: &[(&str, &str)]| list.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect();
    match project {
        "web" => Changes {
            commits: commits(&[
                ("4f1c2e9", "Sign-in page: keep the return link after a timeout"),
                ("b83a0d1", "Health check: ask for the sign-in page too"),
                ("19e7c55", "Bump the session cookie's lifetime to 12 hours"),
            ]),
            deploy_diff: "diff --git a/deploy/health.sh b/deploy/health.sh\n--- a/deploy/health.sh\n+++ b/deploy/health.sh\n@@ -1,3 +1,5 @@\n #!/bin/sh\n set -eu\n curl -fsS http://127.0.0.1:8080/healthz\n+# The sign-in page must answer too, not only the health route.\n+curl -fsS http://127.0.0.1:8080/sign-in >/dev/null\n".into(),
            deploy_files: vec![("deploy/health.sh".into(), 2, 0)],
            branches: Some(vec!["main".into()]),
            ..Changes::default()
        },
        "api" => Changes {
            commits: commits(&[
                ("7d3e0a2", "Orders: add the delivery note column"),
                ("c41b9f8", "Give the service 1 GB of memory, up from 512 MB"),
                ("52aa6e0", "Update serde_json and tokio"),
                ("0e9d7b3", "Fix the 503 on /healthz while the cache warms up"),
            ]),
            dependencies: vec![("serde_json".into(), "1.0.140".into(), "1.0.142".into()), ("tokio".into(), "1.47.0".into(), "1.48.1".into())],
            // Built from a branch, so its approval shows "Not on main".
            branches: Some(vec!["research/r259-momentum-delivery-notes-and-memory".into()]),
            ..Changes::default()
        },
        _ => Changes { commits: commits(&[("aa51c03", "Docs: a page on backups")]), ..Changes::default() },
    }
}

// --- The seed -----------------------------------------------------------------------------

const MIN: u64 = 60_000;
const HOUR: u64 = 60 * MIN;
const DAY: u64 = 24 * HOUR;

/// A unit file of the api service: the root file its releases ship.
fn api_unit(memory: &str) -> String {
    format!(
        "[Unit]\nDescription=Example API\nAfter=network-online.target\n\n[Service]\nUser=api\nExecStart=/opt/api/current/bin/api\nMemoryMax={memory}\nRestart=on-failure\n\n[Install]\nWantedBy=multi-user.target\n"
    )
}

/// One release's `.tar.zst` in the store, as a build makes it: the program, its deploy
/// scripts and `.gshank/release.json` (with any root files). Returns its fingerprint, sha256
/// and file list.
fn artifact(store: &Path, project: &str, release: &str, root: &[(&str, &[u8])]) -> Result<(String, String, Vec<gshank_core::FileHash>)> {
    let mut t = tar::Builder::new(Vec::new());
    let mut add = |name: &str, data: &[u8], mode: u32| -> Result<()> {
        let mut h = tar::Header::new_gnu();
        h.set_size(data.len() as u64);
        h.set_mode(mode);
        h.set_mtime(0);
        Ok(t.append_data(&mut h, name, data)?)
    };
    add(&format!("bin/{project}"), format!("#!/bin/sh\necho '{project} {release}: an example program, not a real one'\n").as_bytes(), 0o755)?;
    add("deploy/health.sh", b"#!/bin/sh\nset -eu\ncurl -fsS http://127.0.0.1:8080/healthz\n", 0o755)?;
    add("THIRD-PARTY-NOTICES.txt", b"The licences of the crates this example was built from.\n", 0o644)?;
    for (i, (_, data)) in root.iter().enumerate() {
        add(&crate::package::root_path(i), data, 0o644)?;
    }
    let list: Vec<Value> = root
        .iter()
        .map(|(dest, data)| {
            use sha2::Digest;
            json!({ "dest": dest, "sha256": sha2::Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect::<String>() })
        })
        .collect();
    add(crate::package::DECLARED, json!({ "migrations": null, "notes": [], "root": list }).to_string().as_bytes(), 0o644)?;
    let z = zstd::encode_all(t.into_inner()?.as_slice(), 3)?;
    let hex = blake3::hash(&z).to_hex().to_string();
    std::fs::write(store.join(format!("{hex}.tar.zst")), &z)?;
    let (sha, files) = crate::package::hashes(&z)?;
    Ok((format!("blake3:{hex}"), sha, files))
}

/// Seed the store in `dir`: the database, the artifacts, and each machine's status report, with
/// every time counted back from `now` (milliseconds since the epoch).
fn seed(dir: &Path, now: u64) -> Result<(Connection, Seeded, BTreeMap<String, Value>)> {
    let store = dir.join("artifacts");
    std::fs::create_dir(&store)?;
    let c = db::open(&dir.join("demo.db"))?;
    let ago = |ms: u64| now - ms;

    for p in ["web", "api", "docs"] {
        db::add_project(&c, p, &format!("git@git.example.com:team/{p}.git"), ago(30 * DAY), APPROVER)?;
    }
    let env = |name: &str, host: &str, project: &str, gated: bool| db::Env {
        name: name.into(),
        host: host.into(),
        project: project.into(),
        app: project.into(),
        gated,
        needs_same_build: None,
        needs_at_least_env: None,
        needs_at_least_build: None,
    };
    db::add_env(&c, &env("web-staging", "edge1", "web", false))?;
    db::add_env(&c, &env("web-prod", "hub1", "web", true))?;
    db::add_env(&c, &env("api-prod", "hub1", "api", true))?;
    db::add_env(&c, &env("docs-prod", "edge1", "docs", true))?;
    // web-prod takes only what web-staging already runs healthily.
    db::set_env_needs_same_build(&c, "web-prod", Some("web-staging"))?;

    // A finished build: its artifact in the store, its files and a short log.
    let unit_old = api_unit("512M");
    let unit_new = api_unit("1G");
    let built = |project: &str, commit: &str, release: &str, by: &str, at: u64, root: &[(&str, &[u8])]| -> Result<db::Build> {
        let id = db::new_build(&c, project, commit, release, by, at)?;
        db::start_build(&c, id, at + 20_000)?;
        let (art, sha, files) = artifact(&store, project, release, root)?;
        let log = build_log(project, release, at + 20_000, true);
        db::finish_build(&c, id, true, Some(&art), Some("2.39"), &log, at + 4 * MIN + 12_000)?;
        db::set_build_hashes(&c, id, Some(&sha), &files)?;
        Ok(db::builds(&c, Some(id), 1)?.remove(0))
    };
    // The second example project's made-up commit ids, on lines of their own: next to its name a
    // secret scanner reads a 40-hex string as a key.
    const C182: &str = "8b2d4e6f1a3c5e7d9b0a2c4e6f8a1b3d5c7e9f0a";
    const C190: &str = "5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b";
    const C191: &str = "7d3e0a2c41b9f852aa6e00e9d7b3f1c2a4b6d8e0";
    const C1100: &str = "2b4d6f8a0c1e3f5a7b9d1e3f5a7c9e1b3d5f7a9c";
    let api_root_old: &[(&str, &[u8])] = &[("etc/systemd/system/api.service", unit_old.as_bytes())];
    let api_root_new: &[(&str, &[u8])] = &[("etc/systemd/system/api.service", unit_new.as_bytes())];
    let web_230 = built("web", "3c9a1f04e2b7d6a85c1e0f9b4d3a2c1b0e9f8d7c", "v2.3.0", AGENT, ago(3 * DAY), &[])?;
    let api_182 = built("api", C182, "v1.8.2", AGENT, ago(2 * DAY + 3 * HOUR), api_root_old)?;
    let docs_120 = built("docs", "e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0", "v0.12.0", AGENT, ago(2 * DAY), &[])?;
    let api_190 = built("api", C190, "v1.9.0", AGENT, ago(DAY + 2 * HOUR), api_root_old)?;
    let web_240 = built("web", "9d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c", "v2.4.0", AGENT, ago(20 * HOUR), &[])?;
    let docs_130 = built("docs", "0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b", "v0.13.0", AGENT, ago(7 * HOUR), &[])?;
    // docs 0.13.1: a test failed.
    let failed = db::new_build(&c, "docs", "6f5e4d3c2b1a0f9e8d7c6b5a4f3e2d1c0b9a8f7e", "v0.13.1", AGENT, ago(5 * HOUR))?;
    db::start_build(&c, failed, ago(5 * HOUR) + 20_000)?;
    db::finish_build(&c, failed, false, None, None, &build_log("docs", "v0.13.1", ago(5 * HOUR) + 20_000, false), ago(5 * HOUR) + 3 * MIN)?;
    let api_191 = built("api", C191, "v1.9.1", AGENT, ago(3 * HOUR), api_root_new)?;
    db::set_build_release_flags(&c, api_191.id, Some("adds the orders.delivery_note column; a rollback loses the notes written since"), &[])?;
    let web_241 = built("web", "4f1c2e9b83a0d119e7c55a2b4c6d8e0f1a3b5c7d", "v2.4.1", AGENT, ago(2 * HOUR), &[])?;
    db::set_build_release_flags(&c, web_241.id, None, &["Everyone signs in again after this release: the session cookie changes.".to_string()])?;
    // api 1.10.0: still running, its log so far.
    let running = db::new_build(&c, "api", C1100, "v1.10.0", AGENT, ago(6 * MIN))?;
    db::start_build(&c, running, ago(6 * MIN) + 10_000)?;
    for line in build_log("api", "v1.10.0", ago(6 * MIN) + 10_000, true).lines().take(4) {
        db::add_build_line(&c, running, line)?;
    }

    // Deploys, oldest first: (env, build, outcome or a state, asked by, when, what the machine said).
    let deploy = |env: &str, b: &db::Build, outcome: &str, by: &str, at: u64, said: &str| -> Result<i64> {
        let gated = env != "web-staging";
        let state = if outcome == "waiting_approval" { "waiting_approval" } else { "sending" };
        let id = db::new_deployment(&c, env, b, false, state, by, at)?;
        if state != "waiting_approval" {
            if gated {
                c.execute("UPDATE deployments SET decided_by = ?2 WHERE id = ?1", rusqlite::params![id, format!("web:{APPROVER}")])?;
            }
            db::finish_deployment(&c, id, outcome, said, at + 90_000)?;
        }
        Ok(id)
    };
    let ok = "deployed; health.sh passed";
    deploy("web-staging", &web_230, "deployed", AGENT, ago(3 * DAY - HOUR), ok)?;
    deploy("web-prod", &web_230, "deployed", AGENT, ago(3 * DAY - 2 * HOUR), ok)?;
    deploy("api-prod", &api_182, "deployed", AGENT, ago(2 * DAY), ok)?;
    deploy("docs-prod", &docs_120, "deployed", AGENT, ago(2 * DAY - HOUR), ok)?;
    let rolled_back = deploy("api-prod", &api_190, "rolled_back", AGENT, ago(DAY), "health.sh failed: /healthz answered 503 for 60 s. hub1 put v1.8.2 back.")?;
    deploy("web-staging", &web_240, "deployed", AGENT, ago(19 * HOUR), ok)?;
    let deployed = deploy("web-prod", &web_240, "deployed", AGENT, ago(18 * HOUR), ok)?;
    let refused = deploy("docs-prod", &docs_130, "refused", AGENT, ago(6 * HOUR), "edge1 refused it: docs-prod is locked for maintenance until this evening. Nothing changed.")?;
    deploy("web-staging", &web_241, "deployed", AGENT, ago(100 * MIN), ok)?;
    let waiting_api = deploy("api-prod", &api_191, "waiting_approval", AGENT, ago(50 * MIN), "")?;
    let waiting = deploy("web-prod", &web_241, "waiting_approval", AGENT, ago(25 * MIN), "")?;

    // What each machine reports: its envs, what each runs, and docs-prod's lock.
    let s = now / 1000;
    let env_report = |project: &str, current: &db::Build, gated: bool| json!({ "gated": gated, "app": project, "current_hash": current.artifact });
    let mut hub1 = json!({ "web-prod": env_report("web", &web_240, true), "api-prod": env_report("api", &api_182, true) });
    hub1["api-prod"]["quiet"] = json!({ "until": null, "next_start": s + 9 * 3600 });
    let mut edge1 = json!({ "web-staging": env_report("web", &web_241, false), "docs-prod": env_report("docs", &docs_120, true) });
    edge1["docs-prod"]["locked"] = json!({ "seq": 31, "reason": "maintenance: moving the docs to a new disk", "until": s + 5 * 3600 });
    let report = |host: &str, last_seq: u64, envs: Value| json!({ "outcome": "status", "message": "", "detail": { "host": host, "last_seq": last_seq, "envs": envs } });
    let machines = BTreeMap::from([("hub1".to_string(), report("hub1", 57, hub1)), ("edge1".to_string(), report("edge1", 31, edge1))]);

    let seeded = Seeded { waiting, waiting_api, refused, rolled_back, deployed, build_ok: web_241.id, build_failed: failed, build_running: running };
    Ok((c, seeded, machines))
}

/// A build's log, as the build host writes it: each step's time (UTC) and name.
fn build_log(project: &str, release: &str, start_ms: u64, ok: bool) -> String {
    let at = |s: u64| gshank_core::time::rfc3339(start_ms + s * 1000)[11..19].to_string();
    let mut l = vec![
        format!("{} fetch (gshank-fetch, network): cloned {project} at {release}, 412 crates fetched", at(0)),
        format!("{} deny (gshank-build, no network): advisories, bans and sources ok", at(31)),
        format!("{} build (gshank-build, no network): cargo build --release --locked", at(38)),
    ];
    if ok {
        l.push(format!("{} test (gshank-build, no network): cargo nextest run --workspace", at(171)));
        l.push(format!("{} test (gshank-build, no network): passed, 214 tests", at(236)));
        l.push(format!("{} artifact packed: bin/{project}, deploy/, THIRD-PARTY-NOTICES.txt", at(240)));
    } else {
        l.push(format!("{} test (gshank-build, no network): cargo nextest run --workspace", at(150)));
        l.push(format!("{}     FAIL [   0.412s] {project} links::every_page_links_to_its_parent", at(158)));
        l.push(format!("{}     thread 'links::every_page_links_to_its_parent' panicked: /backups/restore has no parent link", at(158)));
        l.push(format!("{} test (gshank-build, no network): failed, 1 of 88 tests", at(160)));
    }
    l.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_port_is_taken() {
        assert_eq!(parse_args(&[]).unwrap(), DEFAULT_PORT);
        assert_eq!(parse_args(&["--port".into(), "0".into()]).unwrap(), 0);
        for bad in [&["--port"][..], &["--port", "x"], &["--bind", "0.0.0.0"], &["--port", "70000"], &["0.0.0.0:8090"]] {
            let a: Vec<String> = bad.iter().map(|s| s.to_string()).collect();
            assert!(parse_args(&a).is_err(), "{bad:?} must be refused");
        }
    }

    #[test]
    fn the_seed_is_the_same_each_time() {
        let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        // One fixed time for both: the seed reads no clock of its own.
        let now = 1_800_000_000_000;
        let (ca, sa, ma) = seed(a.path(), now).unwrap();
        let (cb, sb, mb) = seed(b.path(), now).unwrap();
        assert_eq!(format!("{sa:?}"), format!("{sb:?}"));
        // Artifacts are byte-for-byte the same, so fingerprints and the machines' reports are too.
        assert_eq!(ma, mb);
        let rows = |c: &Connection| db::deployments(c, None, 100).unwrap().iter().map(|d| format!("{} {} {} {:?}", d.env, d.release, d.artifact, d.outcome)).collect::<Vec<_>>();
        assert_eq!(rows(&ca), rows(&cb));
    }
}
