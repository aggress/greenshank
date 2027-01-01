//! The approval page's test world (shared by t57 and `examples/ui_world.rs`): a server
//! on temp sockets with a real git mirror, finished builds, deployment rows waiting for
//! approval, and a scripted machine that reports its status (and, when asked, records deploys).
#![allow(dead_code)] // each user takes the parts it needs

use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use gshank_server::build::Direct;
use gshank_server::config::{BuildConfig, Config, Role, WebConfig};
use gshank_server::db;
use gshank_server::deploy::Transport;
use serde_json::{Value, json};
use sha2::Digest;

pub const ORIGIN: &str = "https://greenshank.example.com";
pub const CRED: &str = "CQkJCQkJCQkJCQkJCQkJCQ";

/// One world at a time: forked helpers briefly hold copies of every open file.
pub static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64
}

/// A machine that can only report its status — which is all the waiting page
/// is allowed to ask for — and always with the same answer. With a record file (`.1`) it also
/// takes deploys: it appends each one's header line (the statement and the passkey's
/// approval) to the file. A routine deploy is "deployed" at once; a root change (`.2`) is
/// held for apply-root, as a real machine does, until a `cancel` drops it.
pub struct Machine(pub std::sync::Mutex<Value>, pub Option<PathBuf>, pub bool);

impl Transport for Machine {
    fn call(&self, host: &str, command: &str, input: &mut dyn Read) -> anyhow::Result<Value> {
        assert_eq!(host, "build1", "the server must address the env's host");
        if let (Some(log), "deploy") = (&self.1, command) {
            let mut all = Vec::new();
            input.read_to_end(&mut all)?;
            let header = all.split(|b| *b == b'\n').next().unwrap_or_default();
            let mut f = std::fs::OpenOptions::new().create(true).append(true).open(log)?;
            f.write_all(header)?;
            f.write_all(b"\n")?;
            if !self.2 {
                return Ok(json!({ "outcome": "deployed", "message": "recorded by the test machine" }));
            }
            let seq = self.0.lock().unwrap()["detail"]["last_seq"].as_i64().unwrap() + 1;
            self.0.lock().unwrap()["detail"]["envs"]["prod-hello"]["waiting_root"] = json!({ "seq": seq });
            let detail = json!({ "seq": seq, "max_apply_secs": 60, "waiting_root": true, "wait_until": now_ms() / 1000 + 3600 });
            return Ok(json!({ "outcome": "accepted", "message": "held for apply-root", "detail": detail }));
        }
        // A root step: recorded like a deploy, and kept "on the host" for apply-root.
        if let (Some(log), "root-step") = (&self.1, command) {
            let mut all = Vec::new();
            input.read_to_end(&mut all)?;
            let header = all.split(|b| *b == b'\n').next().unwrap_or_default();
            let mut f = std::fs::OpenOptions::new().create(true).append(true).open(log)?;
            f.write_all(header)?;
            f.write_all(b"\n")?;
            let step = serde_json::from_slice::<Value>(header)?["statement"].as_str().and_then(|s| gshank_statement::RootStep::parse(s).ok()).map(|s| s.step).unwrap_or(0);
            return Ok(
                json!({ "outcome": "root_step_waiting", "message": format!("root step {step} is waiting for you on build1: run sudo gshank-apply-root run and type the short code from the step's page") }),
            );
        }
        if self.1.is_some() && command.starts_with("cancel ") {
            return Ok(json!({ "outcome": "dropped", "message": "dropped by the test machine" }));
        }
        assert_eq!(command, "status", "the waiting page may only ask for the status report");
        Ok(self.0.lock().unwrap().clone())
    }
}

pub struct World {
    pub _serial: std::sync::MutexGuard<'static, ()>,
    pub _d: tempfile::TempDir,
    pub _rt: tokio::runtime::Runtime,
    pub web: PathBuf,
    pub cli: PathBuf,
    pub wait: i64,
    pub wait2: Option<i64>,
    /// The root step waiting for approval, when `Cfg::root_step` asked for one.
    pub root: Option<i64>,
}

pub struct Cfg {
    pub project: &'static str,
    pub migrations: Option<&'static str>,
    pub notes: &'static [&'static str],
    pub fetch: bool,
    pub root: bool,       // both artifacts ship a systemd unit; v2 runs it as root
    pub shipped: bool,    // v2 also changes the shipped version file and Cargo.lock
    pub gate_same: bool,  // prod-hello needs the same build healthy on build1-hello
    pub gate_least: bool, // prod2-hello needs build 3 or newer on build1-hello
    pub quiet: bool,      // the machine reports quiet hours from now
    /// When set, the machine also takes deploys and records them (see `Machine`).
    pub record: Option<PathBuf>,
    /// Register a placeholder passkey, so the waiting page shows Approve; it can sign nothing.
    pub key: bool,
    /// Add a third build, still running, with a few log lines (the live log).
    pub running: bool,
    /// A root step waiting for approval, with real long values. `Look` is project
    /// shop on GitHub, after an earlier step of the same script (so a compare link);
    /// `Flow` is in this world's own repo at its v2 commit, so approving it makes a real bundle.
    pub root_step: Option<RootStepCfg>,
}

#[derive(Clone, Copy, PartialEq)]
pub enum RootStepCfg {
    Look,
    Flow,
}

pub const ROOT_SCRIPT: &str = "scripts/install/onboard-notes-hub1.sh";
pub const ROOT_ARGS: &[&str] = &["--check", "name=authelia-look-very-long-value"];

/// A root step's statement, as the API makes it (api.rs `request_root_step`).
pub fn root_statement(id: i64, project: &str, commit: &str, script: &str, args: &[&str], made_ms: u64) -> String {
    let not_before = made_ms / 1000 - 60;
    gshank_statement::RootStep {
        step: id as u64,
        project: project.into(),
        host: "build1".into(),
        commit: commit.into(),
        script: script.into(),
        args: args.iter().map(|a| a.to_string()).collect(),
        not_before,
        not_after: not_before + gshank_statement::MAX_ROOT_WINDOW_SECS,
        nonce: format!("{:032x}", id as u128 * 0x9e37_79b9_7f4a_7c15),
    }
    .to_text()
}

impl Default for Cfg {
    fn default() -> Self {
        Cfg {
            project: "hello",
            migrations: None,
            notes: &[],
            fetch: false,
            root: false,
            shipped: false,
            gate_same: false,
            gate_least: false,
            quiet: false,
            record: None,
            key: false,
            running: false,
            root_step: None,
        }
    }
}

pub fn world(cfg: Cfg) -> World {
    let serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let p = cfg.project;
    let d = tempfile::tempdir().unwrap();
    let (repo, c1, c2) = make_repo(&d.path().join("repo"), cfg.shipped);
    assert!(
        Command::new("git")
            .args(["clone", "--quiet", "--bare", repo.to_str().unwrap(), d.path().join("mirrors").join(format!("{p}.git")).to_str().unwrap()])
            .status()
            .unwrap()
            .success()
    );
    for sub in ["mirrors", "builds", "steps", "cargo", "results", "artifacts"] {
        std::fs::create_dir_all(d.path().join(sub)).unwrap();
    }
    let unit1 = b"[Service]\nExecStart=/usr/bin/hello\nUser=app\n";
    let unit2 = b"[Service]\nExecStart=/usr/bin/hello\nUser=root\n";
    let root1: &[(&str, &[u8])] = if cfg.root { &[("etc/systemd/system/hello.service", unit1)] } else { &[] };
    let root2: &[(&str, &[u8])] = if cfg.root { &[("etc/systemd/system/hello.service", unit2)] } else { &[] };
    let artifacts = d.path().join("artifacts");
    let (h1, h2) = (write_artifact(&artifacts, root1), write_artifact(&artifacts, root2));

    let (wait, wait2, root) = {
        let c = db::open(&d.path().join("g.db")).unwrap();
        db::add_project(&c, p, &format!("git@x:{p}.git"), now_ms(), "alice").unwrap();
        if cfg.key {
            db::add_passkey(&c, CRED, "es256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "test key", "alice", now_ms()).unwrap();
        }
        db::add_env(&c, &env(p, "prod-hello", true)).unwrap();
        db::add_env(&c, &env(p, "build1-hello", false)).unwrap();
        if cfg.gate_least {
            db::add_env(&c, &env(p, "prod2-hello", true)).unwrap();
        }
        let b1 = db::new_build(&c, p, &c1, "trial4-20261029", "alice", now_ms()).unwrap();
        db::finish_build(&c, b1, true, Some(&format!("blake3:{h1}")), None, "ok", now_ms()).unwrap();
        let b2 = db::new_build(&c, p, &c2, "trial5-20261030", "alice", now_ms()).unwrap();
        db::finish_build(&c, b2, true, Some(&format!("blake3:{h2}")), None, "ok", now_ms()).unwrap();
        // The build page lists every file with its sha256; long Windows-style names too.
        db::set_build_hashes(
            &c,
            b2,
            Some(&"9f".repeat(32)),
            &[
                gshank_core::FileHash { path: "bin/hello".into(), sha256: "0a".repeat(32), size: 4_960_890 },
                gshank_core::FileHash { path: "models/Kroko-EN-Community-64-L-Streaming-001/encoder.onnx".into(), sha256: "1b".repeat(32), size: 120_000_000 },
                gshank_core::FileHash { path: "THIRD-PARTY-NOTICES.txt".into(), sha256: "2c".repeat(32), size: 812 },
            ],
        )
        .unwrap();
        if cfg.migrations.is_some() || !cfg.notes.is_empty() {
            db::set_build_release_flags(&c, b2, cfg.migrations, &cfg.notes.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap();
        }
        if cfg.fetch {
            db::set_build_fetch(
                &c,
                b2,
                &[gshank_core::FetchRecord {
                    to: "etc/lego.json".into(),
                    url: "https://example.com/lego.json".into(),
                    sha256: "c".repeat(64),
                    size: 1234,
                    signed_by: None,
                    packed_sha256: None,
                }],
            )
            .unwrap();
        }
        if cfg.gate_same {
            db::set_env_needs_same_build(&c, "prod-hello", Some("build1-hello")).unwrap();
        }
        if cfg.gate_least {
            db::set_env_needs_at_least(&c, "prod2-hello", Some(("build1-hello", 3))).unwrap();
        }
        let (b1r, b2r) = (db::builds(&c, Some(b1), 1).unwrap()[0].clone(), db::builds(&c, Some(b2), 1).unwrap()[0].clone());
        // build1-hello already runs the new build: "same build" is met, "build 3" is not.
        if cfg.gate_same || cfg.gate_least {
            let d0 = db::new_deployment(&c, "build1-hello", &b2r, false, "sending", "alice", now_ms()).unwrap();
            db::finish_deployment(&c, d0, "deployed", "ok", now_ms()).unwrap();
        }
        // The look worlds have a history, with long release names, for the machines' timelines.
        if cfg.running {
            let day = 86_400_000;
            let past = |env: &str, release: &str, outcome: &str, approved: bool, days: u64| {
                let id = db::new_build(&c, p, &c1, release, "alice", now_ms() - days * day).unwrap();
                db::finish_build(&c, id, true, Some(&format!("blake3:{h1}")), None, "ok", now_ms() - days * day).unwrap();
                let b = db::builds(&c, Some(id), 1).unwrap()[0].clone();
                let d = db::new_deployment(&c, env, &b, false, "sending", "alice", now_ms() - days * day).unwrap();
                let said = if outcome == "deployed" { "ok" } else { "health.sh failed on the machine; it put the previous release back" };
                db::finish_deployment(&c, d, outcome, said, now_ms() - days * day).unwrap();
                if approved {
                    c.execute("UPDATE deployments SET decided_by = 'alice' WHERE id = ?1", [d]).unwrap();
                }
            };
            past("prod-hello", "r093-20261030", "deployed", true, 9);
            past("prod-hello", "r2-20261030-10", "rolled_back", true, 5);
            past("prod-hello", "r3-20261030", "deployed", true, 3);
            past("build1-hello", "r093-20261030", "deployed", false, 9);
            past("build1-hello", "trial4-20261029", "deployed", false, 2);
            // Real long names from the house, for a look at how rows and timelines hold them
            //: shop on Web1 with your passkey, mon on hub1 by agents.
            let other = |project: &str, name: &str, host: &str, gated: bool, runs: &[(&str, &str, &str, u64)]| {
                db::add_project(&c, project, &format!("git@github.com:example/{project}.git"), now_ms(), "alice").unwrap();
                db::add_env(&c, &db::Env { host: host.into(), ..env(project, name, gated) }).unwrap();
                for (release, commit, outcome, hours) in runs {
                    let at = now_ms() - hours * 3_600_000;
                    let id = db::new_build(&c, project, commit, release, "agent", at).unwrap();
                    db::finish_build(&c, id, true, Some(&format!("blake3:{h1}")), None, "ok", at).unwrap();
                    let b = db::builds(&c, Some(id), 1).unwrap()[0].clone();
                    let d = db::new_deployment(&c, name, &b, false, "sending", "agent", at).unwrap();
                    let said = if *outcome == "deployed" { "ok" } else { "health.sh failed on the machine; it put the previous release back" };
                    db::finish_deployment(&c, d, outcome, said, at).unwrap();
                    if gated {
                        c.execute("UPDATE deployments SET decided_by = 'alice' WHERE id = ?1", [d]).unwrap();
                    }
                }
            };
            other(
                "shop",
                "web1-shop",
                "web1",
                true,
                &[("v39.6.3", "0f4c2a91d7e3b5c8a6f1e2d3c4b5a69788796a5b", "deployed", 200), ("v39.7.0", "3b81e0c4d2a7f6e5c9b8a7d6e5f4c3b2a1908f7e", "deployed", 30)],
            );
            other(
                "mon",
                "hub1-mon",
                "hub1",
                false,
                &[
                    ("v0.8.17", "9e1d2c3b4a5f6e7d8c9b0a1f2e3d4c5b6a7f8e9d", "deployed", 120),
                    ("v0.8.18", "7c6b5a4f3e2d1c0b9a8f7e6d5c4b3a2f1e0d9c8b", "deployed", 50),
                    ("v0.8.19", "9f3c18a2b7e6d5c4f3a2b1c0d9e8f7a6b5c4d3e2", "rolled_back", 20),
                    ("v0.8.18", "7c6b5a4f3e2d1c0b9a8f7e6d5c4b3a2f1e0d9c8b", "deployed", 19),
                ],
            );
        }
        let d1 = db::new_deployment(&c, "prod-hello", &b1r, false, "sending", "alice", now_ms() - 1000).unwrap();
        if cfg.running {
            c.execute("UPDATE deployments SET decided_by = 'alice' WHERE id = ?1", [d1]).unwrap();
        }
        db::finish_deployment(&c, d1, "deployed", "ok", now_ms()).unwrap();
        // The look worlds also have an older ask for the same machine still waiting, and one an
        // agent took back: the page must tell the two waiting rows apart.
        if cfg.running {
            db::new_deployment(&c, "prod-hello", &b2r, false, "waiting_approval", "agent", now_ms() - 3 * 3_600_000).unwrap();
            let w = db::new_deployment(&c, "prod-hello", &b1r, false, "waiting_approval", "agent", now_ms() - 4 * 3_600_000).unwrap();
            db::withdraw(&c, w, "agent", now_ms() - 3_600_000).unwrap();
        }
        let wait = db::new_deployment(&c, "prod-hello", &b2r, false, "waiting_approval", "alice", now_ms()).unwrap();
        // The release's one sentence, as long as a real one gets.
        db::set_deployment_why(&c, wait, "Shows the delivery date on every receipt, and fixes the refund total for orders returned in part").unwrap();
        let wait2 = cfg.gate_least.then(|| db::new_deployment(&c, "prod2-hello", &b2r, false, "waiting_approval", "alice", now_ms()).unwrap());
        let root = cfg.root_step.map(|kind| {
            let (project, commit) = match kind {
                RootStepCfg::Look => {
                    db::add_project(&c, "shop", "git@github.com:example/shop.git", now_ms(), "alice").unwrap();
                    ("shop", "a91e3c24e3257fb6677e111ac1c179b028581415".to_string())
                }
                RootStepCfg::Flow => (p, c2.clone()),
            };
            if kind == RootStepCfg::Look {
                // An earlier step of the same script, sent to the host: the page links to what changed since.
                let before = "5d02be71c90a44e1b7f3a6c2d8e9f0a1b2c3d4e5";
                let made = now_ms() - 2 * 86_400_000;
                let (old, _) = db::new_root_step(&c, project, "build1", before, ROOT_SCRIPT, "--check", "agent", made, |id| {
                    root_statement(id, project, before, ROOT_SCRIPT, &["--check"], made)
                })
                .unwrap()
                .unwrap();
                db::approve_root_step(&c, old, "{}", "web:alice", made + 60_000).unwrap();
                db::finish_root_step(
                    &c,
                    old,
                    "root_step_waiting",
                    &format!("root step {old} is waiting for you on build1: run sudo gshank-apply-root run and type the short code from the step's page"),
                    made + 70_000,
                )
                .unwrap();
            }
            let made = now_ms() - 600_000;
            let (id, _) = db::new_root_step(&c, project, "build1", &commit, ROOT_SCRIPT, &ROOT_ARGS.join(" "), "api", made, |id| {
                root_statement(id, project, &commit, ROOT_SCRIPT, ROOT_ARGS, made)
            })
            .unwrap()
            .unwrap();
            if kind == RootStepCfg::Look {
                c.execute(
                    "UPDATE root_steps SET why = ?1 WHERE id = ?2",
                    rusqlite::params!["Gives the shop's service its own user and folder, and opens its port to the house network only", id],
                )
                .unwrap();
            }
            id
        });
        // The flow world's project is fetched from its own repo, so the bundle can be made.
        if cfg.root_step == Some(RootStepCfg::Flow) {
            c.execute("UPDATE projects SET repo = ?1 WHERE name = ?2", rusqlite::params![d.path().join("repo").to_str().unwrap(), p]).unwrap();
        }
        drop(c);
        (wait, wait2, root)
    };

    let mut envs: Value = json!({ "prod-hello": {}, "build1-hello": {} });
    if cfg.gate_least {
        envs["prod2-hello"] = Value::Object(Default::default());
    }
    for e in envs.as_object_mut().unwrap() {
        *e.1 = json!({ "gated": e.0 != "build1-hello", "app": p, "current_hash": null });
    }
    if cfg.quiet {
        for e in envs.as_object_mut().unwrap() {
            e.1["quiet"] = json!({ "until": now_ms() / 1000 + 3600, "next_start": null });
        }
    }
    let resp = json!({ "outcome": "status", "message": "", "detail": { "host": "build1", "last_seq": 7, "envs": envs } });

    let toolchain = PathBuf::from(env!("CARGO")).parent().unwrap().to_path_buf();
    let web = d.path().join("web.sock");
    let cli = d.path().join("cli.sock");
    let config = Config {
        root_steps: Default::default(),
        build_reads: None,
        mesh: None,
        socket: cli.clone(),
        db: d.path().join("g.db"),
        artifacts,
        ssh: None,
        build_host: None,
        build: Some(BuildConfig {
            mirrors: d.path().join("mirrors"),
            builds: d.path().join("builds"),
            steps: d.path().join("steps"),
            cargo_home: d.path().join("cargo"),
            toolchain,
            results: d.path().join("results"),
            poll_minutes: None,
            cargo_deny: None,
            deny_config: None,
            cargo_nextest: None,
            fetch_hosts: vec![],
            fetch_max_mb: 200,
            fetch_keys: BTreeMap::new(),
            repo_keys: None,
            zigbuild: None,
            zig: None,
            xwin: None,
            xwin_cache: None,
            win_zig: None,
            memory_lease: Default::default(),
        }),
        metrics: None,
        agent_user: None,
        web: Some(WebConfig {
            socket: web.clone(),
            socket_group: None,
            origin: ORIGIN.into(),
            approver: "alice".into(),
            house_apps: Some(apps_list(&d)),
            theme_dir: std::env::var_os("GSHANK_UI_KIT").map(Into::into),
            house_kit: None,
            theme_names: Default::default(),
            every_session_projects: vec!["notes".into(), "greenshank".into()],
        }),
        users: BTreeMap::from([("alice".to_string(), Role::Owner.into())]),
    };
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.spawn(async move {
        gshank_server::api::serve_with(
            &config,
            HashMap::from([(my_uid(), "alice".to_string())]),
            Arc::new(Machine(std::sync::Mutex::new(resp), cfg.record.clone(), cfg.root)),
            Arc::new(Direct),
        )
        .await
        .unwrap()
    });
    for _ in 0..1000 {
        if UnixStream::connect(&web).is_ok() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    if cfg.running {
        // After the server's start, which fails any build it finds running.
        let c = db::open(&d.path().join("g.db")).unwrap();
        let b3 = db::new_build(&c, p, &c2, "trial6-20261030", "alice", now_ms()).unwrap();
        db::set_build_state(&c, b3, "running").unwrap();
        let t = |ago: u64| {
            let s = (now_ms() / 1000 - ago) % 86_400;
            format!("{:02}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
        };
        for (ago, line) in [
            (250, "init (gshank-fetch, network)"),
            (240, "vendor (gshank-fetch, network)"),
            (180, "test (gshank-build, no network)"),
            (120, "test: still running, 1 min"),
            (60, "test: still running, 2 min"),
        ] {
            db::add_build_line(&c, b3, &format!("{} {line}", t(ago))).unwrap();
        }
    }
    World { _serial: serial, _d: d, _rt: rt, web, cli, wait, wait2, root }
}

pub fn env(project: &str, name: &str, gated: bool) -> db::Env {
    db::Env {
        name: name.into(),
        host: "build1".into(),
        project: project.into(),
        app: project.into(),
        gated,
        needs_same_build: None,
        needs_at_least_env: None,
        needs_at_least_build: None,
    }
}

pub fn my_uid() -> u32 {
    let s = std::fs::read_to_string("/proc/self/status").unwrap();
    s.lines().find_map(|l| l.strip_prefix("Uid:")).unwrap().split_whitespace().next().unwrap().parse().unwrap()
}

pub fn git(r: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(r)
        .args(args)
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@t")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@t")
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}");
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// The project the mirror tracks: v1 is what prod runs, v2 is what waits.
pub fn make_repo(r: &Path, shipped: bool) -> (PathBuf, String, String) {
    std::fs::create_dir_all(r.join("src")).unwrap();
    std::fs::write(r.join("src/main.rs"), "fn main() { println!(\"v1\"); }\n").unwrap();
    std::fs::write(r.join("gshank.toml"), "[release]\nbinaries = [\"hello\"]\ninclude = [\"version\"]\n").unwrap();
    std::fs::write(r.join("version"), "v1").unwrap();
    std::fs::write(r.join("Cargo.toml"), "[workspace]\n[package]\nname = \"hello\"\nversion = \"0.1.0\"\nedition = \"2024\"\n").unwrap();
    std::fs::write(r.join(".gitignore"), "target\n").unwrap();
    // A root step's script (not shipped): v2 changes a line and hides a carriage return.
    std::fs::create_dir_all(r.join("scripts/install")).unwrap();
    std::fs::write(r.join(ROOT_SCRIPT), "#!/bin/bash\nset -euo pipefail\necho \"one — \\$HOME\"\n").unwrap();
    assert!(Command::new("cargo").arg("generate-lockfile").current_dir(r).status().unwrap().success());
    git(r, &["init", "-q", "-b", "main"]);
    git(r, &["add", "-A"]);
    git(r, &["commit", "-q", "-m", "v1"]);
    let c1 = git(r, &["rev-parse", "HEAD"]);
    std::fs::write(r.join("src/main.rs"), "fn main() { println!(\"v2\"); }\n").unwrap();
    std::fs::write(r.join(ROOT_SCRIPT), "#!/bin/bash\nset -euo pipefail\necho \"two — \\$HOME\"\r\n# \0\necho HIDDEN\n# a\u{200b}b\u{2066}c\u{e0041}d\u{a0}e\u{2028}f\n").unwrap();
    if shipped {
        // v2 ships a new version file and pulls in a vendored dependency.
        std::fs::write(r.join("version"), "v2").unwrap();
        std::fs::create_dir_all(r.join("vendor/foo/src")).unwrap();
        std::fs::write(r.join("vendor/foo/Cargo.toml"), "[package]\nname = \"foo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n").unwrap();
        std::fs::write(r.join("vendor/foo/src/lib.rs"), "pub fn f() {}\n").unwrap();
        std::fs::write(
            r.join("Cargo.toml"),
            "[workspace]\n[package]\nname = \"hello\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\nfoo = { path = \"vendor/foo\" }\n",
        )
        .unwrap();
        assert!(Command::new("cargo").arg("generate-lockfile").current_dir(r).status().unwrap().success());
    }
    git(r, &["commit", "-qam", "v2"]);
    (r.to_path_buf(), c1, git(r, &["rev-parse", "HEAD"]))
}

/// A tar.zst artifact the way build.rs writes it: a .gshank/release.json plus
/// one .gshank/root/N file per root file. Returns its real blake3 fingerprint.
pub fn write_artifact(dir: &Path, root: &[(&str, &[u8])]) -> String {
    let add = |b: &mut tar::Builder<Vec<u8>>, name: &str, data: &[u8]| {
        let mut h = tar::Header::new_gnu();
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        b.append_data(&mut h, name, data).unwrap();
    };
    let mut b = tar::Builder::new(Vec::new());
    for (i, (_, data)) in root.iter().enumerate() {
        add(&mut b, &format!(".gshank/root/{i}"), data);
    }
    let json = json!({
        "migrations": null,
        "notes": [],
        "root": root.iter().map(|(dest, data)| {
            let d: [u8; 32] = sha2::Sha256::digest(data).into();
            json!({ "dest": dest, "sha256": d.iter().map(|b| format!("{b:02x}")).collect::<String>() })
        }).collect::<Vec<_>>(),
    })
    .to_string();
    add(&mut b, ".gshank/release.json", json.as_bytes());
    let z = zstd::encode_all(b.into_inner().unwrap().as_slice(), 3).unwrap();
    let hexs = blake3::hash(&z).to_hex().to_string();
    std::fs::write(dir.join(format!("{hexs}.tar.zst")), z).unwrap();
    hexs
}

/// An app list as a theme kit's switcher reads it, so the browser worlds show the switcher
/// when `GSHANK_UI_KIT` names a kit folder (the plain look has none).
fn apps_list(d: &tempfile::TempDir) -> std::path::PathBuf {
    let p = d.path().join("apps.js");
    std::fs::write(&p, HOUSE_APPS_JS).unwrap();
    p
}

const HOUSE_APPS_JS: &str = r#"window.HOUSE_APPS = [
  { label: 'Services', apps: [
    { id: 'web', name: 'Web', host: 'web', url: 'https://web.example.com', dot: true },
    { id: 'greenshank', name: 'Greenshank', host: 'greenshank', url: 'https://greenshank.example.com', dot: true },
    { id: 'api', name: 'API', host: 'api', url: 'https://api.example.com', dot: true }
  ] },
  { label: 'Tools', apps: [
    { id: 'docs', name: 'Docs', host: 'docs', url: 'https://docs.example.com', dot: true },
    { id: 'mon', name: 'Mon', host: 'mon', url: 'https://mon.example.com/admin/' }
  ] }
];
"#;
