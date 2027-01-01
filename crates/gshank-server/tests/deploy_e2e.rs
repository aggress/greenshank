//! Build to deploy, end to end: a real release build of a tiny crate (jobs run directly,
//! without systemd), then deploys of that build to a pretend target whose receiver the
//! server calls in-process instead of over ssh, with a fake root helper on the target.

#[path = "common/answer.rs"]
mod answer;
use std::collections::{BTreeMap, HashMap};
use std::io::{BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use gshank_receive::serve::{Paths, serve};
use gshank_server::build::Direct;
use gshank_server::config::{BuildConfig, Config, Role, WebConfig};
use gshank_server::deploy::Transport;

/// The receiver, called in-process, as if over ssh (`remote = true`).
struct Local(Paths);

impl Transport for Local {
    fn call(&self, host: &str, command: &str, input: &mut dyn Read) -> anyhow::Result<serde_json::Value> {
        assert_eq!(host, "build1", "the server must address the env's host");
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let r = serve(&self.0, command, &mut BufReader::new(input), now, true);
        // The machine's apply unit, played here: run each accepted deploy before replying.
        if r.outcome == gshank_receive::serve::Outcome::Accepted {
            for e in std::fs::read_dir(&self.0.run_dir)?.flatten() {
                let name = e.file_name().to_string_lossy().trim_end_matches(".json").to_string();
                serve(&self.0, &format!("apply-run {name}"), &mut BufReader::new(&b""[..]), now, false);
            }
        }
        Ok(serde_json::to_value(r)?)
    }
}

fn my_uid() -> u32 {
    let s = std::fs::read_to_string("/proc/self/status").unwrap();
    s.lines().find_map(|l| l.strip_prefix("Uid:")).unwrap().split_whitespace().next().unwrap().parse().unwrap()
}

fn call(sock: &Path, method: &str, path: &str, body: Option<&str>) -> (u16, serde_json::Value) {
    let mut s = UnixStream::connect(sock).unwrap();
    // A server that stops answering fails the test, not hangs it (one hung for 8 days, 15 Dec).
    s.set_read_timeout(Some(std::time::Duration::from_secs(120))).unwrap();
    let body = body.unwrap_or("");
    write!(s, "{method} {path} HTTP/1.1\r\nHost: g\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
    let out = answer::answer(&mut s);
    let json = out.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
    (out[9..12].parse().unwrap(), serde_json::from_str(json).unwrap_or(serde_json::Value::Null))
}

fn private(p: &Path, mode: u32) {
    std::fs::create_dir_all(p).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@t")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@t")
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}");
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

/// One world at a time: helpers forked by one test thread briefly hold copies of every open
/// file, including another test's state lock.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct World {
    _serial: std::sync::MutexGuard<'static, ()>,
    _d: tempfile::TempDir,
    _rt: tokio::runtime::Runtime,
    sock: PathBuf,
    web: PathBuf,
    app: PathBuf,
    gated_app: PathBuf,
    repo: PathBuf,
    key: p256::ecdsa::SigningKey,
    /// The receiver's folder (envs.toml, run/).
    root: PathBuf,
}

// Sealed releases are read-only folders; open them up so the temp folder can go.
impl Drop for World {
    fn drop(&mut self) {
        gshank_receive::seal::remove_stale(self._d.path());
    }
}

const ORIGIN: &str = "https://greenshank.example.com";

/// A tiny crate whose release ships its binary and a `version` file, committed as v1.
fn make_repo(root: &Path) -> PathBuf {
    let r = root.join("hello");
    std::fs::create_dir_all(r.join("src")).unwrap();
    std::fs::write(r.join("Cargo.toml"), "[workspace]\n[package]\nname = \"hello\"\nversion = \"0.1.0\"\nedition = \"2024\"\n").unwrap();
    std::fs::write(r.join("src/main.rs"), "fn main() {}\n").unwrap();
    std::fs::write(r.join("gshank.toml"), "[release]\nbinaries = [\"hello\"]\ninclude = [\"version\"]\n").unwrap();
    std::fs::write(r.join("version"), "v1").unwrap();
    std::fs::write(r.join(".gitignore"), "target\n").unwrap();
    assert!(Command::new("cargo").arg("generate-lockfile").current_dir(&r).status().unwrap().success());
    git(&r, &["init", "-q", "-b", "main"]);
    git(&r, &["add", "-A"]);
    git(&r, &["commit", "-q", "-m", "v1"]);
    r
}

/// A tiny crate of a second project, for the "at least build" gate's cross-project rule.
fn make_other_repo(root: &Path) -> PathBuf {
    let r = root.join("other");
    std::fs::create_dir_all(r.join("src")).unwrap();
    std::fs::write(r.join("Cargo.toml"), "[workspace]\n[package]\nname = \"other\"\nversion = \"0.1.0\"\nedition = \"2024\"\n").unwrap();
    std::fs::write(r.join("src/main.rs"), "fn main() {}\n").unwrap();
    std::fs::write(r.join("gshank.toml"), "[release]\nbinaries = [\"other\"]\n").unwrap();
    std::fs::write(r.join(".gitignore"), "target\n").unwrap();
    assert!(Command::new("cargo").arg("generate-lockfile").current_dir(&r).status().unwrap().success());
    git(&r, &["init", "-q", "-b", "main"]);
    git(&r, &["add", "-A"]);
    git(&r, &["commit", "-q", "-m", "v1"]);
    r
}

fn world() -> World {
    // A second deploy right after a first is held for the grace; keep tests quick.
    gshank_server::worker::set_hold_timing_for_tests(200, 500);
    world_with(false)
}

/// The installed `cargo-deny`, if there is one.
fn cargo_deny() -> Option<PathBuf> {
    let out = Command::new("sh").args(["-c", "command -v cargo-deny"]).output().ok()?;
    let p = PathBuf::from(String::from_utf8(out.stdout).ok()?.trim());
    p.is_file().then_some(p)
}

/// Whether `cargo deny fetch db` can reach the advisory database, run the way the server
/// runs it: a fetch job with a cleared environment, its own stub manifest and a throwaway
/// CARGO_HOME. When it can't, the server refuses every deny-checked build before any
/// checking, so the test can only mean what it says where this probe succeeds.
fn advisory_db_fetchable(deny: &Path) -> bool {
    let t = tempfile::tempdir().unwrap();
    let home = t.path().join("cargo-home");
    let stub = home.join("gshank-deny-stub");
    std::fs::create_dir_all(stub.join("src")).unwrap();
    std::fs::write(stub.join("Cargo.toml"), "[workspace]\n[package]\nname = \"gshank-deny-stub\"\nversion = \"0.0.0\"\nedition = \"2024\"\n").unwrap();
    std::fs::write(stub.join("src/lib.rs"), "").unwrap();
    let path = format!("{}:/usr/bin:/bin", deny.parent().unwrap().display());
    Command::new(deny)
        .args(["-L", "error", "--color", "never", "--manifest-path"])
        .arg(stub.join("Cargo.toml"))
        .arg("--config")
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/deploy/build-host/deny.toml"))
        .args(["fetch", "db"])
        .current_dir(&stub)
        .env_clear()
        .env("PATH", path)
        .env("LANG", "C.UTF-8")
        .env("HOME", &home)
        .env("CARGO_HOME", &home)
        .env("CARGO_NET_GIT_FETCH_WITH_CLI", "false")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn world_with(deny: bool) -> World {
    let serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("recv");
    let app = d.path().join("app");
    let gated_app = d.path().join("gated-app");
    for p in [root.join("state"), root.join("freeze"), root.join("incoming"), root.join("metrics"), root.join("run"), app.join("releases"), gated_app.join("releases")] {
        private(&p, 0o700);
    }
    private(&app, 0o755);
    private(&gated_app, 0o755);
    // The approver's passkey (a software one here), pinned on the target for the gated env.
    let key = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
    let pinned = format!("es256:{}", b64(key.verifying_key().to_sec1_point(false).as_bytes()));
    std::fs::write(
        root.join("envs.toml"),
        format!(
            "host = \"build1\"\napps_root = \"{}\"\n[env.build1-hello]\napp = \"hello\"\napp_dir = \"{}\"\napp_user = \"hello\"\ngated = false\n\n[env.prod-hello]\napp = \"hello\"\napp_dir = \"{}\"\napp_user = \"hello\"\ngated = true\npasskeys = [\"{pinned}\"]\norigin = \"{ORIGIN}\"\n",
            app.parent().unwrap().display(),
            app.display(),
            gated_app.display()
        ),
    )
    .unwrap();
    let helper = d.path().join("helper.sh");
    std::fs::write(
        &helper,
        format!(
            "#!/bin/sh\ncase \"$2\" in prod-hello) APP='{}' ;; *) APP='{}' ;; esac\nRUN='{}'\ncase \"$1\" in\n  switch) ln -s \"releases/$3\" \"$APP/.cur\" && mv -T \"$APP/.cur\" \"$APP/current\" ;;\n  check) echo ok state_bytes=0 ;;\n  apply) printf '{{\"env\":\"%s\",\"folder\":\"%s\",\"seq\":%s,\"release\":\"%s\",\"commit\":\"0000000000000000000000000000000000000000\",\"migrates\":false,\"hotfix\":%s}}' \"$2\" \"$3\" \"$4\" \"${{3%-*}}\" \"$(grep -q '\"hotfix\":true' \"$APP/releases/$3/.gshank-release.json\" && echo true || echo false)\" > \"$RUN/$2.json\" ;;\n  preflight|install|stop|start|timers|restore) exit 0 ;;\n  snapshot) echo \"$3\" ;;\n  add-key) cat > \"$RUN/addkey.json\" && echo 'passkey added; it can approve from tomorrow' ;;\n  health) echo \"ok $(cat \"$APP/releases/$3/version\")\" ;;\nesac\n",
            gated_app.display(),
            app.display(),
            root.join("run").display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();
    let paths = Paths {
        waiting: root.join("waiting"),
        live_root: String::new(),
        settings: root.join("envs.toml"),
        state: root.join("state"),
        freeze: root.join("freeze"),
        incoming: root.join("incoming"),
        metrics: root.join("metrics/m.prom"),
        helper: vec![helper.display().to_string()],
        run_dir: root.join("run"),
        root_requests: false,
        sealing: root.join("sealing"),
        root_steps_done: root.join("root-steps/done.json"),
        seal_here: Some(gshank_receive::serve::SealHere {
            owner: gshank_receive::seal::Owner { uid: unsafe { libc::getuid() }, gid: unsafe { libc::getgid() } },
            sealed: root.join("sealed"),
            previous: root.join("previous"),
            apply_root_record: root.join("apply-root.json"),
        }),
    };

    let b = d.path().join("build");
    let toolchain = PathBuf::from(env!("CARGO")).parent().unwrap().to_path_buf();
    let build = BuildConfig {
        mirrors: b.join("mirrors"),
        builds: b.join("builds"),
        steps: b.join("steps"),
        cargo_home: b.join("cargo"),
        toolchain,
        results: b.join("results"),
        poll_minutes: None,
        cargo_deny: if deny { cargo_deny() } else { None },
        deny_config: deny.then(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/deploy/build-host/deny.toml")),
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
    };
    for p in [&build.mirrors, &build.builds, &build.steps, &build.cargo_home, &d.path().join("artifacts")] {
        std::fs::create_dir_all(p).unwrap();
    }
    let sock = d.path().join("cli.sock");
    let web = d.path().join("web.sock");
    let config = Config {
        root_steps: Default::default(),
        build_reads: None,
        mesh: None,
        socket: sock.clone(),
        db: d.path().join("g.db"),
        artifacts: d.path().join("artifacts"),
        ssh: None,
        build: Some(build),
        build_host: None,
        metrics: Some(d.path().join("greenshank.prom")),
        agent_user: None,
        web: Some(WebConfig {
            socket: web.clone(),
            socket_group: None,
            origin: ORIGIN.into(),
            approver: "alice".into(),
            house_apps: None,
            theme_dir: None,
            house_kit: None,
            theme_names: Default::default(),
            every_session_projects: vec![],
        }),
        users: BTreeMap::from([("alice".to_string(), Role::Owner.into())]),
    };
    let rt = tokio::runtime::Runtime::new().unwrap();
    let users = HashMap::from([(my_uid(), "alice".to_string())]);
    rt.spawn(async move { gshank_server::api::serve_with(&config, users, Arc::new(Local(paths)), Arc::new(Direct)).await.unwrap() });
    for _ in 0..1000 {
        if UnixStream::connect(&sock).is_ok() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let repo = make_repo(d.path());
    let body = format!(r#"{{"name":"hello","repo":"{}"}}"#, repo.display());
    assert_eq!(call(&sock, "POST", "/v1/projects", Some(&body)).0, 201);
    let (code, _) = call(&sock, "POST", "/v1/envs", Some(r#"{"name":"build1-hello","host":"build1","project":"hello","app":"hello","gated":false}"#));
    assert_eq!(code, 201);
    let (code, _) = call(&sock, "POST", "/v1/envs", Some(r#"{"name":"prod-hello","host":"build1","project":"hello","app":"hello","gated":true}"#));
    assert_eq!(code, 201);
    World { _serial: serial, root: d.path().join("recv"), _d: d, _rt: rt, sock, web, app, gated_app, repo, key }
}

fn wait_for(w: &World, what: &str, id: i64) -> serde_json::Value {
    for _ in 0..1200 {
        let (_, v) = call(&w.sock, "GET", &format!("/v1/{what}/{id}"), None);
        if v["state"] == "finished" {
            return v;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    panic!("{what} {id} never finished");
}

fn build(w: &World, release: &str) -> serde_json::Value {
    let commit = git(&w.repo, &["rev-parse", "HEAD"]);
    let body = format!(r#"{{"project":"hello","commit":"{commit}","release":"{release}"}}"#);
    let (code, v) = call(&w.sock, "POST", "/v1/builds", Some(&body));
    assert_eq!(code, 202, "{v}");
    wait_for(w, "builds", v["id"].as_i64().unwrap())
}

fn deploy(w: &World, env: &str, build: i64) -> (u16, serde_json::Value) {
    let (code, v) = call(&w.sock, "POST", "/v1/deployments", Some(&format!(r#"{{"env":"{env}","build":{build}}}"#)));
    if code != 202 || v["state"] == "waiting_approval" {
        return (code, v);
    }
    (code, wait_for(w, "deployments", v["id"].as_i64().unwrap()))
}

#[test]
fn build_then_deploy_twice_with_the_target_as_the_authority() {
    let w = world();
    let b1 = build(&w, "v1");
    assert_eq!(b1["ok"], true, "{b1}");
    let (_, d) = deploy(&w, "build1-hello", b1["id"].as_i64().unwrap());
    assert_eq!(d["outcome"], "deployed", "{d}");
    assert_eq!(d["release"], "v1");
    assert!(d["statement"].as_str().unwrap().contains("from=none\n"));
    assert_eq!(std::fs::read_link(w.app.join("current")).unwrap(), Path::new("releases/v1-1"));

    // A new commit, built and deployed: `from` and the sequence number come from the target.
    std::fs::write(w.repo.join("version"), "v2").unwrap();
    git(&w.repo, &["commit", "-qam", "v2"]);
    let b2 = build(&w, "v2");
    let (_, d) = deploy(&w, "build1-hello", b2["id"].as_i64().unwrap());
    assert_eq!(d["outcome"], "deployed", "{d}");
    let st = d["statement"].as_str().unwrap();
    assert!(st.contains(&format!("from={}\n", b1["artifact"].as_str().unwrap())) && st.contains("target_seq=2\n"), "{st}");
}

fn builds(w: &World) -> Vec<serde_json::Value> {
    call(&w.sock, "GET", "/v1/builds", None).1.as_array().cloned().unwrap_or_default()
}

fn projects(w: &World) -> Vec<serde_json::Value> {
    call(&w.sock, "GET", "/v1/projects", None).1.as_array().cloned().unwrap_or_default()
}

fn wait_until(what: &str, mut ok: impl FnMut() -> bool) {
    for _ in 0..1200 {
        if ok() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    panic!("never happened: {what}");
}

#[test]
fn new_release_tags_are_built_by_themselves() {
    let w = world();
    // A tag already there when watching starts is recorded, not built (no surprise backlog).
    git(&w.repo, &["tag", "v0"]);
    let (code, v) = call(&w.sock, "POST", "/v1/projects/hello/release-tags", Some(r#"{"pattern":"v*"}"#));
    assert_eq!(code, 200, "{v}");
    wait_until("the first look at the tags", || projects(&w)[0]["tags_baselined"] == true);
    assert!(builds(&w).is_empty());

    // A new matching tag is built under its own name; a tag that doesn't match is not.
    std::fs::write(w.repo.join("version"), "tagged").unwrap();
    git(&w.repo, &["commit", "-qam", "tagged"]);
    git(&w.repo, &["tag", "-a", "-m", "release", "v1"]);
    git(&w.repo, &["tag", "nightly-1"]);
    assert_eq!(call(&w.sock, "POST", "/v1/poll", None).0, 202);
    wait_until("a build of v1", || builds(&w).iter().any(|b| b["release"] == "v1"));
    let b = builds(&w).into_iter().find(|b| b["release"] == "v1").unwrap();
    let b = wait_for(&w, "builds", b["id"].as_i64().unwrap());
    assert_eq!(b["ok"], true, "{b}");
    assert_eq!(b["commit"], git(&w.repo, &["rev-parse", "HEAD"]), "an annotated tag is built at its commit");
    assert_eq!(b["requested_by"], "tag-poller");

    // Moving a tag that was already built is reported once, never built again. Tags outside
    // the pattern can move freely without noise.
    std::fs::write(w.repo.join("version"), "moved").unwrap();
    git(&w.repo, &["commit", "-qam", "moved"]);
    git(&w.repo, &["tag", "-f", "v1"]);
    git(&w.repo, &["tag", "-f", "nightly-1"]);
    let audit = || call(&w.sock, "GET", "/v1/audit", None).1.to_string();
    let poll = || assert_eq!(call(&w.sock, "POST", "/v1/poll", None).0, 202);
    poll();
    wait_until("the moved tag reported", || audit().contains("tag moved"));
    poll();
    poll();
    // A lightweight tag reusing a name already built by hand is refused, not built twice.
    let head = git(&w.repo, &["rev-parse", "HEAD"]);
    let (code, _) = call(&w.sock, "POST", "/v1/builds", Some(&format!(r#"{{"project":"hello","commit":"{head}","release":"v2"}}"#)));
    assert_eq!(code, 202);
    git(&w.repo, &["tag", "v2"]);
    poll();
    wait_until("the reused name reported", || audit().contains("a build named v2 already exists"));
    let a = audit();
    assert_eq!(a.matches("tag moved").count(), 1, "reported once: {a}");
    assert!(!a.contains("nightly-1"), "tags outside the pattern are ignored");
    assert_eq!(builds(&w).iter().filter(|b| b["release"] == "v1").count(), 1, "v1 built once");
    assert_eq!(builds(&w).iter().filter(|b| b["release"] == "v2").count(), 1, "v2 only by hand");

    // A burst of new tags is built a few per look, lightweight tags included; none is lost.
    for n in 3..8 {
        git(&w.repo, &["tag", &format!("v{n}")]);
    }
    poll();
    wait_until("the waiting tags reported", || audit().contains("2 more new tags"));
    poll();
    wait_until("all five built", || (3..8).all(|n| builds(&w).iter().any(|b| b["release"] == format!("v{n}"))));
    let b7 = builds(&w).into_iter().find(|b| b["release"] == "v7").unwrap();
    assert_eq!(b7["commit"], head, "a lightweight tag is built at its commit");

    // Patterns are checked. (Owner-only is the same `not_owner` guard as every owner route.)
    assert_eq!(call(&w.sock, "POST", "/v1/projects/hello/release-tags", Some(r#"{"pattern":"v*/.."}"#)).0, 400);
    assert_eq!(call(&w.sock, "POST", "/v1/projects/nope/release-tags", Some(r#"{"pattern":"v*"}"#)).0, 404);
}

#[test]
fn cargo_deny_refuses_a_release_with_a_known_vulnerable_crate() {
    let Some(deny) = cargo_deny() else {
        eprintln!("skipped: cargo-deny isn't installed");
        return;
    };
    if !advisory_db_fetchable(&deny) {
        eprintln!("skipped: no advisory database (offline)");
        return;
    }
    let w = world_with(true);
    let b = build(&w, "v1");
    assert_eq!(b["ok"], true, "{b}");
    assert!(b["message"].as_str().unwrap().contains("advisories, bans and sources ok"), "{b}");

    // smallvec 1.6.0 has a published heap overflow (RUSTSEC-2021-0003).
    let mut toml = std::fs::read_to_string(w.repo.join("Cargo.toml")).unwrap();
    toml.push_str("\n[dependencies]\nsmallvec = \"=1.6.0\"\n");
    std::fs::write(w.repo.join("Cargo.toml"), toml).unwrap();
    assert!(Command::new("cargo").arg("generate-lockfile").current_dir(&w.repo).status().unwrap().success());
    git(&w.repo, &["add", "-A"]);
    git(&w.repo, &["commit", "-qm", "vulnerable"]);
    let b = build(&w, "v2");
    assert_eq!(b["ok"], false, "{b}");
    let log = b["message"].as_str().unwrap();
    eprintln!("{log}");
    assert!(log.contains("cargo deny refused this release") && log.contains("RUSTSEC-2021-0003"), "{log}");

    // Hidden in a workspace member, with the repo's own deny.toml waving it through: still
    // refused (every member is checked; only the owner's policy counts).
    let mut toml = std::fs::read_to_string(w.repo.join("Cargo.toml")).unwrap();
    toml = toml.replace("\n[dependencies]\nsmallvec = \"=1.6.0\"\n", "").replacen("[workspace]\n", "[workspace]\nmembers = [\"m\"]\n", 1);
    std::fs::write(w.repo.join("Cargo.toml"), toml).unwrap();
    std::fs::create_dir_all(w.repo.join("m/src")).unwrap();
    std::fs::write(w.repo.join("m/Cargo.toml"), "[package]\nname = \"m\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\nsmallvec = \"=1.6.0\"\n").unwrap();
    std::fs::write(w.repo.join("m/src/lib.rs"), "").unwrap();
    std::fs::write(w.repo.join("deny.toml"), "[advisories]\nignore = [\"RUSTSEC-2021-0003\"]\n").unwrap();
    assert!(Command::new("cargo").arg("generate-lockfile").current_dir(&w.repo).status().unwrap().success());
    git(&w.repo, &["add", "-A"]);
    git(&w.repo, &["commit", "-qm", "hidden in a member"]);
    let b = build(&w, "v3");
    let log = b["message"].as_str().unwrap();
    assert!(b["ok"] == false && log.contains("RUSTSEC-2021-0003"), "{b}");
}

#[test]
fn deploys_must_name_a_good_build_of_the_envs_project() {
    let w = world();
    assert_eq!(deploy(&w, "build1-hello", 999).0, 400, "no such build");
    // A failed build (a commit that doesn't exist) can't be deployed.
    let body = format!(r#"{{"project":"hello","commit":"{}","release":"v9"}}"#, "0".repeat(40));
    let (_, v) = call(&w.sock, "POST", "/v1/builds", Some(&body));
    let failed = wait_for(&w, "builds", v["id"].as_i64().unwrap());
    assert_eq!(failed["ok"], false, "{failed}");
    let (code, v) = deploy(&w, "build1-hello", failed["id"].as_i64().unwrap());
    assert_eq!(code, 400, "{v}");

    // A build of another project can't go to this env.
    let b = build(&w, "v1");
    call(&w.sock, "POST", "/v1/projects", Some(r#"{"name":"other","repo":"x"}"#));
    call(&w.sock, "POST", "/v1/envs", Some(r#"{"name":"build1-other","host":"build1","project":"other","app":"other","gated":false}"#));
    let (code, v) = deploy(&w, "build1-other", b["id"].as_i64().unwrap());
    assert_eq!(code, 400, "{v}");
    assert!(v["error"].as_str().unwrap().contains("is of hello"), "{v}");

    // A gated env waits for the approver; nothing is sent.
    let (code, v) = deploy(&w, "prod-hello", b["id"].as_i64().unwrap());
    assert_eq!((code, v["state"].as_str()), (202, Some("waiting_approval")), "{v}");
    assert!(!w.gated_app.join("current").exists());
}

fn b64(b: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

/// A request to the web socket, as nginx would pass it on after the sign-in.
fn web(w: &World, method: &str, path: &str, body: Option<&str>, user: &str, same_origin: bool) -> (u16, String) {
    let mut s = UnixStream::connect(&w.web).unwrap();
    let body = body.unwrap_or("");
    let fetch = if same_origin { format!("Sec-Fetch-Site: same-origin\r\nOrigin: {ORIGIN}\r\n") } else { "Sec-Fetch-Site: cross-site\r\nOrigin: https://evil.example\r\n".into() };
    write!(
        s,
        "{method} {path} HTTP/1.1\r\nHost: g\r\nConnection: close\r\nRemote-User: {user}\r\n{fetch}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let out = answer::answer(&mut s);
    (out[9..12].parse().unwrap(), out)
}

/// The value of `data-<name>="..."` in a page.
fn attr(html: &str, name: &str) -> String {
    let k = format!("data-{name}=\"");
    let i = html.find(&k).unwrap_or_else(|| panic!("no data-{name} in page")) + k.len();
    html[i..].split('"').next().unwrap().to_string()
}

/// The credential id of the test's software passkey (16 bytes, base64url).
const CRED: &str = "CQkJCQkJCQkJCQkJCQkJCQ";

fn cbor_bytes(b: &[u8]) -> Vec<u8> {
    let mut o = vec![];
    match b.len() {
        n if n < 24 => o.push(0x40 | n as u8),
        n if n < 256 => o.extend([0x58, n as u8]),
        n => {
            o.push(0x59);
            o.extend((n as u16).to_be_bytes());
        }
    }
    o.extend_from_slice(b);
    o
}

/// What an authenticator returns from `navigator.credentials.create` ("none" attestation).
fn attestation(key: &p256::ecdsa::SigningKey) -> Vec<u8> {
    attestation_for(key, [9u8; 16])
}

fn attestation_for(key: &p256::ecdsa::SigningKey, cred: [u8; 16]) -> Vec<u8> {
    use sha2::Digest;
    let pt = key.verifying_key().to_sec1_point(false);
    let (x, y) = (&pt.as_bytes()[1..33], &pt.as_bytes()[33..65]);
    let mut cose = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21];
    cose.extend(cbor_bytes(x));
    cose.push(0x22);
    cose.extend(cbor_bytes(y));
    let mut auth = sha2::Sha256::digest(b"greenshank.example.com").to_vec();
    auth.push(0x45);
    auth.extend([0, 0, 0, 0]);
    auth.extend([0u8; 16]);
    auth.extend(16u16.to_be_bytes());
    auth.extend(cred);
    auth.extend(cose);
    let mut o = vec![0xa3, 0x63, b'f', b'm', b't', 0x64, b'n', b'o', b'n', b'e', 0x67, b'a', b't', b't', b'S', b't', b'm', b't', 0xa0];
    o.extend([0x68, b'a', b'u', b't', b'h', b'D', b'a', b't', b'a']);
    o.extend(cbor_bytes(&auth));
    o
}

/// Register the world's passkey through the web page, with a one-time code from the CLI.
fn register_key(w: &World) -> (u16, String) {
    let (_, v) = call(&w.sock, "POST", "/v1/passkey-code", None);
    // As iOS would type it: first letter capitalised.
    let mut code = v["code"].as_str().unwrap().to_string();
    code.replace_range(..1, &code[..1].to_uppercase());
    let (code_check, out) = web(w, "POST", "/passkeys/code", Some(&format!(r#"{{"code":"{code}"}}"#)), "alice", true);
    assert_eq!(code_check, 200, "the code check doesn't care about case: {out}");
    let (_, page) = web(w, "GET", "/passkeys", None, "alice", true);
    let (_, client, _) = touch(&w.key, &attr(&page, "challenge"), "webauthn.create");
    let spki = {
        use p256::pkcs8::EncodePublicKey;
        w.key.verifying_key().to_public_key_der().unwrap().as_bytes().to_vec()
    };
    let body = format!(
        r#"{{"name":"test key","credential_id":"{CRED}","client_data_json":"{client}","attestation_object":"{}","public_key":"{}","code":"{code}"}}"#,
        b64(&attestation(&w.key)),
        b64(&spki)
    );
    web(w, "POST", "/passkeys", Some(&body), "alice", true)
}

fn sha_b64(text: &str) -> String {
    use sha2::Digest;
    b64(&sha2::Sha256::digest(text.as_bytes()))
}

/// What a browser and authenticator produce for `navigator.credentials.get` over `challenge`.
fn touch(key: &p256::ecdsa::SigningKey, challenge: &str, kind: &str) -> (String, String, String) {
    use p256::ecdsa::signature::Signer;
    use sha2::Digest;
    let client = format!(r#"{{"type":"{kind}","challenge":"{challenge}","origin":"{ORIGIN}","crossOrigin":false}}"#);
    let mut auth = sha2::Sha256::digest(b"greenshank.example.com").to_vec();
    auth.extend_from_slice(&[0x05, 0, 0, 0, 0]);
    let mut signed = auth.clone();
    signed.extend_from_slice(&sha2::Sha256::digest(client.as_bytes()));
    let sig: p256::ecdsa::Signature = key.sign(&signed);
    (b64(&auth), b64(client.as_bytes()), b64(sig.to_der().as_bytes()))
}

#[test]
fn the_web_page_refuses_strangers_and_cross_site_changes() {
    let w = world();
    assert_eq!(web(&w, "GET", "/", None, "mallory", true).0, 403);
    assert_eq!(web(&w, "GET", "/", None, "", true).0, 403);
    let (code, page) = web(&w, "GET", "/", None, "alice", true);
    assert_eq!(code, 200);
    assert!(page.contains("cache-control: no-store") && page.contains("content-security-policy"), "{page}");
    assert!(page.contains("Nothing needs you"), "{page}");
    assert_eq!(web(&w, "POST", "/passkeys", Some("{}"), "alice", false).0, 403, "cross-site POST");
    assert_eq!(web(&w, "GET", "/healthz", None, "", false).0, 200);
}

#[test]
fn register_a_passkey_then_approve_a_gated_deploy_end_to_end() {
    let w = world();
    // 1. Register the passkey on the web page: without the CLI's code it is refused.
    let (_, page) = web(&w, "GET", "/passkeys", None, "alice", true);
    let (_, client, _) = touch(&w.key, &attr(&page, "challenge"), "webauthn.create");
    let no_code = format!(r#"{{"name":"x","credential_id":"{CRED}","client_data_json":"{client}","attestation_object":"{}","public_key":"AA"}}"#, b64(&attestation(&w.key)));
    assert_eq!(web(&w, "POST", "/passkeys", Some(&no_code), "alice", true).0, 400);
    let (code, out) = register_key(&w);
    assert_eq!(code, 200, "{out}");
    assert!(out.contains("es256:") && out.contains("fingerprint"), "the page shows the key to pin: {out}");

    // 2. An agent asks; the deploy waits for the approver.
    let b = build(&w, "v1");
    let (_, v) = deploy(&w, "prod-hello", b["id"].as_i64().unwrap());
    let id = v["id"].as_i64().unwrap();

    // 3. The approval page prepares the statement (asking the target) and shows its hash.
    let (code, page) = web(&w, "GET", &format!("/d/{id}"), None, "alice", true);
    assert_eq!(code, 200);
    assert!(page.contains("Approve with passkey") && page.contains("target_seq=1"), "{page}");
    assert!(page.contains("What changed") && page.contains("v1"), "the release's changes are shown: {page}");
    let challenge = attr(&page, "challenge");

    // A touch for some other text is refused, and so is an unregistered key.
    let (a, c, s) = touch(&w.key, &attr(&page, "reject-challenge"), "webauthn.get");
    let wrong = format!(r#"{{"credential_id":"{CRED}","authenticator_data":"{a}","client_data_json":"{c}","signature":"{s}"}}"#);
    assert_eq!(web(&w, "POST", &format!("/d/{id}/approve"), Some(&wrong), "alice", true).0, 400);
    let (a, c, s) = touch(&w.key, &challenge, "webauthn.get");
    let unknown = format!(r#"{{"credential_id":"bm9wZQ","authenticator_data":"{a}","client_data_json":"{c}","signature":"{s}"}}"#);
    assert_eq!(web(&w, "POST", &format!("/d/{id}/approve"), Some(&unknown), "alice", true).0, 400);

    // Another deploy reaches the same machine after the page loaded: approving now would
    // send a statement the machine would refuse, so the server says reload instead.
    let b0 = build(&w, "v1");
    let (_, other) = deploy(&w, "build1-hello", b0["id"].as_i64().unwrap());
    assert_eq!(other["outcome"], "deployed");
    let stale = format!(r#"{{"credential_id":"{CRED}","authenticator_data":"{a}","client_data_json":"{c}","signature":"{s}"}}"#);
    let (code, out) = web(&w, "POST", &format!("/d/{id}/approve"), Some(&stale), "alice", true);
    assert_eq!(code, 409, "{out}");
    assert!(out.contains("reload"), "{out}");
    let (code, page) = web(&w, "GET", &format!("/d/{id}"), None, "alice", true);
    assert_eq!(code, 200);
    assert!(page.contains("target_seq=2"), "the page prepared a fresh statement: {page}");
    let (a, c, s) = touch(&w.key, &attr(&page, "challenge"), "webauthn.get");

    // 4. The approver approves. The target checks the passkey itself and installs.
    let good = format!(r#"{{"credential_id":"{CRED}","authenticator_data":"{a}","client_data_json":"{c}","signature":"{s}"}}"#);
    let (code, out) = web(&w, "POST", &format!("/d/{id}/approve"), Some(&good), "alice", true);
    assert_eq!(code, 200, "{out}");
    let d = wait_for(&w, "deployments", id);
    assert_eq!(d["outcome"], "deployed", "{d}");
    assert_eq!(std::fs::read_link(w.gated_app.join("current")).unwrap(), Path::new("releases/v1-2"));
    // The same approval can't be used twice.
    assert_ne!(web(&w, "POST", &format!("/d/{id}/approve"), Some(&good), "alice", true).0, 200);
}

/// A passkey made on a desktop waits; the phone's touch of a known key approves it;
/// the add-key goes to each gated machine's receiver, which hands it to its root helper.
#[test]
fn a_new_passkey_is_approved_from_the_phone() {
    let w = world();
    assert_eq!(register_key(&w).0, 200);
    // The desktop makes a second key.
    let desk = p256::ecdsa::SigningKey::from_slice(&[8u8; 32]).unwrap();
    let cred2 = b64(&[8u8; 16]);
    let (_, page) = web(&w, "GET", "/passkeys", None, "alice", true);
    assert!(page.contains("phoneBtn") && page.contains("data-pending-url=\"/passkeys/pending\""), "{page}");
    let (_, client, _) = touch(&desk, &attr(&page, "challenge"), "webauthn.create");
    let spki = {
        use p256::pkcs8::EncodePublicKey;
        desk.verifying_key().to_public_key_der().unwrap().as_bytes().to_vec()
    };
    let body = format!(
        r#"{{"name":"Desk1 <desk>","credential_id":"{cred2}","client_data_json":"{client}","attestation_object":"{}","public_key":"{}"}}"#,
        b64(&attestation_for(&desk, [8u8; 16])),
        b64(&spki)
    );
    let (code, out) = web(&w, "POST", "/passkeys/pending", Some(&body), "alice", true);
    assert_eq!(code, 200, "{out}");
    let v: serde_json::Value = serde_json::from_str(out.split_once("\r\n\r\n").unwrap().1).unwrap();
    let id = v["id"].as_str().unwrap().to_string();
    // Not added yet; the overview asks the approver.
    let registered = |w: &World| web(w, "GET", "/passkeys", None, "alice", true).1.matches(">Registered<").count();
    assert_eq!(registered(&w), 1);
    let (_, over) = web(&w, "GET", "/", None, "alice", true);
    assert!(over.contains("Add passkey Desk1 desk") && over.contains(&format!("/passkeys/p/{id}")), "{over}");
    // The phone's page; a touch by the new key itself (unknown to the server) is refused.
    let (code, phone) = web(&w, "GET", &format!("/passkeys/p/{id}"), None, "alice", true);
    assert_eq!(code, 200, "{phone}");
    let challenge = attr(&phone, "challenge");
    let (a, c, s) = touch(&desk, &challenge, "webauthn.get");
    let own = format!(r#"{{"credential_id":"{cred2}","authenticator_data":"{a}","client_data_json":"{c}","signature":"{s}"}}"#);
    assert_eq!(web(&w, "POST", &format!("/passkeys/p/{id}/approve"), Some(&own), "alice", true).0, 400);
    // The phone's key approves it.
    let (a, c, s) = touch(&w.key, &challenge, "webauthn.get");
    let good = format!(r#"{{"credential_id":"{CRED}","authenticator_data":"{a}","client_data_json":"{c}","signature":"{s}"}}"#);
    let (code, out) = web(&w, "POST", &format!("/passkeys/p/{id}/approve"), Some(&good), "alice", true);
    assert_eq!(code, 200, "{out}");
    assert!(out.contains("is added on every gated machine"), "{out}");
    // The server knows it now; the machine's helper got exactly the signed add-key.
    assert_eq!(registered(&w), 2);
    let sent: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(w.root.join("run/addkey.json")).unwrap()).unwrap();
    let add = gshank_statement::AddKey::parse(sent["statement"].as_str().unwrap()).unwrap();
    assert_eq!((add.name.as_str(), add.origin.as_str()), ("Desk1 desk", ORIGIN));
    assert_eq!(add.key, format!("es256:{}", b64(&spki)));
    assert_eq!(sent["approval"]["signature"].as_str(), Some(s.as_str()));
    let (_, st) = web(&w, "GET", &format!("/passkeys/p/{id}/state"), None, "alice", true);
    assert!(st.contains("\"approved\":true"), "{st}");
}

#[test]
fn the_build_page_follows_only_a_running_build() {
    let w = world();
    let b = build(&w, "v1");
    let id = b["id"].as_i64().unwrap();
    let (code, page) = web(&w, "GET", &format!("/b/{id}"), None, "alice", true);
    assert_eq!(code, 200);
    assert!(!page.contains("data-live-url"), "a finished build isn't followed: {page}");
    let (code, out) = web(&w, "GET", &format!("/b/{id}/log"), None, "alice", true);
    assert_eq!(code, 200, "{out}");
    let v: serde_json::Value = serde_json::from_str(out.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(v["state"], "finished");
    assert!(v["log"].as_str().unwrap().contains("test"), "{v}");
    assert_eq!(web(&w, "GET", "/b/999999/log", None, "alice", true).0, 404);
}

/// Writes the real pages, with sample data, for a visual check (only when
/// GSHANK_DUMP_UI=<dir> is set): a live the build host release and a gated deploy waiting.
#[test]
fn dump_pages_for_a_visual_check() {
    let Some(dir) = std::env::var_os("GSHANK_DUMP_UI").map(PathBuf::from) else { return };
    let w = world();
    let b1 = build(&w, "v1");
    deploy(&w, "build1-hello", b1["id"].as_i64().unwrap());
    std::fs::write(w.repo.join("version"), "v2").unwrap();
    git(&w.repo, &["commit", "-qam", "v2"]);
    let b2 = build(&w, "v2");
    deploy(&w, "build1-hello", b2["id"].as_i64().unwrap());
    let (_, v) = deploy(&w, "prod-hello", b2["id"].as_i64().unwrap());
    let id = v["id"].as_i64().unwrap();
    // Register the passkey so the approval page shows its buttons.
    register_key(&w);
    std::fs::create_dir_all(dir.join("static")).unwrap();
    for (name, path) in [
        ("overview", "/".to_string()),
        ("approve", format!("/d/{id}")),
        ("deploys", "/deploys".into()),
        ("builds", "/builds".into()),
        ("build", format!("/b/{}", b2["id"])),
        ("passkeys", "/passkeys".into()),
    ] {
        let (_, out) = web(&w, "GET", &path, None, "alice", true);
        let html = out.split_once("\r\n\r\n").unwrap().1.replace("/static/", "static/");
        std::fs::write(dir.join(format!("{name}.html")), html).unwrap();
    }
    for f in ["plain.css", "plain.js", "app.css", "app.js"] {
        let (_, out) = web(&w, "GET", &format!("/static/{f}"), None, "alice", true);
        std::fs::write(dir.join("static").join(f), out.split_once("\r\n\r\n").unwrap().1).unwrap();
    }
}

#[test]
fn same_build_must_be_healthy_on_the_other_env_first() {
    let w = world();
    assert_eq!(register_key(&w).0, 200);
    let needs = |env: &str, on: &str| call(&w.sock, "POST", &format!("/v1/envs/{env}/needs"), Some(&format!(r#"{{"same_build_on":{on}}}"#)));

    // Setting the rule is checked: an unknown env, itself, and a loop are all refused.
    assert_eq!(needs("prod-hello", "\"nope\"").0, 404, "no such env");
    assert_eq!(needs("prod-hello", "\"prod-hello\"").0, 400, "an env can't need itself");

    // v1 is requested for prod before any rule is set, so it waits for approval.
    let b1 = build(&w, "v1");
    let (_, v) = deploy(&w, "prod-hello", b1["id"].as_i64().unwrap());
    let id = v["id"].as_i64().unwrap();
    assert_eq!(v["state"].as_str(), Some("waiting_approval"), "{v}");

    // Now the rule arrives: v1 isn't healthy on build1-hello, so the page says not met.
    assert_eq!(needs("prod-hello", "\"build1-hello\"").0, 200);
    assert_eq!(needs("build1-hello", "\"prod-hello\"").0, 400, "a loop is refused");
    let (code, page) = web(&w, "GET", &format!("/d/{id}"), None, "alice", true);
    assert_eq!(code, 200);
    assert!(page.contains("Needs the same build healthy on build1-hello") && page.contains("not met"), "{page}");

    // The approver may still approve (the rule guards against mistakes, and the page says so),
    // but the rule is checked again just before sending, so the worker refuses to send.
    let (a, c, s) = touch(&w.key, &attr(&page, "challenge"), "webauthn.get");
    let good = format!(r#"{{"credential_id":"{CRED}","authenticator_data":"{a}","client_data_json":"{c}","signature":"{s}"}}"#);
    let (code, out) = web(&w, "POST", &format!("/d/{id}/approve"), Some(&good), "alice", true);
    assert_eq!(code, 200, "{out}");
    let d = wait_for(&w, "deployments", id);
    assert_eq!(d["outcome"].as_str(), Some("not_sent"), "{d}");
    assert!(d["message"].as_str().unwrap().contains("v1 hasn't been deployed healthy to build1-hello yet"), "{d}");

    // The same build, once healthy on build1-hello, is allowed, and the flag is met.
    let (_, d) = deploy(&w, "build1-hello", b1["id"].as_i64().unwrap());
    assert_eq!(d["outcome"].as_str(), Some("deployed"), "{d}");
    let (_, v) = deploy(&w, "prod-hello", b1["id"].as_i64().unwrap());
    assert_eq!(v["state"].as_str(), Some("waiting_approval"), "{v}");
    let (code, page) = web(&w, "GET", &format!("/d/{}", v["id"]), None, "alice", true);
    assert_eq!(code, 200);
    assert!(page.contains("Needs the same build healthy on build1-hello") && page.contains("met (deployed") && page.contains("reported by Greenshank"), "{page}");

    // A different build that was healthy on build1-hello doesn't count for v3.
    std::fs::write(w.repo.join("version"), "v2").unwrap();
    git(&w.repo, &["commit", "-qam", "v2"]);
    let b2 = build(&w, "v2");
    let (_, d) = deploy(&w, "build1-hello", b2["id"].as_i64().unwrap());
    assert_eq!(d["outcome"].as_str(), Some("deployed"), "{d}");
    std::fs::write(w.repo.join("version"), "v3").unwrap();
    git(&w.repo, &["commit", "-qam", "v3"]);
    let b3 = build(&w, "v3");
    let (code, v) = deploy(&w, "prod-hello", b3["id"].as_i64().unwrap());
    assert_eq!(code, 409, "{v}");
    assert!(v["error"].as_str().unwrap().contains("v3 hasn't been deployed healthy to build1-hello yet"), "{v}");

    // Lifting the rule lets v3 through.
    assert_eq!(needs("prod-hello", "null").0, 200);
    let (_, v) = deploy(&w, "prod-hello", b3["id"].as_i64().unwrap());
    assert_eq!(v["state"].as_str(), Some("waiting_approval"), "{v}");
    // (A non-owner can't set the rule either, but this harness's CLI socket knows one user
    // only, alice, who is the owner; owner-only is the same `not_owner` guard as every
    // other owner route.)
}

#[test]
fn an_env_can_need_another_env_at_least_a_build() {
    let w = world();
    assert_eq!(register_key(&w).0, 200);
    let needs_at_least = |env: &str, on: &str| call(&w.sock, "POST", &format!("/v1/envs/{env}/needs"), Some(&format!(r#"{{"at_least":{on}}}"#)));

    let b1 = build(&w, "v1");
    std::fs::write(w.repo.join("version"), "v2").unwrap();
    git(&w.repo, &["commit", "-qam", "v2"]);
    let b2 = build(&w, "v2");
    let (bid1, bid2) = (b1["id"].as_i64().unwrap(), b2["id"].as_i64().unwrap());

    // The floor is b2: a deploy to prod-hello needs build1-hello to be running build bid2 or newer.
    let (code, v) = needs_at_least("prod-hello", &format!(r#"{{"env":"build1-hello","build":{bid2}}}"#));
    assert_eq!(code, 200, "{v}");
    assert_eq!(v["needs_at_least"], serde_json::json!({"env":"build1-hello","build":bid2}), "{v}");
    // The permanent audit row says which gate was set.
    let (_, audit) = call(&w.sock, "GET", "/v1/audit?limit=100", None);
    assert!(audit.to_string().contains(&format!(r#"at_least={{\"build\":{bid2},\"env\":\"build1-hello\"}}"#)), "{audit}");

    // Refused before the other env runs a new enough build: nothing at all, then v1 only.
    let (code, v) = deploy(&w, "prod-hello", bid1);
    assert_eq!(code, 409, "{v}");
    assert!(v["error"].as_str().unwrap().contains("build1-hello has nothing running; this needs build"), "{v}");
    let (_, d) = deploy(&w, "build1-hello", bid1);
    assert_eq!(d["outcome"].as_str(), Some("deployed"), "{d}");
    let (code, v) = deploy(&w, "prod-hello", bid1);
    assert_eq!(code, 409, "{v}");
    assert!(v["error"].as_str().unwrap().contains(&format!("build1-hello is running build {bid1} (v1); this needs build {bid2} or newer")), "{v}");

    // A rolled-back deploy doesn't count as live: make v3 ship a version file its health
    // check can't report, deploy it to build1-hello, and it rolls back, so v2 is still what
    // is live there. This happens before the prod ask, so the ask's statement is prepared
    // for the machine as it is now.
    let (_, d) = deploy(&w, "build1-hello", bid2);
    assert_eq!(d["outcome"].as_str(), Some("deployed"), "{d}");
    std::fs::write(w.repo.join("version"), "broken").unwrap();
    git(&w.repo, &["commit", "-qam", "broken version file"]);
    let b3 = build(&w, "v3");
    let bid3 = b3["id"].as_i64().unwrap();
    let (_, d) = deploy(&w, "build1-hello", bid3);
    assert_eq!(d["outcome"].as_str(), Some("rolled_back"), "{d}");

    // Allowed after: v2 running is new enough for the v2 floor, and the page says the flag
    // is met.
    let (_, v) = deploy(&w, "prod-hello", bid2);
    assert_eq!(v["state"].as_str(), Some("waiting_approval"), "{v}");
    let id = v["id"].as_i64().unwrap();
    let (code, page) = web(&w, "GET", &format!("/d/{id}"), None, "alice", true);
    assert_eq!(code, 200);
    assert!(
        page.contains(&format!("Needs build {bid2} or newer running on build1-hello")) && page.contains(&format!("met (running build {bid2} (v2), reported by Greenshank)")),
        "{page}"
    );

    // Raise the floor to v3: fresh prod deploys are refused on v2 (the rolled-back v3
    // attempt is not live), the pending one's page says not met, and the rule is checked
    // again just before sending, so even an approval can't get it through.
    assert_eq!(needs_at_least("prod-hello", &format!(r#"{{"env":"build1-hello","build":{bid3}}}"#)).0, 200);
    let (code, v) = deploy(&w, "prod-hello", bid3);
    assert_eq!(code, 409, "{v}");
    assert!(v["error"].as_str().unwrap().contains(&format!("build1-hello is running build {bid2} (v2); this needs build {bid3} or newer")), "{v}");
    let (code, page) = web(&w, "GET", &format!("/d/{id}"), None, "alice", true);
    assert_eq!(code, 200);
    assert!(
        page.contains(&format!("Needs build {bid3} or newer running on build1-hello"))
            && page.contains(&format!("not met (build1-hello is running build {bid2} (v2); this needs build {bid3} or newer)")),
        "{page}"
    );
    let (a, c, s) = touch(&w.key, &attr(&page, "challenge"), "webauthn.get");
    let good = format!(r#"{{"credential_id":"{CRED}","authenticator_data":"{a}","client_data_json":"{c}","signature":"{s}"}}"#);
    let (code, out) = web(&w, "POST", &format!("/d/{id}/approve"), Some(&good), "alice", true);
    assert_eq!(code, 200, "{out}");
    let d = wait_for(&w, "deployments", id);
    assert_eq!(d["outcome"].as_str(), Some("not_sent"), "{d}");
    assert!(d["message"].as_str().unwrap().contains(&format!("build1-hello is running build {bid2} (v2); this needs build {bid3} or newer")), "{d}");

    // Setting a floor from a build of a different project is refused, and so are a build
    // that doesn't exist, an unknown env, and gating on itself.
    let repo2 = make_other_repo(w._d.path());
    let body = format!(r#"{{"name":"other","repo":"{}"}}"#, repo2.display());
    assert_eq!(call(&w.sock, "POST", "/v1/projects", Some(&body)).0, 201);
    let commit = git(&repo2, &["rev-parse", "HEAD"]);
    let (code, v) = call(&w.sock, "POST", "/v1/builds", Some(&format!(r#"{{"project":"other","commit":"{commit}","release":"w1"}}"#)));
    assert_eq!(code, 202, "{v}");
    let b4 = wait_for(&w, "builds", v["id"].as_i64().unwrap());
    assert_eq!(b4["ok"], true, "{b4}");
    let (code, v) = needs_at_least("prod-hello", &format!(r#"{{"env":"build1-hello","build":{}}}"#, b4["id"].as_i64().unwrap()));
    assert_eq!(code, 400, "{v}");
    assert!(v["error"].as_str().unwrap().contains("not a successful build of build1-hello's project hello"), "{v}");
    assert_eq!(needs_at_least("prod-hello", r#"{"env":"nope","build":1}"#).0, 404, "no such env");
    assert_eq!(needs_at_least("prod-hello", r#"{"env":"prod-hello","build":1}"#).0, 400, "an env can't gate itself");
    assert_eq!(needs_at_least("prod-hello", r#"{"env":"build1-hello","build":99999}"#).0, 400, "no such build");

    // Lifting the rule lets the deploy through again.
    assert_eq!(needs_at_least("prod-hello", "null").0, 200);
    let (_, v) = deploy(&w, "prod-hello", bid3);
    assert_eq!(v["state"].as_str(), Some("waiting_approval"), "{v}");
    // (A non-owner can't set the rule either, but this harness's CLI socket knows one user
    // only, alice, who is the owner; owner-only is the same `not_owner` guard as every
    // other owner route, as with the same-build rule.)
}

#[test]
fn a_deploy_can_be_rejected_even_when_its_machine_is_unreachable() {
    let w = world();
    assert_eq!(register_key(&w).0, 200);
    let b = build(&w, "v1");
    // A gated env the target doesn't know: the page can't prepare it, but reject still works.
    call(&w.sock, "POST", "/v1/envs", Some(r#"{"name":"ghost","host":"build1","project":"hello","app":"hello","gated":true}"#));
    let (_, v) = deploy(&w, "ghost", b["id"].as_i64().unwrap());
    let id = v["id"].as_i64().unwrap();
    let (code, page) = web(&w, "GET", &format!("/d/{id}"), None, "alice", true);
    assert_eq!(code, 200);
    assert!(page.contains("Nothing was sent") && page.contains("rejectBtn"), "{page}");
    let (_, d) = call(&w.sock, "GET", &format!("/v1/deployments/{id}"), None);
    let text = format!("greenshank-reject/1\ndeployment={id}\nrelease={}\nartifact={}\n", d["release"].as_str().unwrap(), d["artifact"].as_str().unwrap());
    assert_eq!(attr(&page, "reject-challenge"), sha_b64(&text));
    let (a, c, s) = touch(&w.key, &sha_b64(&text), "webauthn.get");
    let body = format!(r#"{{"credential_id":"{CRED}","authenticator_data":"{a}","client_data_json":"{c}","signature":"{s}"}}"#);
    let (code, out) = web(&w, "POST", &format!("/d/{id}/reject"), Some(&body), "alice", true);
    assert_eq!(code, 200, "{out}");
    assert_eq!(call(&w.sock, "GET", &format!("/v1/deployments/{id}"), None).1["outcome"], "rejected");
}

#[test]
fn the_guard_refuses_duplicate_users_and_same_site_subresources() {
    let w = world();
    let mut s = UnixStream::connect(&w.web).unwrap();
    write!(s, "GET / HTTP/1.1\r\nHost: g\r\nConnection: close\r\nRemote-User: alice\r\nRemote-User: mallory\r\n\r\n").unwrap();
    let out = answer::answer(&mut s);
    assert!(out.starts_with("HTTP/1.1 403"), "{out}");
    let mut s = UnixStream::connect(&w.web).unwrap();
    write!(
        s,
        "GET /passkeys HTTP/1.1\r\nHost: g\r\nConnection: close\r\nRemote-User: alice\r\nSec-Fetch-Site: same-site\r\nSec-Fetch-Mode: no-cors\r\nSec-Fetch-Dest: image\r\n\r\n"
    )
    .unwrap();
    let out = answer::answer(&mut s);
    assert!(out.starts_with("HTTP/1.1 403"), "an image from another app is refused: {out}");
    let mut s = UnixStream::connect(&w.web).unwrap();
    write!(s, "HEAD /healthz HTTP/1.1\r\nHost: g\r\nConnection: close\r\n\r\n").unwrap();
    let out = answer::answer(&mut s);
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
}

#[test]
fn the_one_time_code_dies_after_five_wrong_guesses() {
    let w = world();
    let (_, v) = call(&w.sock, "POST", "/v1/passkey-code", None);
    let code = v["code"].as_str().unwrap().to_string();
    let spki = {
        use p256::pkcs8::EncodePublicKey;
        w.key.verifying_key().to_public_key_der().unwrap().as_bytes().to_vec()
    };
    let attempt = |guess: &str| {
        let (_, page) = web(&w, "GET", "/passkeys", None, "alice", true);
        let (_, client, _) = touch(&w.key, &attr(&page, "challenge"), "webauthn.create");
        let body = format!(
            r#"{{"name":"k","credential_id":"{CRED}","client_data_json":"{client}","attestation_object":"{}","public_key":"{}","code":"{guess}"}}"#,
            b64(&attestation(&w.key)),
            b64(&spki)
        );
        web(&w, "POST", "/passkeys", Some(&body), "alice", true).0
    };
    let (_, out) = web(&w, "POST", "/passkeys/code", Some(r#"{"code":"wrongcod"}"#), "alice", true);
    assert!(out.contains("4 tries left"), "{out}");
    for _ in 0..4 {
        assert_eq!(attempt("wrongcod"), 400);
    }
    assert_eq!(attempt(&code), 400, "the right code no longer works after 5 misses");
}

#[test]
fn lock_and_unlock_a_gated_machine_from_the_page() {
    let w = world();
    assert_eq!(register_key(&w).0, 200);
    let sign = |path: &str, challenge: &str| {
        let (a, c, s) = touch(&w.key, challenge, "webauthn.get");
        let body = format!(r#"{{"credential_id":"{CRED}","authenticator_data":"{a}","client_data_json":"{c}","signature":"{s}"}}"#);
        web(&w, "POST", path, Some(&body), "alice", true)
    };
    let json = |out: &str| -> serde_json::Value { serde_json::from_str(out.split_once("\r\n\r\n").unwrap().1).unwrap() };

    // A lock needs a reason.
    let (code, _) = web(&w, "POST", "/locks/prepare", Some(r#"{"env":"prod-hello","action":"lock","reason":"","hours":24}"#), "alice", true);
    assert_eq!(code, 400);
    // Prepare, then sign: the machine checks the passkey itself and locks.
    let (code, out) = web(&w, "POST", "/locks/prepare", Some(r#"{"env":"prod-hello","action":"lock","reason":"clean-run period","hours":24}"#), "alice", true);
    assert_eq!(code, 200, "{out}");
    let p = json(&out);
    assert!(p["statement"].as_str().unwrap().starts_with("greenshank-lock/1\n"));
    let id = p["id"].as_str().unwrap();
    // A touch over something else is refused before anything is sent.
    assert_eq!(sign(&format!("/locks/{id}/apply"), &sha_b64("something else")).0, 400);
    let (code, out) = sign(&format!("/locks/{id}/apply"), p["challenge"].as_str().unwrap());
    assert_eq!(code, 200, "{out}");
    let (code, out) = sign(&format!("/locks/{id}/apply"), p["challenge"].as_str().unwrap());
    assert_eq!(code, 400);
    assert!(out.contains("already used"), "{out}");
    let (_, page) = web(&w, "GET", "/locks", None, "alice", true);
    assert!(page.contains("Locked") && page.contains("clean-run period") && page.contains("Prepare unlock"), "{page}");

    // Filling the prepared-statement list doesn't stop a real lock change.
    for _ in 0..17 {
        web(&w, "POST", "/locks/prepare", Some(r#"{"env":"prod-hello","action":"lock","reason":"noise","hours":1}"#), "alice", true);
    }
    // An unlock for a lock other than the one shown is refused.
    let (code, out) = web(&w, "POST", "/locks/prepare", Some(r#"{"env":"prod-hello","action":"unlock","lock_seq":99}"#), "alice", true);
    assert_eq!(code, 400);
    assert!(out.contains("changed since this page loaded"), "{out}");

    // Unlock names the lock in place and clears it.
    let (code, out) = web(&w, "POST", "/locks/prepare", Some(r#"{"env":"prod-hello","action":"unlock","lock_seq":1}"#), "alice", true);
    assert_eq!(code, 200, "{out}");
    let p = json(&out);
    assert!(p["statement"].as_str().unwrap().contains("lock_seq=1\n"), "{p}");
    let (code, out) = sign(&format!("/locks/{}/apply", p["id"].as_str().unwrap()), p["challenge"].as_str().unwrap());
    assert_eq!(code, 200, "{out}");
    let (_, page) = web(&w, "GET", "/locks", None, "alice", true);
    assert!(page.contains("Not locked"), "{page}");
}

#[test]
fn a_renamed_repo_is_repointed_and_builds_from_the_new_url() {
    let w = world();
    // Tags are built by themselves, and v0 was seen in the old repo.
    git(&w.repo, &["tag", "v0"]);
    assert_eq!(call(&w.sock, "POST", "/v1/projects/hello/release-tags", Some(r#"{"pattern":"v*"}"#)).0, 200);
    wait_until("the first look at the tags", || projects(&w)[0]["tags_baselined"] == true);
    // The repo is renamed (mon -> mon-ops): the old URL is gone.
    let moved = w._d.path().join("hello-ops");
    std::fs::rename(&w.repo, &moved).unwrap();
    let commit = git(&moved, &["rev-parse", "HEAD"]);
    let start = |release: &str| {
        let (code, v) = call(&w.sock, "POST", "/v1/builds", Some(&format!(r#"{{"project":"hello","commit":"{commit}","release":"{release}"}}"#)));
        assert_eq!(code, 202, "{v}");
        wait_for(&w, "builds", v["id"].as_i64().unwrap())
    };
    assert_eq!(start("r1")["ok"], false, "the old URL no longer fetches");

    let body = format!(r#"{{"repo":"{}"}}"#, moved.display());
    let (code, v) = call(&w.sock, "POST", "/v1/projects/hello/repo", Some(&body));
    assert_eq!(code, 200, "{v}");
    assert_eq!(v["was"], w.repo.display().to_string());
    assert_eq!(projects(&w)[0]["repo"], moved.display().to_string());
    // The new repo's tags are looked at afresh: recorded, not built, not "moved".
    assert_eq!(projects(&w)[0]["tags_baselined"], false);
    git(&moved, &["tag", "v9"]);
    assert_eq!(call(&w.sock, "POST", "/v1/poll", None).0, 202);
    wait_until("the new repo's tags recorded", || projects(&w)[0]["tags_baselined"] == true);
    let b = start("r2");
    assert_eq!(b["ok"], true, "{b}");
    let audit = call(&w.sock, "GET", "/v1/audit?limit=1000", None).1.to_string();
    assert!(audit.contains(&format!("repo {} -> {}", w.repo.display(), moved.display())), "{audit}");
    assert!(!audit.contains("tag moved"), "{audit}");
    let releases: Vec<_> = builds(&w).iter().map(|b| b["release"].as_str().unwrap_or("").to_string()).collect();
    assert_eq!(releases.iter().filter(|r| r.starts_with('v')).count(), 0, "no tag built by itself: {releases:?}");

    // Checked as `project add` checks: no credentials, no option-like URL, a known project,
    // and nothing else in the body.
    let refused = |p: &str, b: &str| call(&w.sock, "POST", &format!("/v1/projects/{p}/repo"), Some(b)).0;
    assert_eq!(refused("hello", r#"{"repo":"https://user:tok@github.com/a/b.git"}"#), 400);
    assert_eq!(refused("hello", r#"{"repo":"--upload-pack=x"}"#), 400);
    assert_eq!(refused("hello", r#"{"repo":""}"#), 400);
    assert_eq!(refused("nope", r#"{"repo":"/x"}"#), 404);
    assert_eq!(refused("hello", r#"{"repo":"/x","name":"y"}"#), 422);
    assert_eq!(projects(&w)[0]["repo"], moved.display().to_string(), "nothing refused was written");
}
