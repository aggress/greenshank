//! The whole deploy flow on a pretend target: temp folders, and a fake root helper that
//! switches the link itself, fails installs or health checks on cue, and reports versions.

use std::io::Cursor;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use gshank_receive::serve::{Outcome, Paths, Report, serve};
use gshank_receive::state::{EnvState, Phase};
use gshank_statement::parse_time;

/// Tests run one at a time: a helper forked by one test thread briefly holds copies of every
/// open file, including another test's state lock, until it execs. (The real receiver is
/// single-threaded.)
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct Rig {
    _serial: std::sync::MutexGuard<'static, ()>,
    _d: tempfile::TempDir,
    paths: Paths,
    app: PathBuf,
}

// Sealed releases are read-only folders; open them up so the temp folder can go.
impl Drop for Rig {
    fn drop(&mut self) {
        gshank_receive::seal::remove_stale(&self.app.join("releases"));
    }
}

fn private_dir(p: &Path) {
    std::fs::create_dir_all(p).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700)).unwrap();
}

fn rig(migrates: bool) -> Rig {
    rig_with(migrates)
}

/// A rig whose receiver hands deploys to the apply unit (the test then runs `apply-run`).
fn rig_detached() -> Rig {
    rig_with(false)
}

fn rig_with(migrates: bool) -> Rig {
    let serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("recv");
    let app = d.path().join("app");
    for p in [root.join("state"), root.join("freeze"), root.join("incoming"), root.join("metrics"), root.join("run"), app.join("releases"), app.join("data")] {
        private_dir(&p);
    }
    std::fs::set_permissions(&app, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(
        root.join("envs.toml"),
        format!(
            "host = \"build1\"\napps_root = \"{}\"\n[env.build1-wiki]\napp = \"notes\"\napp_dir = \"{}\"\napp_user = \"wiki\"\nunits = [\"wiki.service\"]\ngated = false\nmigrates = {migrates}\n",
            d.path().display(),
            app.display()
        ),
    )
    .unwrap();
    let helper = d.path().join("helper.sh");
    std::fs::write(
        &helper,
        format!(
            r#"#!/bin/sh
APP='{app}'
STATE='{state}'
RUN='{run}'
case "$1" in
  switch) [ -d "$APP/releases/$3" ] || {{ echo "no such release" >&2; exit 1; }}
          ln -s "releases/$3" "$APP/.cur" && mv -T "$APP/.cur" "$APP/current"
          # Cue: the rename happened, then the helper died before saying so.
          [ -e "$APP/fail-after-switch" ] && {{ rm "$APP/fail-after-switch"; echo "killed" >&2; exit 1; }}; exit 0 ;;
  check) echo "ok state_bytes=0" ;;
  apply) rel=${{3%-*}}
         mig=false; grep -q '"migrates":true' "$APP/releases/$3/.gshank-release.json" && mig=true
         hot=false; grep -q '"hotfix":true' "$APP/releases/$3/.gshank-release.json" && hot=true
         printf '{{"env":"%s","folder":"%s","seq":%s,"release":"%s","commit":"0000000000000000000000000000000000000000","migrates":%s,"hotfix":%s}}' "$2" "$3" "$4" "$rel" "$mig" "$hot" > "$RUN/$2.json" ;;
  preflight) [ -e "$APP/releases/$3/fail-preflight" ] && {{ echo "preflight: busy" >&2; exit 1; }}; exit 0 ;;
  stop|timers) exit 0 ;;
  root-install) echo "$3" >> "$APP/root-installed"; [ -e "$APP/fail-root" ] && {{ echo "unit refused" >&2; exit 1; }}; exit 0 ;;
  root-restore) echo "$3" >> "$APP/root-restored"; exit 0 ;;
  start) [ -e "$APP/fail-start" ] && {{ echo "won't start" >&2; exit 1; }}; exit 0 ;;
  snapshot) echo "$3" ;;
  restore) touch "$APP/restored" ;;
  install) [ -e "$APP/releases/$3/fail-install" ] && {{ echo "install.sh exploded" >&2; exit 1; }}
          # Cue: the disk fills up, so the receiver's state can no longer be written.
          [ -e "$APP/releases/$3/fill-disk" ] && chmod 500 "$STATE/build1-wiki"; exit 0 ;;
  health) [ -e "$APP/releases/$3/unhealthy" ] && {{ echo "health: down" >&2; exit 1; }}
          [ -e "$APP/broken-rollback" ] && [ ! -e "$APP/releases/$3/fresh" ] && {{ echo "old release won't start" >&2; exit 1; }}
          # Like a real health.sh: it reports the version the release itself says it is.
          echo "ok version $(cat "$APP/releases/$3/version" 2>/dev/null)" ;;
  *) exit 64 ;;
esac
"#,
            app = app.display(),
            state = root.join("state").display(),
            run = root.join("run").display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();
    let paths = Paths {
        waiting: root.join("waiting"),
        live_root: d.path().join("live").display().to_string(),
        settings: root.join("envs.toml"),
        state: root.join("state"),
        freeze: root.join("freeze"),
        incoming: root.join("incoming"),
        metrics: root.join("metrics/greenshank_receiver.prom"),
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
    Rig { _serial: serial, _d: d, paths, app }
}

/// Files are "name" (content "x") or "name=content".
fn artifact(files: &[&str]) -> Vec<u8> {
    let mut b = tar::Builder::new(Vec::new());
    for f in files {
        let (name, data) = f.split_once('=').unwrap_or((f, "x"));
        let mut h = tar::Header::new_gnu();
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        b.append_data(&mut h, name, data.as_bytes()).unwrap();
    }
    zstd::encode_all(&b.into_inner().unwrap()[..], 3).unwrap()
}

fn hash(bytes: &[u8]) -> String {
    format!("blake3:{}", blake3::hash(bytes).to_hex())
}

fn statement(seq: u64, release: &str, art: &str, from: &str, hotfix: bool) -> String {
    format!(
        "greenshank-deploy/1\ntarget_seq={seq}\ndeployment={seq}\nproject=notes\nenv=build1-wiki\nhost=build1\napp=notes\nrelease={release}\ncommit=a91e3c24e3257fb6677e111ac1c179b028581415\nartifact={art}\nfrom={from}\nnot_before=2026-11-12T10:00:00Z\nnot_after=2026-11-12T10:30:00Z\nlock_override={}\nnonce=33e80f836e5904ba28c5676d6f48d894\n",
        if hotfix { "hotfix" } else { "none" }
    )
}

fn now() -> u64 {
    parse_time("2026-11-12T10:05:00Z").unwrap()
}

fn send(r: &Rig, command: &str, statement: &str, art: &[u8], declared: usize) -> Report {
    let mut input = serde_json::to_vec(&serde_json::json!({"statement": statement, "artifact_bytes": declared})).unwrap();
    input.push(b'\n');
    input.extend_from_slice(art);
    serve(&r.paths, command, &mut Cursor::new(input), now(), true)
}

/// Send a deploy and stop at the machine's reply (`accepted`, for a detached receiver).
fn deploy_only(r: &Rig, seq: u64, release: &str, files: &[&str], from: &str, hotfix: bool) -> (Report, String) {
    let version = format!("version={release}");
    let mut files = files.to_vec();
    if !files.iter().any(|f| f.starts_with("version")) {
        files.push(&version);
    }
    let a = artifact(&files);
    let h = hash(&a);
    (send(r, "deploy", &statement(seq, release, &h, from, hotfix), &a, a.len()), h)
}

/// Every release reports its own version unless the test says otherwise.
fn deploy(r: &Rig, seq: u64, release: &str, files: &[&str], from: &str, hotfix: bool) -> (Report, String) {
    let version = format!("version={release}");
    let mut files = files.to_vec();
    if !files.iter().any(|f| f.starts_with("version")) {
        files.push(&version);
    }
    let a = artifact(&files);
    let h = hash(&a);
    let rep = send(r, "deploy", &statement(seq, release, &h, from, hotfix), &a, a.len());
    // The machine's apply unit runs the accepted deploy; here, in the same process.
    if rep.outcome == Outcome::Accepted {
        return (apply_run(r), h);
    }
    (rep, h)
}

fn state(r: &Rig) -> EnvState {
    EnvState::open(&r.paths.state, "build1-wiki").unwrap()
}

fn live(r: &Rig) -> String {
    std::fs::read_link(r.app.join("current")).unwrap().display().to_string()
}

#[test]
fn healthy_deploys_then_an_unhealthy_one_rolls_back_and_locks() {
    let r = rig(false);
    let (rep, h1) = deploy(&r, 1, "v1", &["bin/app", "fresh"], "none", false);
    assert_eq!(rep.outcome, Outcome::Deployed, "{rep:?}");
    assert_eq!(live(&r), "releases/v1-1");
    // Sealed (docs/sealed-releases.md): nothing in it is writable, its manifest is root's.
    let me = gshank_receive::seal::Owner { uid: unsafe { libc::getuid() }, gid: unsafe { libc::getgid() } };
    gshank_receive::seal::check_sealed(&r.app.join("releases/v1-1"), me).unwrap();
    assert!(std::fs::write(r.app.join("releases/v1-1/bin/app"), "changed").is_err());
    assert!(!r.paths.sealing.join("build1-wiki").exists(), "the receiver's copy for root is cleared");

    let (rep, _) = deploy(&r, 2, "v2", &["bin/app", "unhealthy"], &h1, false);
    assert_eq!(rep.outcome, Outcome::RolledBack, "{rep:?}");
    assert_eq!(live(&r), "releases/v1-1", "previous release is live again");
    let s = state(&r);
    assert_eq!(s.current_hash().unwrap().as_deref(), Some(h1.as_str()));
    assert!(s.locked().unwrap().is_some_and(|l| l.until.is_none()));
    assert_eq!(s.phase().unwrap(), Phase::Idle);
    drop(s);

    // Locked: a normal deploy is refused; a healthy hotfix gets through and clears the lock.
    let (rep, _) = deploy(&r, 3, "v3", &["bin/app", "fresh"], &h1, false);
    assert_eq!(rep.outcome, Outcome::Refused, "{rep:?}");
    let (rep, _) = deploy(&r, 4, "v3", &["bin/app", "fresh"], &h1, true);
    assert_eq!(rep.outcome, Outcome::Deployed, "{rep:?}");
    assert!(state(&r).locked().unwrap().is_none());

    let metrics = std::fs::read_to_string(&r.paths.metrics).unwrap();
    assert!(metrics.contains("release=\"v3\"") && metrics.contains("greenshank_receiver_locked{env=\"build1-wiki\"} 0"), "{metrics}");
}

#[test]
fn schema_changing_apps_are_locked_in_place_not_rolled_back() {
    let r = rig(true);
    let (_, h1) = deploy(&r, 1, "v1", &["fresh"], "none", false);
    // The env locks a failed migrating release in place; this one declares a migration.
    let (rep, h2) = deploy(&r, 2, "v2", &["unhealthy", ".gshank/release.json={\"migrations\": \"adds a table\"}"], &h1, false);
    assert_eq!(rep.outcome, Outcome::LockedInPlace, "{rep:?}");
    assert_eq!(live(&r), "releases/v2-2");
    assert_eq!(state(&r).current_hash().unwrap().as_deref(), Some(h2.as_str()));
    let metrics = std::fs::read_to_string(&r.paths.metrics).unwrap();
    assert!(metrics.contains("greenshank_receiver_locked{env=\"build1-wiki\"} 1"), "{metrics}");
}

#[test]
fn a_failed_rollback_stops_everything_until_operator_looks() {
    let r = rig(false);
    let (_, h1) = deploy(&r, 1, "v1", &["ok"], "none", false);
    std::fs::write(r.app.join("broken-rollback"), "").unwrap();
    let (rep, _) = deploy(&r, 2, "v2", &["unhealthy"], &h1, false);
    assert_eq!(rep.outcome, Outcome::RollbackFailed, "{rep:?}");
    assert_ne!(state(&r).phase().unwrap(), Phase::Idle);
    std::fs::remove_file(r.app.join("broken-rollback")).unwrap();
    let (rep, _) = deploy(&r, 3, "v3", &["fresh"], &h1, true);
    assert_eq!(rep.outcome, Outcome::Refused, "even a hotfix waits: {rep:?}");
}

#[test]
fn bad_input_changes_nothing() {
    let r = rig(false);
    let a = artifact(&["x", "version=v1"]);
    let st = statement(1, "v1", &hash(&a), "none", false);
    // Short artifact, artifact not matching its hash, garbage header, unknown command.
    assert_eq!(send(&r, "deploy", &st, &a[..a.len() - 1], a.len()).outcome, Outcome::Refused);
    let mut longer = a.clone();
    longer.push(0);
    let rep = send(&r, "deploy", &st, &longer, longer.len());
    assert_eq!(rep.outcome, Outcome::Refused, "{rep:?}");
    assert_eq!(serve(&r.paths, "deploy", &mut Cursor::new(b"not json\n".to_vec()), now(), true).outcome, Outcome::Refused);
    assert_eq!(serve(&r.paths, "rm -rf /", &mut Cursor::new(vec![]), now(), true).outcome, Outcome::Refused);
    // None of that spent the sequence number or left files behind.
    assert_eq!(state(&r).last_seq().unwrap(), 0);
    assert_eq!(std::fs::read_dir(&r.paths.incoming).unwrap().count(), 0);
    assert!(!r.app.join("current").exists());
    assert_eq!(send(&r, "deploy", &st, &a, a.len()).outcome, Outcome::Accepted);
    assert_eq!(apply_run(&r).outcome, Outcome::Deployed);
    let st = serve(&r.paths, "status", &mut Cursor::new(vec![]), now(), true);
    assert_eq!(st.outcome, Outcome::Status);
    let d = st.detail.unwrap();
    assert_eq!(d["last_seq"], 1);
    assert_eq!(d["envs"]["build1-wiki"]["current_hash"], hash(&a));
    assert_eq!(d["envs"]["build1-wiki"]["idle"], true);
    // No [root] section here: the server refuses root steps for this host when asked.
    assert_eq!(d["takes_root"], false);
}

fn local(r: &Rig, command: &str) -> Report {
    serve(&r.paths, command, &mut Cursor::new(vec![]), now(), false)
}

fn metrics(r: &Rig) -> String {
    std::fs::read_to_string(&r.paths.metrics).unwrap()
}

#[test]
fn a_full_disk_after_the_switch_still_rolls_back_and_says_stuck() {
    let r = rig(false);
    let (_, h1) = deploy(&r, 1, "v1", &["fresh"], "none", false);
    let (rep, _) = deploy(&r, 2, "v2", &["fill-disk", "unhealthy"], &h1, false);
    let state_dir = r.paths.state.join("build1-wiki");
    std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(rep.outcome, Outcome::Stuck, "{rep:?}");
    assert!(rep.message.contains("rolled_back"), "{rep:?}");
    assert_eq!(live(&r), "releases/v1-1", "the rollback still happened");
    assert_ne!(state(&r).phase().unwrap(), Phase::Idle, "deploys stop until the operator repairs");

    // Over ssh, repair is refused; on the machine it records what is live and goes idle.
    assert_eq!(serve(&r.paths, "repair build1-wiki", &mut Cursor::new(vec![]), now(), true).outcome, Outcome::Refused);
    let rep = local(&r, "repair build1-wiki");
    assert_eq!(rep.outcome, Outcome::Repaired, "{rep:?}");
    assert!(metrics(&r).contains(r#"outcome="repaired""#), "repair resolves the failed attempt's alert");
    let s = state(&r);
    assert_eq!(s.phase().unwrap(), Phase::Idle);
    assert_eq!(s.current_hash().unwrap().as_deref(), Some(h1.as_str()));
}

#[test]
fn a_switch_that_happened_but_reported_failure_carries_on() {
    let r = rig(false);
    let (_, h1) = deploy(&r, 1, "v1", &["fresh"], "none", false);
    std::fs::write(r.app.join("fail-after-switch"), "").unwrap();
    let (rep, h2) = deploy(&r, 2, "v2", &["fresh"], &h1, false);
    assert_eq!(rep.outcome, Outcome::Deployed, "{rep:?}");
    assert_eq!(state(&r).current_hash().unwrap().as_deref(), Some(h2.as_str()));
}

#[test]
fn a_health_check_that_does_not_report_the_release_is_unhealthy() {
    let r = rig(false);
    let (_, h1) = deploy(&r, 1, "v1", &["fresh"], "none", false);
    let (rep, _) = deploy(&r, 2, "v2", &["version=v1"], &h1, false);
    assert_eq!(rep.outcome, Outcome::RolledBack, "{rep:?}");
    assert!(rep.message.contains("did not report v2"), "{rep:?}");
}

#[test]
fn metrics_show_failed_attempts_and_hand_made_freezes() {
    let r = rig(false);
    let (_, h1) = deploy(&r, 1, "v1", &["fresh"], "none", false);
    let (_, _) = deploy(&r, 2, "v2", &["unhealthy"], &h1, false);
    let (rep, _) = deploy(&r, 3, "v3", &["unhealthy"], &h1, true);
    assert_eq!(rep.outcome, Outcome::RolledBack, "{rep:?}");
    let m = metrics(&r);
    assert!(m.contains(r#"last_attempt_info{env="build1-wiki",release="v3",seq="3",outcome="rolled_back"}"#), "{m}");
    assert!(m.contains("greenshank_receiver_deploy_attempts 3\n"), "{m}");
    assert!(m.contains(r#"live_info{env="build1-wiki",folder="v1-1"}"#), "{m}");
    assert!(m.contains("greenshank_receiver_last_seq 3"), "{m}");
    drop(r); // rigs hold the test lock

    let r = rig(false);
    deploy(&r, 1, "v1", &["fresh"], "none", false);
    assert!(metrics(&r).contains(r#"locked{env="build1-wiki"} 0"#));
    // A lock isn't a deploy attempt; the counter is there from the first metrics run.
    assert!(metrics(&r).contains("greenshank_receiver_deploy_attempts 1\n"));
    std::fs::write(r.paths.freeze.join("build1-wiki"), "").unwrap();
    assert_eq!(local(&r, "metrics").outcome, Outcome::Metrics);
    assert!(metrics(&r).contains(r#"locked{env="build1-wiki"} 1"#), "a freeze shows up on the next timer run");
}

#[test]
fn old_releases_are_pruned_but_live_and_previous_kept() {
    let r = rig(false);
    let (_, mut h) = deploy(&r, 1, "v1", &["fresh"], "none", false);
    for seq in 2..=8 {
        let (rep, nh) = deploy(&r, seq, &format!("v{seq}"), &["fresh"], &h, false);
        assert_eq!(rep.outcome, Outcome::Deployed, "{rep:?}");
        h = nh;
    }
    let mut left: Vec<String> = std::fs::read_dir(r.app.join("releases")).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    left.sort();
    assert_eq!(left.len(), 5, "live + previous + 3: {left:?}");
    assert!(left.contains(&"v8-8".to_string()) && left.contains(&"v7-7".to_string()));
}

#[test]
fn a_failed_then_healthy_hotfix_brings_operators_lock_back() {
    let r = rig(false);
    let (_, h1) = deploy(&r, 1, "v1", &["fresh"], "none", false);
    // The operator locks for a 30-day clean-run period.
    let lock = "greenshank-lock/1\ntarget_seq=2\nenv=build1-wiki\nhost=build1\nreason=clean-run period\nuntil=2026-12-12T00:00:00Z\nnot_before=2026-11-12T10:00:00Z\nnot_after=2026-11-12T10:30:00Z\nnonce=0123456789abcdef0123456789abcdef\n";
    let mut input = serde_json::to_vec(&serde_json::json!({ "statement": lock })).unwrap();
    input.push(b'\n');
    let rep = serve(&r.paths, "lock", &mut Cursor::new(input), now(), true);
    assert_eq!(rep.outcome, Outcome::Locked, "{rep:?}");
    // A hotfix goes wrong: the machine locks itself over the operator's lock...
    let (rep, _) = deploy(&r, 3, "v2", &["unhealthy"], &h1, true);
    assert_eq!(rep.outcome, Outcome::RolledBack, "{rep:?}");
    assert_eq!(state(&r).locked().unwrap().unwrap().until, None);
    // ...and a healthy hotfix clears the machine's own lock, bringing the operator's back.
    let (rep, _) = deploy(&r, 4, "v3", &["fresh"], &h1, true);
    assert_eq!(rep.outcome, Outcome::Deployed, "{rep:?}");
    let l = state(&r).locked().unwrap().expect("the operator's lock is back");
    assert_eq!((l.seq, l.reason.as_str()), (2, "clean-run period"));
    assert!(l.until.is_some());
}

fn apply_run(r: &Rig) -> Report {
    serve(&r.paths, "apply-run build1-wiki", &mut std::io::BufReader::new(&b""[..]), now(), false)
}

fn st(r: &Rig) -> serde_json::Value {
    let rep = serve(&r.paths, "status", &mut std::io::BufReader::new(&b""[..]), now(), true);
    rep.detail.unwrap()["envs"]["build1-wiki"].clone()
}

#[test]
fn a_detached_deploy_is_accepted_then_applied_by_the_apply_unit() {
    let r = rig_detached();
    let (rep, h1) = deploy_only(&r, 1, "v1", &["bin/app", "fresh"], "none", false);
    assert_eq!(rep.outcome, Outcome::Accepted, "{rep:?}");
    let d = rep.detail.clone().unwrap();
    assert_eq!(d["seq"], 1);
    assert!(d["max_apply_secs"].as_u64().unwrap() > 0);
    assert_eq!(st(&r)["applying"]["seq"], 1, "status says it is applying");
    let rep = apply_run(&r);
    assert_eq!(rep.outcome, Outcome::Deployed, "{rep:?}");
    assert_eq!(live(&r), "releases/v1-1");
    let s = st(&r);
    assert_eq!((s["outcome"]["seq"].as_u64(), s["outcome"]["outcome"].as_str()), (Some(1), Some("deployed")));
    assert_eq!(s["idle"], true);
    assert_eq!(state(&r).current_hash().unwrap().as_deref(), Some(h1.as_str()));

    // The next one is unhealthy: rolled back by the apply unit, and locked.
    let (rep, _) = deploy_only(&r, 2, "v2", &["bin/app", "unhealthy"], &h1, false);
    assert_eq!(rep.outcome, Outcome::Accepted, "{rep:?}");
    let rep = apply_run(&r);
    assert_eq!(rep.outcome, Outcome::RolledBack, "{rep:?}");
    assert_eq!(live(&r), "releases/v1-1");
    assert!(state(&r).locked().unwrap().is_some());
    assert_eq!(st(&r)["outcome"]["outcome"], "rolled_back");
}

#[test]
fn a_deploy_that_nothing_applies_is_recorded_as_stuck() {
    let r = rig_detached();
    let (rep, h1) = deploy_only(&r, 1, "v1", &["bin/app", "fresh"], "none", false);
    assert_eq!(rep.outcome, Outcome::Accepted, "{rep:?}");
    // The apply unit never ran (it died, or the machine rebooted): the next deploy is
    // refused, and the stop is recorded for the build host to see.
    let (rep, _) = deploy_only(&r, 2, "v2", &["bin/app"], &h1, false);
    assert_eq!(rep.outcome, Outcome::Refused, "{rep:?}");
    assert!(rep.message.contains("stopped at handed-over"), "{rep:?}");
    let s = st(&r);
    assert_eq!((s["outcome"]["seq"].as_u64(), s["outcome"]["outcome"].as_str()), (Some(1), Some("stuck")));
    assert_eq!(s["idle"], false);
}

#[test]
fn apply_run_refuses_a_request_that_is_not_the_one_being_applied() {
    let r = rig_detached();
    let (rep, _) = deploy_only(&r, 1, "v1", &["bin/app", "fresh"], "none", false);
    assert_eq!(rep.outcome, Outcome::Accepted, "{rep:?}");
    let req = r.paths.run_dir.join("build1-wiki.json");
    let text = std::fs::read_to_string(&req).unwrap().replace("\"seq\":1", "\"seq\":9");
    std::fs::write(&req, text).unwrap();
    let rep = apply_run(&r);
    assert_eq!(rep.outcome, Outcome::Refused, "{rep:?}");
    assert!(rep.message.contains("not the deploy"), "{rep:?}");
}

#[test]
fn apply_run_is_never_accepted_over_ssh() {
    let r = rig_detached();
    let rep = serve(&r.paths, "apply-run build1-wiki", &mut std::io::BufReader::new(&b""[..]), now(), true);
    assert_eq!(rep.outcome, Outcome::Refused);
}

#[test]
fn a_release_that_declares_migrations_is_marked_so_for_the_helper() {
    let r = rig_detached();
    let (rep, _) = deploy_only(&r, 1, "v1", &["bin/app", "fresh", ".gshank/release.json={\"migrations\": \"adds a table\", \"notes\": []}"], "none", false);
    assert_eq!(rep.outcome, Outcome::Accepted, "{rep:?}");
    let m: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(r.app.join("releases/v1-1/.gshank-release.json")).unwrap()).unwrap();
    assert_eq!(m["migrates"], true);
    assert_eq!(m["release"], "v1");
}

#[test]
fn status_reports_the_envs_quiet_hours_by_the_machines_clock() {
    let r = rig_detached();
    let s = st(&r);
    assert!(s["quiet"].is_object(), "{s}");
    assert!(s["quiet"]["until"].is_null() && s["quiet"]["next_start"].is_null(), "no windows set: {s}");
}

#[test]
fn repair_accepts_a_hand_placed_release_as_nothing_installed() {
    let r = rig(false);
    // A release placed by hand, with only the README's manifest, is live; a deploy stopped
    // part way (its apply unit was killed).
    let dir = r.app.join("releases/v0-hand");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(".gshank-release.json"), r#"{"release": "v0", "commit": "4d7f0a555b6bcea52f9f88daaf42d1fa1b6a5877", "hand_placed": true}"#).unwrap();
    std::os::unix::fs::symlink("releases/v0-hand", r.app.join("current")).unwrap();
    let s = state(&r);
    s.set_current_hash("blake3:stale").unwrap();
    s.set_applying(4, "installing").unwrap();
    drop(s);
    let rep = local(&r, "repair build1-wiki");
    assert_eq!(rep.outcome, Outcome::Repaired, "{rep:?}");
    let s = state(&r);
    assert_eq!(s.phase().unwrap(), Phase::Idle);
    assert_eq!(s.current_hash().unwrap(), None, "nothing Greenshank-made is installed");
    drop(s);
    // A deploy that replaces "nothing" is accepted again.
    let (rep, _) = deploy(&r, 5, "v1", &["fresh"], "none", false);
    assert_eq!(rep.outcome, Outcome::Deployed, "{rep:?}");
}

#[test]
fn repair_still_refuses_an_unknown_release_without_a_fingerprint() {
    let r = rig(false);
    let dir = r.app.join("releases/mystery");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(".gshank-release.json"), r#"{"release": "v9", "commit": "4d7f0a555b6bcea52f9f88daaf42d1fa1b6a5877"}"#).unwrap();
    std::os::unix::fs::symlink("releases/mystery", r.app.join("current")).unwrap();
    state(&r).set_applying(4, "installing").unwrap();
    let rep = local(&r, "repair build1-wiki");
    assert_eq!(rep.outcome, Outcome::Refused, "{rep:?}");
    assert_ne!(state(&r).phase().unwrap(), Phase::Idle);
}

#[test]
fn a_stuck_deploy_keeps_its_release_name_in_the_attempt_record() {
    let r = rig_detached();
    let (_, h1) = deploy(&r, 1, "v1", &["bin/app", "fresh"], "none", false);
    // Accepted, then nothing applies it (the apply unit was killed): the next deploy finds it.
    let (rep, _) = deploy_only(&r, 2, "v2", &["bin/app", "fresh"], &h1, false);
    assert_eq!(rep.outcome, Outcome::Accepted, "{rep:?}");
    let (rep, _) = deploy_only(&r, 3, "v3", &["bin/app", "fresh"], &h1, true);
    assert_eq!(rep.outcome, Outcome::Refused, "{rep:?}");
    assert_eq!(state(&r).last_attempt().unwrap().as_deref(), Some("v2 2 stuck"));
}

// ---- Root changes (docs/apply-root.md) ----

const ORIGIN: &str = "https://greenshank.example.com";

fn sign_key() -> p256::ecdsa::SigningKey {
    p256::ecdsa::SigningKey::from_slice(&[7; 32]).unwrap()
}

/// What the operator's phone returns when they approve `statement` (as gshank_passkey::testkit builds it).
fn approve(statement: &str) -> serde_json::Value {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use p256::ecdsa::signature::Signer;
    use sha2::Digest;
    let client = format!(r#"{{"type":"webauthn.get","challenge":"{}","origin":"{ORIGIN}"}}"#, gshank_receive::passkey::challenge_for(statement));
    let mut auth = sha2::Sha256::digest(b"greenshank.example.com").to_vec();
    auth.push(0x05);
    auth.extend_from_slice(&[0, 0, 0, 0]);
    let mut signed = auth.clone();
    signed.extend_from_slice(&sha2::Sha256::digest(client.as_bytes()));
    let sig: p256::ecdsa::Signature = sign_key().sign(&signed);
    serde_json::json!({
        "authenticator_data": URL_SAFE_NO_PAD.encode(&auth),
        "client_data_json": URL_SAFE_NO_PAD.encode(client.as_bytes()),
        "signature": URL_SAFE_NO_PAD.encode(sig.to_der().as_bytes()),
    })
}

/// The rig, gated, with two root paths: its unit and a script.
fn rig_gated() -> Rig {
    use base64::Engine;
    let r = rig_detached();
    let pt = sign_key().verifying_key().to_sec1_point(false);
    let key = format!("es256:{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(pt.as_bytes()));
    let t = std::fs::read_to_string(&r.paths.settings).unwrap().replace("gated = false", &format!("gated = true\npasskeys = [\"{key}\"]\norigin = \"{ORIGIN}\""));
    let t = format!(
        "{t}[[env.build1-wiki.root_paths]]\npath = \"/etc/systemd/system/wiki.service\"\nkind = \"unit\"\nowner = \"root\"\ngroup = \"root\"\nmode = \"0644\"\n[[env.build1-wiki.root_paths]]\npath = \"/usr/local/bin/wiki-check\"\nkind = \"file\"\nowner = \"root\"\ngroup = \"root\"\nmode = \"0755\"\n"
    );
    std::fs::write(&r.paths.settings, t).unwrap();
    r
}

fn sha256_hex(b: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(b).iter().map(|x| format!("{x:02x}")).collect()
}

/// A release carrying `root` files (dest, content), as the build host packages them.
fn root_release(release: &str, root: &[(&str, &str)]) -> Vec<u8> {
    let list: Vec<serde_json::Value> = root.iter().map(|(d, c)| serde_json::json!({"dest": d, "sha256": sha256_hex(c.as_bytes())})).collect();
    let manifest = format!(".gshank/release.json={}", serde_json::json!({"root": list}));
    let mut files: Vec<String> = vec![manifest, format!("version={release}"), "bin/app".into()];
    for (n, (_, c)) in root.iter().enumerate() {
        files.push(format!(".gshank/root/{n}={c}"));
    }
    let refs: Vec<&str> = files.iter().map(String::as_str).collect();
    artifact(&refs)
}

fn send_approved(r: &Rig, seq: u64, release: &str, art: &[u8], from: &str) -> Report {
    let st = statement(seq, release, &hash(art), from, false);
    let mut input = serde_json::to_vec(&serde_json::json!({"statement": st, "approval": approve(&st), "artifact_bytes": art.len()})).unwrap();
    input.push(b'\n');
    input.extend_from_slice(art);
    serve(&r.paths, "deploy", &mut Cursor::new(input), now(), true)
}

fn live_file(r: &Rig, dest: &str, content: &str) {
    let p = PathBuf::from(format!("{}{dest}", r.paths.live_root));
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, content).unwrap();
}

const UNIT: &str = "[Service]\nUser=wiki\nNoNewPrivileges=yes\nExecStart=/services/notes/current/bin/app\n";

#[test]
fn a_changed_root_file_waits_for_alice_and_holds_only_its_env() {
    let r = rig_gated();
    let a = root_release("v1", &[("/etc/systemd/system/wiki.service", UNIT)]);
    let rep = send_approved(&r, 1, "v1", &a, "none");
    assert_eq!(rep.outcome, Outcome::Accepted, "{rep:?}");
    let d = rep.detail.unwrap();
    assert_eq!(d["waiting_root"], true);
    assert_eq!(d["changed"], serde_json::json!(["/etc/systemd/system/wiki.service"]));
    assert_eq!(d["wait_until"], parse_time("2026-11-13T10:00:00Z").unwrap(), "24 h from the signed not_before");
    let s = state(&r);
    assert_eq!(s.phase().unwrap(), Phase::WaitingRoot);
    assert_eq!(s.waiting().unwrap().map(|w| w.0), Some(1));
    drop(s);
    assert!(std::fs::read_dir(&r.paths.run_dir).unwrap().next().is_none(), "nothing handed to the apply unit");
    for f in ["artifact", "statement", "approval.json"] {
        assert!(r.paths.waiting.join("build1-wiki").join(f).exists(), "{f} kept for gshank-apply-root");
    }
    let st = serve(&r.paths, "status", &mut Cursor::new(vec![]), now(), true).detail.unwrap();
    assert_eq!(st["envs"]["build1-wiki"]["waiting_root"]["seq"], 1);
    assert_eq!(st["envs"]["build1-wiki"]["idle"], false);
    assert!(std::fs::read_to_string(&r.paths.metrics).unwrap().contains("greenshank_receiver_waiting_root{env=\"build1-wiki\"} 1"));
}

#[test]
fn unchanged_root_files_go_the_routine_way() {
    let r = rig_gated();
    live_file(&r, "/etc/systemd/system/wiki.service", UNIT);
    let a = root_release("v1", &[("/etc/systemd/system/wiki.service", UNIT)]);
    let rep = send_approved(&r, 1, "v1", &a, "none");
    assert_eq!(rep.outcome, Outcome::Accepted, "{rep:?}");
    assert!(rep.detail.unwrap().get("waiting_root").is_none());
    assert_eq!(apply_run(&r).outcome, Outcome::Deployed);
}

#[test]
fn a_newer_deploy_supersedes_a_waiting_one_and_cancel_drops_it() {
    let r = rig_gated();
    let a = root_release("v1", &[("/usr/local/bin/wiki-check", "#!/bin/sh\necho ok\n")]);
    assert_eq!(send_approved(&r, 1, "v1", &a, "none").outcome, Outcome::Accepted);
    let b = root_release("v2", &[("/usr/local/bin/wiki-check", "#!/bin/sh\necho ok2\n")]);
    let rep = send_approved(&r, 2, "v2", &b, "none");
    assert_eq!(rep.outcome, Outcome::Accepted, "{rep:?}");
    let s = state(&r);
    assert_eq!(s.waiting().unwrap().map(|w| w.0), Some(2));
    let f = s.finished().unwrap().unwrap();
    assert_eq!((f.seq, f.outcome.as_str()), (1, "superseded"));
    drop(s);
    // Cancel, over ssh, with no passkey: only the seq that's waiting.
    assert_eq!(serve(&r.paths, "cancel build1-wiki 1", &mut Cursor::new(vec![]), now(), true).outcome, Outcome::Refused);
    let rep = serve(&r.paths, "cancel build1-wiki 2", &mut Cursor::new(vec![]), now(), true);
    assert_eq!(rep.outcome, Outcome::Dropped, "{rep:?}");
    let s = state(&r);
    assert_eq!(s.phase().unwrap(), Phase::Idle);
    assert_eq!(s.finished().unwrap().unwrap().outcome, "dropped");
    assert!(!r.paths.waiting.join("build1-wiki").exists());
}

#[test]
fn root_files_are_checked_before_anything_waits() {
    let r = rig_gated();
    for (seq, files, why) in
        [(1, vec![("/etc/systemd/system/sshd.service", UNIT)], "no root_paths entry"), (2, vec![("/usr/local/bin/wiki-check", "bad\x1b[2Kbyte")], "/usr/local/bin/wiki-check")]
    {
        let a = root_release("v1", &files);
        let rep = send_approved(&r, seq, "v1", &a, "none");
        assert_eq!(rep.outcome, Outcome::Refused, "{rep:?}");
        assert!(rep.message.contains(why), "{why}: {rep:?}");
    }
    // A file whose bytes don't match the manifest's sha256.
    let list = serde_json::json!({"root": [{"dest": "/usr/local/bin/wiki-check", "sha256": sha256_hex(b"other")}]});
    let a = artifact(&[&format!(".gshank/release.json={list}"), ".gshank/root/0=#!/bin/sh\n", "version=v1"]);
    let rep = send_approved(&r, 3, "v1", &a, "none");
    assert!(rep.message.contains("doesn't match its sha256"), "{rep:?}");
    assert_eq!(state(&r).phase().unwrap(), Phase::Idle);
}

/// What `gshank-apply-root` writes, as root, once the operator has confirmed `seq`.
fn confirm(r: &Rig, seq: u64, release: &str, root_seq: Option<u64>) {
    let req = serde_json::json!({"env": "build1-wiki", "folder": format!("{release}-{seq}"), "seq": seq, "release": release, "commit": "a91e3c24e3257fb6677e111ac1c179b028581415", "migrates": false, "root_seq": root_seq});
    std::fs::write(r.paths.run_dir.join("build1-wiki.json"), req.to_string()).unwrap();
}

#[test]
fn a_confirmed_root_change_is_applied_with_its_root_files() {
    let r = rig_gated();
    let a = root_release("v1", &[("/etc/systemd/system/wiki.service", UNIT)]);
    assert_eq!(send_approved(&r, 1, "v1", &a, "none").outcome, Outcome::Accepted);
    // A request without root's confirmation doesn't start it.
    confirm(&r, 1, "v1", None);
    assert_eq!(apply_run(&r).outcome, Outcome::Refused);
    assert_eq!(state(&r).phase().unwrap(), Phase::WaitingRoot);
    // Confirmed: it runs, root files first.
    confirm(&r, 1, "v1", Some(1));
    let rep = apply_run(&r);
    assert_eq!(rep.outcome, Outcome::Deployed, "{rep:?}");
    assert_eq!(std::fs::read_to_string(r.app.join("root-installed")).unwrap(), "1\n");
    assert!(!r.paths.waiting.join("build1-wiki").exists(), "the waiting copy is cleared");
    assert_eq!(state(&r).phase().unwrap(), Phase::Idle);
}

#[test]
fn an_unhealthy_root_change_puts_its_root_files_back() {
    let r = rig_gated();
    let v1 = root_release("v1", &[]);
    let h1 = hash(&v1);
    assert_eq!(send_approved(&r, 1, "v1", &v1, "none").outcome, Outcome::Accepted);
    assert_eq!(apply_run(&r).outcome, Outcome::Deployed);
    // v2 changes the unit and is unhealthy.
    let list = serde_json::json!({"root": [{"dest": "/etc/systemd/system/wiki.service", "sha256": sha256_hex(UNIT.as_bytes())}]});
    let a = artifact(&[&format!(".gshank/release.json={list}"), &format!(".gshank/root/0={UNIT}"), "version=v2", "bin/app", "unhealthy"]);
    assert_eq!(send_approved(&r, 2, "v2", &a, &h1).outcome, Outcome::Accepted);
    confirm(&r, 2, "v2", Some(2));
    let rep = apply_run(&r);
    assert_eq!(rep.outcome, Outcome::RolledBack, "{rep:?}");
    assert!(rep.message.contains("root files put back"), "{rep:?}");
    assert_eq!(std::fs::read_to_string(r.app.join("root-restored")).unwrap(), "2\n");
}
