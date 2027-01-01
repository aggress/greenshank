//! t38: attack tests for what the receiver reads over ssh. Everything on that connection
//! is hostile by assumption; the only acceptable answer to odd input is a clean refusal.
//! The rig is a copy of `serve_e2e.rs`'s, so those tests keep their own.

use std::io::{Cursor, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};

use gshank_receive::serve::{Outcome, Paths, Report, serve};
use gshank_receive::state::EnvState;
use gshank_statement::parse_time;

/// Tests run one at a time: a helper forked by one test thread briefly holds copies of every
/// open file, including another test's state lock, until it execs.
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

fn rig() -> Rig {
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
            "host = \"build1\"\napps_root = \"{}\"\n[env.build1-wiki]\napp = \"notes\"\napp_dir = \"{}\"\napp_user = \"wiki\"\nunits = [\"wiki.service\"]\ngated = false\nmigrates = false\n",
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
          exit 0 ;;
  check) echo "ok state_bytes=0" ;;
  apply) rel=${{3%-*}}
         mig=false; grep -q '"migrates":true' "$APP/releases/$3/.gshank-release.json" && mig=true
         hot=false; grep -q '"hotfix":true' "$APP/releases/$3/.gshank-release.json" && hot=true
         printf '{{"env":"%s","folder":"%s","seq":%s,"release":"%s","commit":"0000000000000000000000000000000000000000","migrates":%s,"hotfix":%s}}' "$2" "$3" "$4" "$rel" "$mig" "$hot" > "$RUN/$2.json" ;;
  preflight|stop|timers) exit 0 ;;
  start) exit 0 ;;
  snapshot) echo "$3" ;;
  install) exit 0 ;;
  health) echo "ok version $(cat "$APP/releases/$3/version" 2>/dev/null)" ;;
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

fn statement(seq: u64, release: &str, art: &str, from: &str) -> String {
    format!(
        "greenshank-deploy/1\ntarget_seq={seq}\ndeployment={seq}\nproject=notes\nenv=build1-wiki\nhost=build1\napp=notes\nrelease={release}\ncommit=a91e3c24e3257fb6677e111ac1c179b028581415\nartifact={art}\nfrom={from}\nnot_before=2026-11-12T10:00:00Z\nnot_after=2026-11-12T10:30:00Z\nlock_override=none\nnonce=33e80f836e5904ba28c5676d6f48d894\n"
    )
}

fn now() -> u64 {
    parse_time("2026-11-12T10:05:00Z").unwrap()
}

/// `serve` with a raw byte stream as the connection input.
fn raw(r: &Rig, command: &str, input: Vec<u8>) -> Report {
    serve(&r.paths, command, &mut Cursor::new(input), now(), true)
}

/// A deploy whose header says `declared` bytes (normally `art.len()`).
fn send(r: &Rig, statement: &str, art: &[u8], declared: u64) -> Report {
    let mut input = serde_json::to_vec(&serde_json::json!({"statement": statement, "artifact_bytes": declared})).unwrap();
    input.push(b'\n');
    input.extend_from_slice(art);
    raw(r, "deploy", input)
}

fn deploy_only(r: &Rig, seq: u64, release: &str, files: &[&str], from: &str) -> (Report, String) {
    let version = format!("version={release}");
    let files: Vec<&str> = files.iter().copied().chain((!files.iter().any(|f| f.starts_with("version"))).then_some(version.as_str())).collect();
    let a = artifact(&files);
    let h = hash(&a);
    (send(r, &statement(seq, release, &h, from), &a, a.len() as u64), h)
}

/// Send a deploy, and let the apply unit run it in-process.
fn deploy(r: &Rig, seq: u64, release: &str, files: &[&str], from: &str) -> (Report, String) {
    let (rep, h) = deploy_only(r, seq, release, files, from);
    if rep.outcome == Outcome::Accepted {
        return (apply_run(r), h);
    }
    (rep, h)
}

fn apply_run(r: &Rig) -> Report {
    serve(&r.paths, "apply-run build1-wiki", &mut std::io::BufReader::new(&b""[..]), now(), false)
}

fn state(r: &Rig) -> EnvState {
    EnvState::open(&r.paths.state, "build1-wiki").unwrap()
}

// ---- The request framing: what the forced ssh command passes through ----

#[test]
fn a_verb_with_extra_arguments_is_refused() {
    // If extra words were parsed as the receiver's, an attacker who got extra argument
    // slots could reach verbs that take paths (cancel, repair) with their own arguments.
    let r = rig();
    for c in ["deploy --verbose", "deploy x", "lock now", "status -h", "apply-run", "cancel", "repair"] {
        let rep = raw(&r, c, vec![]);
        assert_eq!(rep.outcome, Outcome::Refused, "{c}: {rep:?}");
    }
}

#[test]
fn shell_metacharacters_in_the_command_are_not_interpreted() {
    // If the command went through a shell, `;` or `&&` after a known verb would run
    // attacker code on the target as the receiver's user.
    let r = rig();
    let marker = r.app.join("pwned");
    let st = statement(1, "v1", "blake3:00", "none");
    let input = || {
        let mut i = serde_json::to_vec(&serde_json::json!({"statement": st, "artifact_bytes": 0})).unwrap();
        i.push(b'\n');
        i
    };
    for c in [
        format!("deploy; touch {}", marker.display()),
        "deploy && touch /tmp/never".to_string(),
        "deploy\nstatus".to_string(),
        "deploy\r\nstatus".to_string(),
        "status| grep x".to_string(),
    ] {
        let rep = raw(&r, &c, input());
        assert_eq!(rep.outcome, Outcome::Refused, "{c:?}: {rep:?}");
        assert!(!marker.exists(), "{c:?} created a file");
    }
}

#[test]
fn a_nul_in_the_command_is_refused_not_trusted() {
    // If the receiver split on a NUL, an attacker could hide a second command after it.
    let r = rig();
    let rep = raw(&r, "deplo\u{0}y", vec![]);
    assert_eq!(rep.outcome, Outcome::Refused, "{rep:?}");
}

#[test]
fn a_very_long_command_line_is_refused() {
    // A multi-megabyte command string must be refused, not echoed back or buffered.
    let r = rig();
    let long = format!("deploy {}", "x".repeat(1 << 20));
    let rep = raw(&r, &long, vec![]);
    assert_eq!(rep.outcome, Outcome::Refused, "{}", rep.message.len());
}

#[test]
fn a_header_that_is_missing_untitled_or_too_long_is_refused() {
    // If an unfinished header were accepted, the receiver would read the next
    // connection's bytes as this request's artifact.
    let r = rig();
    let st = statement(1, "v1", "blake3:00", "none");
    // No line at all, and a line with no terminator.
    assert_eq!(raw(&r, "deploy", vec![]).outcome, Outcome::Refused);
    assert_eq!(raw(&r, "deploy", serde_json::to_vec(&serde_json::json!({"statement": st, "artifact_bytes": 0})).unwrap()).outcome, Outcome::Refused);
    // A line past the 64 KB cap.
    let big = serde_json::to_vec(&serde_json::json!({"statement": st, "pad": "x".repeat(64 * 1024), "artifact_bytes": 0})).unwrap();
    assert!(big.len() > 64 * 1024);
    let rep = raw(&r, "deploy", big);
    assert_eq!(rep.outcome, Outcome::Refused, "{rep:?}");
    assert!(rep.message.contains("too long"), "{rep:?}");
    // The cap does not burn the sequence or leave files behind.
    assert_eq!(state(&r).last_seq().unwrap(), 0);
}

#[test]
fn unknown_or_missing_header_fields_are_refused() {
    // If extra header fields were ignored, an attacker could smuggle control flags
    // the receiver never checks.
    let r = rig();
    let st = statement(1, "v1", "blake3:00", "none");
    let mut line = serde_json::to_vec(&serde_json::json!({"statement": st, "artifact_bytes": 1, "evil": true})).unwrap();
    line.push(b'\n');
    assert_eq!(raw(&r, "deploy", line).outcome, Outcome::Refused, "unknown field");
    let mut line = serde_json::to_vec(&serde_json::json!({"artifact_bytes": 1})).unwrap();
    line.push(b'\n');
    let rep = raw(&r, "deploy", line);
    assert_eq!(rep.outcome, Outcome::Refused, "{rep:?}");
    assert!(rep.message.contains("bad request header"), "{rep:?}");
}

// ---- The artifact length field and the bytes themselves ----

#[test]
fn a_zero_or_negative_artifact_length_is_refused() {
    // A zero-length "artifact" could let an attacker deploy the statement's hash of
    // nothing; a negative one must not wrap around into a huge allocation.
    let r = rig();
    let st = statement(1, "v1", "blake3:00", "none");
    let mut input = serde_json::to_vec(&serde_json::json!({"statement": st, "artifact_bytes": 0})).unwrap();
    input.push(b'\n');
    let rep = raw(&r, "deploy", input);
    assert_eq!(rep.outcome, Outcome::Refused, "{rep:?}");
    assert!(rep.message.contains("artifact size"), "{rep:?}");
    // Negative: JSON has no negative u64, so it must fail as a bad header.
    let rep = raw(&r, "deploy", br#"{"statement": "x", "artifact_bytes": -1}"#.to_vec());
    assert_eq!(rep.outcome, Outcome::Refused, "{rep:?}");
}

#[test]
fn an_artifact_length_above_the_cap_is_refused_before_anything_is_read() {
    // An attacker who announced 2 GiB and sent nothing must be refused at once,
    // not have the receiver block or allocate.
    let r = rig();
    let st = statement(1, "v1", "blake3:00", "none");
    let cap_plus_one = (1u64 << 30) + 1;
    let mut input = serde_json::to_vec(&serde_json::json!({"statement": st, "artifact_bytes": cap_plus_one})).unwrap();
    input.push(b'\n');
    let t = std::time::Instant::now();
    let rep = raw(&r, "deploy", input);
    assert_eq!(rep.outcome, Outcome::Refused, "{rep:?}");
    assert!(rep.message.contains("artifact size"), "{rep:?}");
    assert!(t.elapsed().as_secs() < 5, "refusal should not wait on input");
    assert_eq!(std::fs::read_dir(&r.paths.incoming).unwrap().count(), 0);
}

#[test]
fn extra_bytes_after_the_artifact_are_not_part_of_it() {
    // If trailing bytes were read into the artifact, a slow attacker could inject
    // contents the statement's hash never approved.
    let r = rig();
    let a = artifact(&["bin/app", "version=v1"]);
    let h = hash(&a);
    let mut input = serde_json::to_vec(&serde_json::json!({"statement": statement(1, "v1", &h, "none"), "artifact_bytes": a.len()})).unwrap();
    input.push(b'\n');
    input.extend_from_slice(&a);
    input.extend_from_slice(&[0xAA; 256]); // attacker's trailing bytes
    let rep = raw(&r, "deploy", input);
    assert_eq!(rep.outcome, Outcome::Accepted, "{rep:?}");
    let rep = apply_run(&r);
    assert_eq!(rep.outcome, Outcome::Deployed, "{rep:?}");
    assert_eq!(state(&r).current_hash().unwrap().as_deref(), Some(h.as_str()), "only the announced bytes count");
}

#[test]
fn a_stalled_upload_does_not_block_the_next_deploy() {
    // An upload that stops mid-artifact with the connection left open holds no lock: the
    // receiver takes the env's lock only after the whole artifact is in (serve.rs `deploy`).
    // So a stalled or flaky build host can't pin the machine's deploy door; the hung process is
    // left to ssh, and its partial file is swept later. (There is no upload timeout: t38.)
    let r = rig();
    let sock = r.paths.incoming.join("stall.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    let mut tx = UnixStream::connect(&sock).unwrap();
    let rx = listener.accept().unwrap().0;
    let _ = std::fs::remove_file(&sock);
    let mut input = serde_json::to_vec(&serde_json::json!({"statement": statement(1, "v1", "blake3:00", "none"), "artifact_bytes": 1u64 << 20})).unwrap();
    input.push(b'\n');
    input.extend_from_slice(&[0; 1024]); // part of the artifact, then silence
    tx.write_all(&input).unwrap();
    let paths = clone_paths(&r.paths);
    std::thread::spawn(move || {
        let _ = serve(&paths, "deploy", &mut std::io::BufReader::new(rx), now(), true);
    });
    std::thread::sleep(std::time::Duration::from_millis(500));

    // Meanwhile a whole deploy goes through.
    let a = artifact(&["bin/app", "version=v1"]);
    let h = hash(&a);
    let mut input = serde_json::to_vec(&serde_json::json!({"statement": statement(1, "v1", &h, "none"), "artifact_bytes": a.len()})).unwrap();
    input.push(b'\n');
    input.extend_from_slice(&a);
    let rep = raw(&r, "deploy", input);
    assert_eq!(rep.outcome, Outcome::Accepted, "{rep:?}");
    drop(tx);
}

// ---- The statement itself, over the wire ----

#[test]
fn a_statement_for_another_target_or_env_is_refused() {
    // If a statement for another host or env were applied, an approval meant for one
    // target would install on this one.
    let r = rig();
    let a = artifact(&["version=v1"]);
    let h = hash(&a);
    for st in [statement(1, "v1", &h, "none").replace("host=build1", "host=web1"), statement(1, "v1", &h, "none").replace("env=build1-wiki", "env=other")] {
        let rep = send(&r, &st, &a, a.len() as u64);
        assert_eq!(rep.outcome, Outcome::Refused, "{st:?}: {rep:?}");
    }
    assert_eq!(state(&r).last_seq().unwrap(), 0, "a refused statement spends no sequence");
    assert!(!r.app.join("current").exists());
}

#[test]
fn the_same_deploy_sent_twice_is_refused() {
    // Replaying an approved statement and its artifact would install it again, bypassing
    // The build host's "each approval is spent once" rule.
    let r = rig();
    let (rep, h1) = deploy(&r, 1, "v1", &["bin/app"], "none");
    assert_eq!(rep.outcome, Outcome::Deployed, "{rep:?}");
    let a = artifact(&["bin/app", "version=v1"]);
    let h = hash(&a);
    assert_eq!(h, h1);
    // The exact same statement again: it still names `from=none`, so it cannot
    // describe what is installed now.
    let rep = send(&r, &statement(1, "v1", &h, "none"), &a, a.len() as u64);
    assert_eq!(rep.outcome, Outcome::Refused, "{rep:?}");
    // A replayed statement corrected to name what is installed: the sequence number
    // is the thing that stops it.
    let rep = send(&r, &statement(1, "v1", &h, &h1), &a, a.len() as u64);
    assert_eq!(rep.outcome, Outcome::Refused, "{rep:?}");
    assert!(rep.message.contains("already used"), "{rep:?}");
    assert_eq!(state(&r).current_hash().unwrap().as_deref(), Some(h1.as_str()), "the replay changed nothing");
}

#[test]
fn a_sequence_number_at_or_below_the_last_is_refused() {
    // If an old sequence were accepted, an attacker with one old approval could roll the
    // target's counter back and replay every approval after it.
    let r = rig();
    state(&r).use_seq(5).unwrap();
    let a = artifact(&["version=v1"]);
    let h = hash(&a);
    for seq in [3u64, 5] {
        let rep = send(&r, &statement(seq, "v1", &h, "none"), &a, a.len() as u64);
        assert_eq!(rep.outcome, Outcome::Refused, "seq {seq}: {rep:?}");
        assert!(rep.message.contains("already used"), "seq {seq}: {rep:?}");
    }
    assert_eq!(state(&r).last_seq().unwrap(), 5, "refusals move the counter backwards");
}

// ---- While another deploy is running: the machine-wide lock ----

#[test]
fn a_deploy_while_the_machine_lock_is_held_is_refused_and_status_still_answers() {
    // If a second deploy got through while one runs, two releases would switch the
    // same link at once and the rollback of one could destroy the other.
    let r = rig();
    let state_root = r.paths.state.clone();
    let (ready, rx) = std::sync::mpsc::channel();
    let hold = std::thread::spawn(move || {
        let st = EnvState::open(&state_root, "build1-wiki").unwrap();
        ready.send(()).unwrap();
        std::thread::sleep(std::time::Duration::from_secs(5));
        drop(st)
    });
    rx.recv().unwrap();
    let a = artifact(&["version=v1"]);
    let h = hash(&a);
    let rep = send(&r, &statement(1, "v1", &h, "none"), &a, a.len() as u64);
    assert_eq!(rep.outcome, Outcome::Refused, "{rep:?}");
    assert!(rep.message.contains("another deploy"), "{rep:?}");
    // Read-only commands must still work while the lock is held.
    let st = serve(&r.paths, "status", &mut Cursor::new(vec![]), now(), true);
    assert_eq!(st.outcome, Outcome::Status, "{st:?}");
    hold.join().unwrap();
    assert_eq!(state(&r).last_seq().unwrap(), 0);
    assert_eq!(std::fs::read_dir(r.app.join("releases")).unwrap().count(), 0);
}

// ---- Small helper kept private to this file ----

/// A copy of the rig's paths, since `Paths` is not `Clone`.
fn clone_paths(p: &Paths) -> Paths {
    Paths {
        waiting: p.waiting.clone(),
        live_root: p.live_root.clone(),
        settings: p.settings.clone(),
        state: p.state.clone(),
        freeze: p.freeze.clone(),
        incoming: p.incoming.clone(),
        metrics: p.metrics.clone(),
        helper: p.helper.clone(),
        run_dir: p.run_dir.clone(),
        root_requests: p.root_requests,
        sealing: p.sealing.clone(),
        root_steps_done: p.root_steps_done.clone(),
        seal_here: p.seal_here.clone(),
    }
}
