//! t56: attack tests for the ORDER of the target's acceptance checks.
//!
//! The design (greenshank-design.md §3.3) checks everything in one call and writes the
//! sequence counter before anything else changes. Two rules follow, both attacked here:
//! a REFUSED statement must not burn a sequence number (the counter is written only when
//! every check has passed), and an ACCEPTED one must move the counter first.
//!
//! Not repeated here: passkey forgeries (t37), statement grammar and freshness
//! (gshank-statement), coarse freeze and lock/unlock basics (unit tests in checks.rs).

use std::ffi::CString;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use gshank_receive::checks::{Target, accept_deploy, accept_lock, accept_unlock, frozen};
use gshank_receive::passkey::{Assertion, challenge_for};
use gshank_receive::settings::Settings;
use gshank_receive::state::{EnvState, Phase};
use gshank_statement::parse_time;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use sha2::{Digest, Sha256};

const A: &str = "blake3:9f2c41d70b88e81abcf815325242c586636d56a7d60a45e2490f2ce83279a3de";
const B: &str = "blake3:77d0f9c4987336991c60f3fbab3f311bd0c053906831d7fa9268a127e0448604";
const ORIGIN: &str = "https://greenshank.example.com";
const RP: &str = "greenshank.example.com";
const NA: &str = "2026-11-12T10:30:00Z"; // the usual not_after, inside the window

/// 2026-11-12T10:05:00Z, parsed with the same parser the receiver trusts.
fn now0() -> u64 {
    parse_time("2026-11-12T10:05:00Z").unwrap()
}

fn ts(t: u64) -> String {
    gshank_statement::format_time(t)
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_slice(&[seed; 32]).unwrap()
}

fn pin(k: &SigningKey) -> String {
    format!("es256:{}", URL_SAFE_NO_PAD.encode(k.verifying_key().to_sec1_point(false).as_bytes()))
}

/// A correct passkey approval of `statement` for ORIGIN, signed by `k`.
fn approval(k: &SigningKey, statement: &str) -> Assertion {
    let client = format!(r#"{{"type":"webauthn.get","challenge":"{}","origin":"{ORIGIN}"}}"#, challenge_for(statement));
    let mut auth = Sha256::digest(RP.as_bytes()).to_vec();
    auth.push(0x05); // user present + user verified
    auth.extend_from_slice(&[0, 0, 0, 0]);
    let mut signed = auth.clone();
    signed.extend_from_slice(&Sha256::digest(client.as_bytes()));
    let sig: Signature = k.sign(&signed);
    Assertion {
        authenticator_data: URL_SAFE_NO_PAD.encode(&auth),
        client_data_json: URL_SAFE_NO_PAD.encode(client.as_bytes()),
        signature: URL_SAFE_NO_PAD.encode(sig.to_der().as_bytes()),
    }
}

/// One env block of envs.toml.
fn env_block(name: &str, app: &str, gated: bool, keyseed: Option<u8>, extra: &str) -> String {
    let keys = keyseed.map(|s| format!("passkeys = [\"{}\"]\norigin = \"{ORIGIN}\"\n", pin(&key(s)))).unwrap_or_default();
    format!("[env.{name}]\napp = \"{app}\"\napp_dir = \"/services/{app}\"\napp_user = \"u-{app}\"\ngated = {gated}\n{keys}{extra}\n")
}

fn envs(blocks: &str) -> Settings {
    Settings::parse(&format!("host = \"build1\"\n{blocks}")).unwrap()
}

struct Rig {
    _d: tempfile::TempDir,
    settings: Settings,
    state: PathBuf,
    freeze: PathBuf,
}

impl Rig {
    fn new(settings: Settings) -> Rig {
        let d = tempfile::tempdir().unwrap();
        let (state, freeze) = (d.path().join("state"), d.path().join("freeze"));
        std::fs::create_dir(&freeze).unwrap();
        Rig { _d: d, settings, state, freeze }
    }
    fn t(&self) -> Target<'_> {
        Target { settings: &self.settings, state_root: &self.state, freeze_root: &self.freeze }
    }
    /// The machine-wide counter and the deploy-attempt count, read without the lock.
    fn counters(&self) -> (u64, u64) {
        let p = EnvState::peek(&self.state, "wiki");
        (p.last_seq().unwrap(), p.deploy_attempts().unwrap())
    }
    /// The core assertion: refused for `want`, and the counter (last, attempts) did not move.
    #[allow(clippy::too_many_arguments)]
    fn refused_no_burn(&self, text: &str, a: Option<&Assertion>, hash: &str, now: u64, last: u64, attempts: u64, want: &str) {
        let e = accept_deploy(&self.t(), text, a, hash, now).unwrap_err();
        assert!(e.0.contains(want), "expected a refusal mentioning {want:?}, got: {e}");
        let (l, n) = self.counters();
        assert_eq!((l, n), (last, attempts), "a refused statement moved the counter: last {l}, attempts {n}");
    }
}

fn rig_plain() -> Rig {
    Rig::new(envs(&(env_block("wiki", "notes", false, None, "") + &env_block("shop", "shop", false, None, ""))))
}

fn rig_quiet() -> Rig {
    Rig::new(envs(&(env_block("wiki", "notes", false, None, "quiet_hours = [\"01:00 UTC - 00:00 UTC\"]\n") + &env_block("shop", "shop", false, None, ""))))
}

fn rig_gated() -> Rig {
    Rig::new(envs(&(env_block("wiki", "notes", true, Some(7), "") + &env_block("shop", "shop", true, Some(8), ""))))
}

/// A deploy statement, all fields in the fixed order the parser requires.
fn deploy(env: &str, app: &str, seq: u64, from: &str, artifact: &str, na: &str, hotfix: &str) -> String {
    format!(
        "greenshank-deploy/1\ntarget_seq={seq}\ndeployment=1\nproject=notes\nenv={env}\nhost=build1\napp={app}\nrelease=v1\ncommit=a91e3c24e3257fb6677e111ac1c179b028581415\nartifact={artifact}\nfrom={from}\nnot_before=2026-11-12T10:00:00Z\nnot_after={na}\nlock_override={hotfix}\nnonce=33e80f836e5904ba28c5676d6f48d894\n"
    )
}

fn d1(from: &str) -> String {
    deploy("wiki", "notes", 1, from, A, NA, "none")
}

fn lock_text(env: &str, seq: u64, until: &str) -> String {
    format!(
        "greenshank-lock/1\ntarget_seq={seq}\nenv={env}\nhost=build1\nreason=test window\nuntil={until}\nnot_before=2026-11-12T10:00:00Z\nnot_after=2026-11-12T11:00:00Z\nnonce=0123456789abcdef0123456789abcdef\n"
    )
}

fn unlock_text(env: &str, seq: u64, lock_seq: u64) -> String {
    format!(
        "greenshank-unlock/1\ntarget_seq={seq}\nenv={env}\nhost=build1\nlock_seq={lock_seq}\nnot_before=2026-11-12T10:00:00Z\nnot_after=2026-11-12T11:00:00Z\nnonce=0123456789abcdef0123456789abcdef\n"
    )
}

fn peek_last(state: &Path) -> u64 {
    EnvState::peek(state, "wiki").last_seq().unwrap()
}

// ---- one statement that fails exactly one check; the counter must not move ----

#[test]
fn attack_malformed_statement_refused_burns_no_sequence() {
    // An attacker sending garbage that somehow passed would install nothing-approved.
    let r = rig_plain();
    r.refused_no_burn("greenshank-deploy/1\nnot_a_field=1\n", None, A, now0(), 0, 0, "statement");
}

#[test]
fn attack_lock_statement_in_a_deploy_slot_burns_no_sequence() {
    // A lock in the deploy slot must be refused, not installed or counted.
    let r = rig_plain();
    r.refused_no_burn(&lock_text("wiki", 1, "2026-11-13T00:00:00Z"), None, A, now0(), 0, 0, "expected a deploy");
}

#[test]
fn attack_unknown_env_burns_no_sequence() {
    // A statement for an env this machine does not run must not touch this machine's state.
    let r = rig_plain();
    r.refused_no_burn(&deploy("web1", "shop", 1, "none", A, NA, "none"), None, A, now0(), 0, 0, "unknown env");
}

#[test]
fn attack_frozen_env_burns_no_sequence() {
    // A hand freeze is deliberate; its refusal must not cost a real sequence number.
    let r = rig_plain();
    std::fs::write(r.freeze.join("wiki"), "").unwrap();
    r.refused_no_burn(&deploy("wiki", "notes", 1, "none", A, NA, "hotfix"), None, A, now0(), 0, 0, "frozen");
}

#[test]
fn attack_wrong_host_burns_no_sequence() {
    // A statement for a different machine, fed here, must not change this machine's counter.
    let r = rig_plain();
    r.refused_no_burn(&d1("none").replace("host=build1", "host=web1"), None, A, now0(), 0, 0, "this is");
}

#[test]
fn attack_wrong_app_burns_no_sequence() {
    // Wrong app for the env: refused, and the counter stays put.
    let r = rig_plain();
    r.refused_no_burn(&d1("none").replace("app=notes", "app=shop"), None, A, now0(), 0, 0, "runs");
}

#[test]
fn attack_deploy_stopped_half_way_burns_no_sequence() {
    // An env stopped mid-deploy refuses new deploys without burning a number.
    let r = rig_plain();
    EnvState::open(&r.state, "wiki").unwrap().set_phase(Phase::Installing).unwrap();
    r.refused_no_burn(&d1("none"), None, A, now0(), 0, 0, "stopped");
}

#[test]
fn attack_from_mismatch_burns_no_sequence() {
    // `from` must name what is installed; a stale statement burns no number.
    let r = rig_plain();
    r.refused_no_burn(&d1(B), None, A, now0(), 0, 0, "installed");
}

#[test]
fn attack_artifact_mismatch_burns_no_sequence() {
    // The artifact must be the one the statement names; mismatch burns no number.
    let r = rig_plain();
    r.refused_no_burn(&deploy("wiki", "notes", 1, "none", B, NA, "none"), None, A, now0(), 0, 0, "artifact");
}

#[test]
fn attack_replayed_sequence_burns_no_sequence() {
    // Seq 3 is older than the 5 already used: refused, and the counter stays at 5.
    let r = rig_plain();
    EnvState::open(&r.state, "wiki").unwrap().use_seq(5).unwrap();
    r.refused_no_burn(&deploy("wiki", "notes", 3, "none", A, NA, "none"), None, A, now0(), 5, 0, "already used");
}

#[test]
fn attack_window_closed_at_the_exact_second_burns_no_sequence() {
    // At `now == not_after` the window is closed: the boundary second refuses, no burn.
    let r = rig_plain();
    let closed = parse_time(NA).unwrap(); // 10:30:00Z, exactly not_after
    r.refused_no_burn(&d1("none"), None, A, closed, 0, 0, "not open");
}

#[test]
fn attack_quiet_hours_burns_no_sequence() {
    // 10:05 UTC is inside the quiet hours; every other check passes, so quiet must refuse.
    let r = rig_quiet();
    r.refused_no_burn(&d1("none"), None, A, now0(), 0, 0, "quiet hours");
}

#[test]
fn attack_locked_env_burns_no_sequence() {
    // A held env lock (no hotfix declared) must refuse; the counter must not move.
    let r = rig_plain();
    EnvState::open(&r.state, "wiki").unwrap().lock(9, Some(now0() + 3600), "test lock").unwrap();
    r.refused_no_burn(&d1("none"), None, A, now0(), 0, 0, "locked");
}

#[test]
fn attack_other_env_busy_burns_no_sequence() {
    // One deploy per machine: refused while another env is mid-deploy, no burn.
    let r = rig_plain();
    EnvState::open(&r.state, "shop").unwrap().set_phase(Phase::Installing).unwrap();
    r.refused_no_burn(&d1("none"), None, A, now0(), 0, 0, "deploy in progress");
}

#[test]
fn attack_gated_missing_approval_burns_no_sequence() {
    // Gated without the operator's approval: refused, and the approved deploy keeps its number.
    let r = rig_gated();
    r.refused_no_burn(&d1("none"), None, A, now0(), 0, 0, "passkey approval");
}

#[test]
fn attack_gated_approval_of_another_statement_burns_no_sequence() {
    // An approval of seq 2 must not satisfy the seq 1 statement.
    let r = rig_gated();
    let s2 = deploy("wiki", "notes", 2, "none", A, NA, "none");
    r.refused_no_burn(&d1("none"), Some(&approval(&key(7), &s2)), A, now0(), 0, 0, "different statement");
}

#[test]
fn attack_gated_approval_with_unpinned_key_burns_no_sequence() {
    // A key not pinned for this env must not pass; the failure burns no number.
    let r = rig_gated();
    let t = d1("none");
    r.refused_no_burn(&t, Some(&approval(&key(9), &t)), A, now0(), 0, 0, "does not match");
}

// ---- the counter moves FIRST, and a crash after cannot reuse the approval ----

#[test]
fn accepted_deploy_writes_the_counter_before_anything_else() {
    // A crash between acceptance and install must not leave the approval reusable:
    // at the hand-over point the counter has moved and nothing else has.
    let r = rig_plain();
    let t = deploy("wiki", "notes", 7, "none", A, NA, "none");
    let (_d, st) = accept_deploy(&r.t(), &t, None, A, now0()).unwrap();
    drop(st); // simulate a crash: the process dies before it installs anything
    let p = EnvState::peek(&r.state, "wiki");
    assert_eq!(p.last_seq().unwrap(), 7, "the sequence counter is written first");
    assert!(p.current_hash().unwrap().is_none(), "nothing else changed at acceptance");
    assert_eq!(p.phase().unwrap(), Phase::Idle, "the phase was not touched");
    assert_eq!(p.deploy_attempts().unwrap(), 1);
    // The crash did not make the approval usable a second time.
    r.refused_no_burn(&t, None, A, now0(), 7, 1, "already used");
}

// ---- gated envs, cross-env approvals and gating that changes ----

#[test]
fn attack_passkey_pinned_for_another_env_on_the_same_machine() {
    // wiki and shop pin different keys on the same origin and host, so the site hash and
    // origin match: the other env's key or statement must not deploy this one.
    let r = rig_gated();
    let wiki = d1("none");
    let shop = deploy("shop", "shop", 2, "none", A, NA, "none");
    // shop's key signs wiki's statement: everything matches except the key.
    r.refused_no_burn(&wiki, Some(&approval(&key(8), &wiki)), A, now0(), 0, 0, "does not match");
    // wiki's key signs shop's statement, presented for wiki: the challenge does not match.
    r.refused_no_burn(&wiki, Some(&approval(&key(7), &shop)), A, now0(), 0, 0, "different statement");
    // The right key for the right statement passes, and the counter moves.
    let (_, st) = accept_deploy(&r.t(), &wiki, Some(&approval(&key(7), &wiki)), A, now0()).unwrap();
    drop(st);
    assert_eq!(r.counters().0, 1);
}

#[test]
fn ungated_env_given_an_approval_anyway_is_accepted() {
    // Ungated envs are the build host's norm; a stray approval must not block the deploy.
    let r = rig_plain();
    let t = d1("none");
    let (_, st) = accept_deploy(&r.t(), &t, Some(&approval(&key(7), &t)), A, now0()).unwrap();
    drop(st);
    assert_eq!(r.counters(), (1, 1));
}

#[test]
fn env_that_becomes_gated_between_deploys_needs_the_passkey_from_then_on() {
    // Settings are the source of truth per call: the ungated deploy is not replayable,
    // and after gating an approval is required; its absence burns no number.
    let d = tempfile::tempdir().unwrap();
    let (state, freeze) = (d.path().join("state"), d.path().join("freeze"));
    std::fs::create_dir(&freeze).unwrap();
    let off = envs(&env_block("wiki", "notes", false, None, ""));
    let on = envs(&env_block("wiki", "notes", true, Some(7), ""));
    let t_off = Target { settings: &off, state_root: &state, freeze_root: &freeze };
    let t_on = Target { settings: &on, state_root: &state, freeze_root: &freeze };
    let s1 = d1("none");
    accept_deploy(&t_off, &s1, None, A, now0()).unwrap(); // ungated: no approval needed
    assert!(accept_deploy(&t_on, &s1, None, A, now0()).is_err(), "the replay must still be refused");
    let s2 = deploy("wiki", "notes", 2, "none", A, NA, "none");
    let e = accept_deploy(&t_on, &s2, None, A, now0()).unwrap_err();
    assert!(e.0.contains("passkey approval"), "{e}");
    assert_eq!(peek_last(&state), 1, "the refused approval burned no number");
    accept_deploy(&t_on, &s2, Some(&approval(&key(7), &s2)), A, now0()).unwrap();
    assert_eq!(peek_last(&state), 2);
}

// ---- freezes: what counts, and the window the check runs in ----

#[test]
fn freeze_file_empty_unreadable_symlink_or_fifo_all_freeze() {
    // A freeze file is a marker, not content: empty, unreadable, linked or pipe must
    // all count, or a hotfix could run over an env the operator put out of action.
    let outside = tempfile::tempdir().unwrap();
    let stmt = || deploy("wiki", "notes", 1, "none", A, NA, "hotfix");
    // Empty.
    let r = rig_plain();
    std::fs::write(r.freeze.join("wiki"), "").unwrap();
    assert!(frozen(&r.freeze, "wiki"), "an empty freeze file counts");
    r.refused_no_burn(&stmt(), None, A, now0(), 0, 0, "frozen");
    // Unreadable: the content cannot even be looked at, but its existence still counts.
    let r = rig_plain();
    std::fs::write(r.freeze.join("wiki"), "do not touch").unwrap();
    std::fs::set_permissions(r.freeze.join("wiki"), std::fs::Permissions::from_mode(0o000)).unwrap();
    assert!(frozen(&r.freeze, "wiki"), "an unreadable freeze file counts");
    r.refused_no_burn(&stmt(), None, A, now0(), 0, 0, "frozen");
    // A symlink to a file outside the freeze folder.
    let r = rig_plain();
    std::fs::write(outside.path().join("real"), "").unwrap();
    std::os::unix::fs::symlink(outside.path().join("real"), r.freeze.join("wiki")).unwrap();
    assert!(frozen(&r.freeze, "wiki"), "a live symlink counts");
    r.refused_no_burn(&stmt(), None, A, now0(), 0, 0, "frozen");
    // A dangling symlink: the target does not even exist.
    let r = rig_plain();
    std::os::unix::fs::symlink(r.freeze.join("gone"), r.freeze.join("wiki")).unwrap();
    assert!(frozen(&r.freeze, "wiki"), "a dangling symlink counts");
    r.refused_no_burn(&stmt(), None, A, now0(), 0, 0, "frozen");
    // A fifo: the check must not hang on it and must still count it.
    let r = rig_plain();
    let p = CString::new(r.freeze.join("wiki").to_str().unwrap()).unwrap();
    unsafe { assert_eq!(libc::mkfifo(p.as_ptr(), 0o600), 0) };
    assert!(frozen(&r.freeze, "wiki"), "a fifo counts");
    r.refused_no_burn(&stmt(), None, A, now0(), 0, 0, "frozen");
}

#[test]
fn freeze_planted_mid_check_cannot_stop_that_deploy() {
    // The freeze is checked at the START of the call, before the machine-wide lock, so a
    // freeze that appears mid-flight cannot stop that deploy — the check is a point-in-time
    // read. A thread keeps trying deploys while the main thread plants and removes the
    // freeze, recording a success that STARTED before a plant and finished after it.
    let r = rig_plain();
    let (s, state, freeze) = (r.settings.clone(), r.state.clone(), r.freeze.clone());
    let freeze_path = freeze.join("wiki");
    // Planted 2 ms; the 100 µs gap is shorter than one acceptance (~170 µs), so an attempt
    // starting in a gap still has its checks open when the freeze is planted again. The
    // count is bumped once per plant (after the write), so a success that sees a higher
    // count than the one it read on entry had a freeze planted inside it.
    let plants = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let (done, stop) = (Arc::new(std::sync::atomic::AtomicBool::new(false)), Arc::new(std::sync::atomic::AtomicBool::new(false)));
    let (th_plants, th_done, th_stop) = (Arc::clone(&plants), Arc::clone(&done), Arc::clone(&stop));
    let th = thread::spawn(move || {
        let t = Target { settings: &s, state_root: &state, freeze_root: &freeze };
        let (mut seq, mut frozen_rejections, mut overlap) = (1u64, 0u32, false);
        // Until both are seen: an overlap can come first, before any attempt meets a planted
        // freeze (build 313, 14 Dec: overlap on the first plant, no rejection yet).
        while !th_stop.load(std::sync::atomic::Ordering::Relaxed) && !(overlap && frozen_rejections > 0) {
            let c0 = th_plants.load(std::sync::atomic::Ordering::Relaxed);
            match accept_deploy(&t, &deploy("wiki", "notes", seq, "none", A, NA, "none"), None, A, now0()) {
                Ok((_d, _st)) => {
                    if th_plants.load(std::sync::atomic::Ordering::Relaxed) > c0 {
                        overlap = true;
                    }
                    seq += 1;
                }
                Err(e) if e.0.contains("frozen") => frozen_rejections += 1,
                Err(_) => thread::sleep(Duration::from_micros(200)),
            }
        }
        th_done.store(true, std::sync::atomic::Ordering::Relaxed);
        (frozen_rejections, overlap)
    });
    // Trials are capped by the plant count, not the wall clock: under load a descheduled
    // worker loses wall-clock time it never got, and that is what failed this test once on
    // 19 Oct. Each ~2.1 ms plant cycle gives the ~170 µs acceptance a ~8% chance of a
    // plant landing inside it, so a miss needs thousands of unlucky cycles in a row. The
    // 60 s wall clock only bounds a wedged loop.
    const PLANTS: u64 = 30_000;
    let until = Instant::now() + Duration::from_secs(60);
    while !done.load(std::sync::atomic::Ordering::Relaxed) && plants.load(std::sync::atomic::Ordering::Relaxed) < PLANTS && Instant::now() < until {
        std::fs::write(&freeze_path, "").unwrap();
        plants.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        thread::sleep(Duration::from_millis(2));
        std::fs::remove_file(&freeze_path).unwrap();
        thread::sleep(Duration::from_micros(100)); // the gap the thread's attempts land in
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let (rejections, overlap) = th.join().unwrap();
    assert!(rejections > 0, "a planted freeze must refuse the fresh checks");
    assert!(overlap, "no deploy was caught finishing after a freeze was planted during it — the check window was not hit in the trial budget");
}

// ---- lock and unlock boundaries ----

#[test]
fn lock_window_off_by_one_at_the_exact_second() {
    // A one-second error would let a deploy slip through early against the operator's time.
    let r = rig_plain();
    let t = r.t();
    let end = now0() + 100; // the lock lapses at 10:06:40Z
    accept_lock(&t, &lock_text("wiki", 1, ts(end).as_str()), None, now0()).unwrap();
    // One second before the end: still locked. (Deploys, locks and unlocks share one
    // counter, so the deploy wants seq 2.)
    assert!(accept_deploy(&t, &deploy("wiki", "notes", 2, "none", A, NA, "none"), None, A, end - 1).is_err(), "locked until its last second");
    // At the exact second it ends: lapsed, the deploy runs.
    let (_, st) = accept_deploy(&t, &deploy("wiki", "notes", 2, "none", A, NA, "none"), None, A, end).unwrap();
    drop(st);
    // At `end` the old lock has lapsed, so a new lock's own end time is the one kept:
    // ending exactly now is already lapsed and must be refused...
    let e = accept_lock(&t, &lock_text("wiki", 3, ts(end).as_str()), None, end).unwrap_err();
    assert!(e.0.contains("lapsed"), "{e}");
    // ...while one that ends one second from now holds right now.
    let (_, kept) = accept_lock(&t, &lock_text("wiki", 3, ts(end + 1).as_str()), None, end).unwrap();
    assert_eq!(kept, Some(end + 1), "with no stronger lock in place, the new end time is kept");
    // And that second really is the last: at end+1 the env takes a deploy again.
    assert!(accept_deploy(&t, &deploy("wiki", "notes", 4, "none", A, NA, "none"), None, A, end + 1).is_ok());
}

#[test]
fn unlock_of_a_superseded_lock_is_refused_and_burns_nothing() {
    // An unlock naming an OLDER lock must not clear the NEWER one in place, and the
    // refusal must burn no number, so the correct unlock still has its sequence free.
    let r = rig_plain();
    let t = r.t();
    accept_lock(&t, &lock_text("wiki", 5, "2026-11-13T00:00:00Z"), None, now0()).unwrap();
    accept_lock(&t, &lock_text("wiki", 8, "2026-11-13T00:00:00Z"), None, now0()).unwrap(); // replaces 5
    let e = accept_unlock(&t, &unlock_text("wiki", 9, 5), None, now0()).unwrap_err();
    assert!(e.0.contains("lock in place is 8"), "{e}");
    assert_eq!(peek_last(&r.state), 8, "the refused unlock burned no number");
    // The unlock that names the lock in place clears it.
    accept_unlock(&t, &unlock_text("wiki", 9, 8), None, now0()).unwrap();
    assert_eq!(peek_last(&r.state), 9);
}

// ---- two calls racing for the same sequence number ----

#[test]
fn two_racing_deploys_same_seq_exactly_one_wins() {
    // If two calls could record the same sequence number, one approval would authorize
    // two installs: under the machine-wide lock exactly one may win a given number.
    let r = rig_plain();
    let text = deploy("wiki", "notes", 42, "none", A, NA, "none");
    // Each thread owns its view of the settings and state folder.
    let spawn = |s: Settings, st: PathBuf, txt: String| {
        let freeze = r.freeze.clone();
        thread::spawn(move || {
            let t = Target { settings: &s, state_root: &st, freeze_root: &freeze };
            accept_deploy(&t, &txt, None, A, now0())
        })
    };
    let a = spawn(r.settings.clone(), r.state.clone(), text.clone());
    let b = spawn(r.settings.clone(), r.state.clone(), text.clone());
    let (ra, rb) = (a.join().unwrap(), b.join().unwrap());
    assert_eq!(ra.is_ok() as usize + rb.is_ok() as usize, 1, "exactly one may win seq 42: {:?} | {:?}", ra.is_ok(), rb.is_ok());
    drop((ra, rb)); // the winner holds the machine-wide lock until dropped
    assert_eq!(r.counters(), (42, 1), "the winner burned seq 42 exactly once");
    // And the loser's statement can never come back: the number is used.
    r.refused_no_burn(&text, None, A, now0(), 42, 1, "already used");
}
