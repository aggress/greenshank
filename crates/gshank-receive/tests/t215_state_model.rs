//! The receiver's state against a plain model: 1,000 random operations (3,000 took 13 s) on an `EnvState` in a
//! tempdir, each checked against the model and re-read through a fresh `open` (and a lock-free
//! `peek`), with `use_seq` refused exactly at and below the last and the counters never going
//! down.

use gshank_receive::state::{EnvLock, EnvState, Phase};

/// One draw from a xorshift state (the same recipe as gshank-receive's t81 test).
fn draw(x: &mut u64, n: usize) -> usize {
    *x ^= *x << 13;
    *x ^= *x >> 7;
    *x ^= *x << 17;
    (*x % n as u64) as usize
}

const PHASES: [Phase; 7] = [Phase::Idle, Phase::Staging, Phase::Switching, Phase::Installing, Phase::Checking, Phase::Applying, Phase::WaitingRoot];

/// What the model says a reading should give.
struct Model {
    last: u64,
    attempts: u64,
    hash: Option<String>,
    lock: Option<EnvLock>,
    phase: Phase,
    deploy: Option<String>,
}

fn hex(xs: &mut u64, n: usize) -> String {
    let d: &[u8] = b"0123456789abcdef";
    (0..n).map(|_| d[draw(xs, 16)] as char).collect()
}

fn word(xs: &mut u64, n: usize) -> String {
    let c: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
    (0..n).map(|_| c[draw(xs, 26)] as char).collect()
}

fn check(s: &EnvState, m: &Model, i: u64) {
    assert_eq!(s.last_seq().unwrap(), m.last, "last after op {i}");
    assert_eq!(s.deploy_attempts().unwrap(), m.attempts, "attempts after op {i}");
    assert_eq!(s.current_hash().unwrap(), m.hash.clone(), "hash after op {i}");
    assert_eq!(s.locked().unwrap(), m.lock.clone(), "lock after op {i}");
    assert_eq!(s.phase().unwrap(), m.phase, "phase after op {i}");
    assert_eq!(s.last_deploy().unwrap(), m.deploy.clone(), "deploy after op {i}");
}

#[test]
fn the_state_matches_a_plain_model_over_random_ops() {
    let d = tempfile::tempdir().unwrap();
    let env = "web1";
    let mut xs: u64 = 0x5851f42d4c957f2d;
    let mut m = Model { last: 0, attempts: 0, hash: None, lock: None, phase: Phase::Idle, deploy: None };
    let mut s = EnvState::open(d.path(), env).unwrap();
    for i in 0..1000u64 {
        let (before_last, before_attempts) = (m.last, m.attempts);
        match draw(&mut xs, 8) {
            0 => {
                let seq = [m.last, m.last.saturating_sub(1), m.last + 1 + draw(&mut xs, 4) as u64, draw(&mut xs, 1000) as u64][draw(&mut xs, 4)];
                if seq > m.last {
                    s.use_seq(seq).unwrap();
                    m.last = seq;
                } else {
                    assert!(s.use_seq(seq).is_err(), "seq {seq} at or below {before_last} was accepted");
                }
            }
            1 => {
                s.count_deploy_attempt().unwrap();
                m.attempts += 1;
            }
            2 => {
                let h = format!("blake3:{}", hex(&mut xs, 32));
                s.set_current_hash(&h).unwrap();
                m.hash = Some(h);
            }
            3 => {
                s.clear_current_hash().unwrap();
                m.hash = None;
            }
            4 => {
                let seq = 1 + draw(&mut xs, 1000) as u64;
                let until = if draw(&mut xs, 2) == 0 { None } else { Some(1 + draw(&mut xs, 1_000_000) as u64) };
                let len = 1 + draw(&mut xs, 12);
                let reason = word(&mut xs, len);
                s.lock(seq, until, &reason).unwrap();
                m.lock = Some(EnvLock { seq, until, reason });
            }
            5 => {
                s.unlock().unwrap();
                m.lock = None;
            }
            6 => {
                let p = PHASES[draw(&mut xs, PHASES.len())];
                s.set_phase(p).unwrap();
                m.phase = p;
            }
            _ => {
                let v = format!("v{}-{} {} 7", word(&mut xs, 4), draw(&mut xs, 9), hex(&mut xs, 12));
                s.set_last_deploy(&v).unwrap();
                m.deploy = Some(v);
            }
        }
        // The counters only ever go up.
        assert!(m.last >= before_last && m.attempts >= before_attempts, "a counter went down at op {i}");
        // The live state, a lock-free peek, and a fresh open all agree with the model.
        check(&s, &m, i);
        let p = EnvState::peek(d.path(), env);
        check(&p, &m, i);
        drop(s);
        s = EnvState::open(d.path(), env).unwrap();
        check(&s, &m, i);
    }
}
