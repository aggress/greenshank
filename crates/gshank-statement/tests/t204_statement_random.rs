//! Over 15,000 one-byte edits of the three statement shapes, parsing then re-serialising
//! gives back the same bytes whenever the parser accepts a copy (crate doc: "exactly one
//! way to write each statement"); the time and freshness helpers agree with their doc
//! comments over random input.

use gshank_statement::{Statement, format_time, parse_time};

/// One draw from a xorshift state (the same recipe as gshank-receive's t81 test).
fn draw(x: &mut u64, n: usize) -> usize {
    *x ^= *x << 13;
    *x ^= *x >> 7;
    *x ^= *x << 17;
    (*x % n as u64) as usize
}

/// ASCII bytes, including controls: the statements are ASCII, so an ASCII edit keeps a
/// copy a valid string to hand to the parser.
fn pool() -> [u8; 128] {
    let mut p = [0u8; 128];
    for (i, b) in p.iter_mut().enumerate() {
        *b = i as u8;
    }
    p
}

fn one_byte_edit(v: &mut Vec<u8>, xs: &mut u64, pool: &[u8]) {
    match draw(xs, 3) {
        0 => {
            let i = draw(xs, v.len());
            v[i] = pool[draw(xs, pool.len())];
        }
        1 => {
            let i = draw(xs, v.len() + 1);
            v.insert(i, pool[draw(xs, pool.len())]);
        }
        _ => {
            v.remove(draw(xs, v.len()));
        }
    }
}

const DEPLOY: &str = "greenshank-deploy/1\ntarget_seq=17\ndeployment=1042\nproject=shop\nenv=web1\nhost=web1\napp=shop\nrelease=v39\ncommit=a91e3c24e3257fb6677e111ac1c179b028581415\nartifact=blake3:9f2c41d70b88e81abcf815325242c586636d56a7d60a45e2490f2ce83279a3de\nfrom=blake3:77d0f9c4987336991c60f3fbab3f311bd0c053906831d7fa9268a127e0448604\nnot_before=2026-11-12T10:02:00Z\nnot_after=2026-11-12T11:02:00Z\nlock_override=none\nnonce=33e80f836e5904ba28c5676d6f48d894\n";
const LOCK: &str = "greenshank-lock/1\ntarget_seq=18\nenv=web1\nhost=web1\nreason=shop clean-run period\nuntil=2026-11-10T00:00:00Z\nnot_before=2026-10-10T08:00:00Z\nnot_after=2026-10-10T08:30:00Z\nnonce=0123456789abcdef0123456789abcdef\n";
const UNLOCK: &str = "greenshank-unlock/1\ntarget_seq=19\nenv=web1\nhost=web1\nlock_seq=18\nnot_before=2026-11-10T08:00:00Z\nnot_after=2026-11-10T08:30:00Z\nnonce=0123456789abcdef0123456789abcdef\n";

#[test]
fn an_accepted_one_byte_edit_is_its_own_canonical_form() {
    for base in [DEPLOY, LOCK, UNLOCK] {
        assert!(Statement::parse(base).is_ok(), "the base {base:?} parses");
        let mut xs: u64 = 0x9e3779b97f4a7c15;
        let pool = pool();
        for _ in 0..5000 {
            let mut v = base.as_bytes().to_vec();
            one_byte_edit(&mut v, &mut xs, &pool);
            if v == base.as_bytes() {
                continue; // the edit left the input identical
            }
            let copy = String::from_utf8(v).unwrap();
            if let Ok(s) = Statement::parse(&copy) {
                assert_eq!(s.to_text(), copy, "accepted copy is not canonical:\n{copy}");
            }
        }
    }
}

#[test]
fn parse_time_round_trips_and_never_panics_over_random_input() {
    let mut xs: u64 = 0x2f6e2b1c07502f6e;
    // 2000-01-01T00:00:00Z through 2199-12-31.
    for _ in 0..5000 {
        let t = 946_684_800 + draw(&mut xs, 4_102_444_800 - 946_684_800) as u64;
        assert_eq!(parse_time(&format_time(t)), Some(t));
    }
    const ALPHABET: &[u8] = b"0123456789-:TZtAaz \n";
    for _ in 0..5000 {
        let len = draw(&mut xs, 26);
        let s: String = (0..len).map(|_| ALPHABET[draw(&mut xs, ALPHABET.len())] as char).collect();
        if let Some(t) = parse_time(&s) {
            // A parsed time has the exact documented shape and a real date.
            assert_eq!(format_time(t), s, "parsed {s:?} to {t} but that formats differently");
        }
    }
}

/// The plain reading of `check_fresh`'s doc comment.
fn fresh_ref(nb: u64, na: u64, seq: u64, now: u64, last: u64) -> bool {
    na - nb <= 3600 && nb <= now + 300 && now >= nb && now < na && seq > last && seq <= last.saturating_add(1000)
}

#[test]
fn check_fresh_agrees_with_its_doc_comment_on_random_clocks() {
    for base in [DEPLOY, LOCK, UNLOCK] {
        let s = Statement::parse(base).unwrap();
        let (nb, na, seq) = match &s {
            Statement::Deploy(d) => (d.not_before, d.not_after, d.target_seq),
            Statement::Lock(l) => (l.not_before, l.not_after, l.target_seq),
            Statement::Unlock(u) => (u.not_before, u.not_after, u.target_seq),
        };
        let mut xs: u64 = 0x8853fbbf39e68c17;
        for _ in 0..5000 {
            let now = if draw(&mut xs, 3) == 0 {
                // Around the window, where the rules change.
                nb + draw(&mut xs, 9000) as u64 - 4000
            } else {
                draw(&mut xs, 4_000_000_000) as u64
            };
            let last = match draw(&mut xs, 4) {
                0 => seq.saturating_sub(1),
                1 => seq,
                2 => seq + 1,
                _ => draw(&mut xs, 3000) as u64,
            };
            let got = s.check_fresh(now, last).is_ok();
            assert_eq!(got, fresh_ref(nb, na, seq, now, last), "now={now} last={last} for {base:?}");
        }
    }
}
