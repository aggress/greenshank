//! Run ids: `new_run_id` always makes an id `is_valid_run_id` accepts, and the validator
//! agrees with its shape rule over 10,000 random strings; a `/`, a `.` or a NUL (a run id
//! becomes a folder name) is never valid.

use gshank_core::time::{is_valid_run_id, new_run_id};

/// One draw from a xorshift state (the same recipe as gshank-receive's t81 test).
fn draw(x: &mut u64, n: usize) -> usize {
    *x ^= *x << 13;
    *x ^= *x >> 7;
    *x ^= *x << 17;
    (*x % n as u64) as usize
}

/// The rule, read plainly: `c-`, 8 digits, `-`, 6 digits, `-`, 4 lowercase hex, exactly.
fn valid_ref(id: &str) -> bool {
    let b = id.as_bytes();
    b.len() == 22
        && b[0] == b'c'
        && b[1] == b'-'
        && b[2..10].iter().all(u8::is_ascii_digit)
        && b[10] == b'-'
        && b[11..17].iter().all(u8::is_ascii_digit)
        && b[17] == b'-'
        && b[18..22].iter().all(|c: &u8| c.is_ascii_digit() || (b'a'..=b'f').contains(c))
}

#[test]
fn every_new_run_id_is_valid() {
    for i in 0..1000u64 {
        let id = new_run_id();
        assert!(is_valid_run_id(&id), "id {i}: {id}");
    }
}

#[test]
fn validity_agrees_with_the_shape_rule_on_random_strings() {
    let pool: &[u8] = b"c-0123456789abcdefABCDEF/.";
    let mut xs: u64 = 0x6d2b79f527355eda;
    for i in 0..10000u64 {
        let len = draw(&mut xs, 31);
        let s: String = (0..len).map(|_| pool[draw(&mut xs, pool.len())] as char).collect();
        assert_eq!(is_valid_run_id(&s), valid_ref(&s), "string {i}: {s:?}");
    }
}

#[test]
fn a_slash_dot_or_nul_never_makes_a_valid_id() {
    let pool: &[u8] = b"c-0123456789abcdefABCDEF/.\0";
    let mut xs: u64 = 0x1289e798165698c5;
    for i in 0..10000u64 {
        let len = 1 + draw(&mut xs, 30);
        let mut s: String = (0..len).map(|_| pool[draw(&mut xs, pool.len())] as char).collect();
        // Guarantee at least one of the three.
        let at = draw(&mut xs, s.len());
        s.replace_range(at..at + 1, ["/", ".", "\0"][draw(&mut xs, 3)]);
        assert!(!is_valid_run_id(&s), "string {i}: {s:?}");
    }
}
