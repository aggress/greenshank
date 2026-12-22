//! Root-file text checks over 10,000 random byte strings: `check_text` agrees with a plain
//! reading of its doc comment, `escape`/`escape_line` give back the original bytes through
//! a small unescape, and `short_code` is `Some` exactly for 64 lowercase hex characters.

use gshank_core::rootfile::{MAX_ROOT_FILE, check_text, escape, escape_line, short_code};

/// One draw from a xorshift state (the same recipe as gshank-receive's t81 test).
fn draw(x: &mut u64, n: usize) -> usize {
    *x ^= *x << 13;
    *x ^= *x >> 7;
    *x ^= *x << 17;
    (*x % n as u64) as usize
}

/// The doc comment, plainly: printable ASCII (0x20-0x7e), tab and newline only, at most
/// `MAX_ROOT_FILE` bytes, not empty.
fn text_ok(b: &[u8]) -> bool {
    !b.is_empty() && b.len() <= MAX_ROOT_FILE && b.iter().all(|&c| c == 0x09 || c == 0x0a || (0x20..=0x7e).contains(&c))
}

/// The small unescape the task asks for: `\\` and `\xNN`, every other byte as itself.
/// `None` if the output holds an escape this table does not know.
fn unescape(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'\\' {
            out.push(b[i]);
            i += 1;
            continue;
        }
        match (b.get(i + 1).copied(), b.get(i + 2).copied(), b.get(i + 3).copied()) {
            (Some(b'\\'), _, _) => {
                out.push(b'\\');
                i += 2;
            }
            (Some(b'x'), Some(h1), Some(h2)) => {
                let d1 = (h1 as char).to_digit(16)? as u8;
                let d2 = (h2 as char).to_digit(16)? as u8;
                out.push(d1 << 4 | d2);
                i += 4;
            }
            _ => return None,
        }
    }
    Some(out)
}

/// Boundary bytes, so the printable range's edges and the allowed controls are met often.
const POOL: &[u8] = &[0, 1, 8, 9, 10, 11, 12, 31, 32, 33, 64, 79, 80, 92, 126, 127, 128, 200, 255];

fn random_bytes(xs: &mut u64, n: usize) -> Vec<u8> {
    (0..n).map(|_| if draw(xs, 2) == 0 { draw(xs, 256) as u8 } else { POOL[draw(xs, POOL.len())] }).collect()
}

#[test]
fn check_text_agrees_with_its_doc_comment_on_random_bytes() {
    let mut xs: u64 = 0xbf58476d1ce4e5b9;
    for i in 0..10000u64 {
        let n = draw(&mut xs, 301);
        let b = random_bytes(&mut xs, n);
        assert_eq!(check_text(&b).is_ok(), text_ok(&b), "string {i} ({} bytes)", b.len());
    }
    // A few right around the size cap: valid and invalid at each size.
    for extra in [0isize, 1, 2, 3] {
        for first in [0x20u8, 0x01] {
            let mut b = vec![0x20; (MAX_ROOT_FILE as isize + extra) as usize];
            b[0] = first;
            assert_eq!(check_text(&b).is_ok(), text_ok(&b), "cap+{extra} first={first:#04x}");
        }
    }
}

#[test]
fn escape_and_escape_line_give_the_bytes_back() {
    let mut xs: u64 = 0x94d049bb133111eb;
    for i in 0..10000u64 {
        let n = draw(&mut xs, 301);
        let b = random_bytes(&mut xs, n);

        let e = escape(&b);
        for c in e.chars() {
            assert!(c == '\n' || c == '\t' || (0x20..=0x7e).contains(&(c as u8)), "string {i}: escape gave {c:?}");
        }
        assert_eq!(unescape(&e).as_deref(), Some(b.as_slice()), "string {i}: escape did not give the bytes back");

        let l = escape_line(&b);
        for c in l.chars() {
            assert!((0x20..=0x7e).contains(&(c as u8)), "string {i}: escape_line gave {c:?}");
        }
        assert_eq!(unescape(&l).as_deref(), Some(b.as_slice()), "string {i}: escape_line did not give the bytes back");
    }
}

#[test]
fn short_code_is_some_exactly_for_64_lowercase_hex() {
    let chars: &[u8] = b"0123456789abcdefABCDEFghxyz-";
    let mut xs: u64 = 0x27d4eb2f165667c5;
    for i in 0..10000u64 {
        // The first thousand hover on the length boundary; the rest are any length.
        let n = if i < 1000 { [63usize, 64, 65][draw(&mut xs, 3)] } else { draw(&mut xs, 81) };
        let s: String = (0..n).map(|_| chars[draw(&mut xs, chars.len())] as char).collect();
        let want = s.len() == 64 && s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c));
        assert_eq!(short_code(&s).is_some(), want, "string {i}: {s:?}");
        if let Some(code) = short_code(&s) {
            assert_eq!(code, &s[..8], "string {i}: the code is not the first 8 characters");
        }
    }
}
