//! Every prefix of the captured cargo error line, 2,000 byte-damaged copies of it, and
//! 2,000 random stderr lines for `is_lockfile_stale`: nothing panics, and a strict prefix
//! of a JSON line is never read as a diagnostic or a build-finished line.

use std::path::Path;

use gshank_parse::{CargoLine, is_lockfile_stale, parse_cargo_line};

/// One draw from a xorshift state (the same recipe as gshank-receive's t81 test).
fn draw(x: &mut u64, n: usize) -> usize {
    *x ^= *x << 13;
    *x ^= *x >> 7;
    *x ^= *x << 17;
    (*x % n as u64) as usize
}

fn fixture(name: &str) -> String {
    std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(name)).unwrap()
}

fn reads_complete(l: &CargoLine) -> bool {
    matches!(l, CargoLine::Message { .. } | CargoLine::Finished { .. })
}

#[test]
fn no_strict_prefix_of_a_cargo_line_is_read_as_complete() {
    for line in fixture("cargo-compile-error.jsonl").lines() {
        for p in 0..line.len() {
            let r = parse_cargo_line(&line[..p]); // no panic
            assert!(!reads_complete(&r), "prefix of length {p} of the line was read as complete: {r:?}");
        }
        // The whole line reads as its own kind: the error as a diagnostic, the
        // build-finished as finished, the note as other.
        let r = parse_cargo_line(line);
        if line.contains(r#""level":"error""#) {
            assert!(matches!(r, CargoLine::Message { .. }), "the full line {line:?} lost its diagnostic");
        } else if line.contains(r#""reason":"build-finished""#) {
            assert!(matches!(r, CargoLine::Finished { .. }), "the full line {line:?} lost its finished state");
        } else {
            assert!(matches!(r, CargoLine::Other), "the full line {line:?} was read as {r:?}");
        }
    }
}

#[test]
fn damaged_copies_of_the_cargo_line_never_panic() {
    let text = fixture("cargo-compile-error.jsonl");
    let line = text.lines().next().unwrap();
    // ASCII replacements keep the copy valid UTF-8, as the task asks.
    let pool: &[u8] = b"{}[]\",:0123456789abcXYZ \n";
    let mut xs: u64 = 0x85a308d313198a2e;
    for _ in 0..2000 {
        let mut chars: Vec<char> = line.chars().collect();
        for _ in 0..(1 + draw(&mut xs, 4)) {
            let i = draw(&mut xs, chars.len());
            let c = pool[draw(&mut xs, pool.len())];
            chars[i] = c as char;
        }
        let s: String = chars.into_iter().collect();
        let _ = parse_cargo_line(&s); // no panic
    }
}

#[test]
fn a_compiler_crash_is_a_diagnostic_like_an_error() {
    let ice = r#"{"reason":"compiler-message","message":{"level":"error: internal compiler error","message":"the compiler crashed","spans":[{"file_name":"/repo/src/lib.rs","line_start":7,"column_start":3,"is_primary":true}]}}"#;
    let CargoLine::Message { diagnostic, .. } = parse_cargo_line(ice) else { panic!("an ICE line must be a diagnostic") };
    assert_eq!(diagnostic.level, "error: internal compiler error", "the level text is kept as it came");
    assert_eq!(diagnostic.file.as_deref(), Some("/repo/src/lib.rs"));
    assert_eq!(diagnostic.line, Some(7));
    for level in ["note", "help"] {
        let line = format!(r#"{{"reason":"compiler-message","message":{{"level":"{level}","message":"x","spans":[]}}}}"#);
        assert_eq!(parse_cargo_line(&line), CargoLine::Other, "level {level} stays Other");
    }
}

#[test]
fn lockfile_stale_holds_on_the_fixture_and_never_panics_on_random_lines() {
    let stale = fixture("cargo-lockfile-stale.stderr");
    let line = stale.lines().find(|l| l.contains("Cargo.lock") && l.contains("--locked")).expect("the fixture's stale line");
    assert!(is_lockfile_stale(line), "the fixture line must stay true: {line:?}");

    // Random lines built from the words that decide the answer, plus noise.
    let bits = ["lock file", "Cargo.lock", "--locked", "error:", "warning:", "Updating crates.io index", "the", "needs to be updated", "because", "of", "x"];
    let mut xs: u64 = 0x243f6a8885a308d3;
    let mut buf: Vec<char> = Vec::new();
    for _ in 0..2000 {
        buf.clear();
        for _ in 0..draw(&mut xs, 60) {
            if draw(&mut xs, 3) == 0 {
                buf.push(' ');
            } else {
                let b = bits[draw(&mut xs, bits.len())];
                buf.extend(b.chars());
            }
        }
        let s: String = buf.iter().collect();
        let _ = is_lockfile_stale(&s); // no panic
    }
}
