//! Task t132: the rootfile promises the other acceptance files leave open — the exact
//! refusal messages, and `look_at`'s end-of-file and NUL handling.

use gshank_core::rootfile::{check_text, look_at, short_code};

#[test]
fn an_empty_file_is_named_as_empty() {
    assert_eq!(check_text(b"").unwrap_err(), "the file is empty");
}

#[test]
fn an_oversized_file_says_its_own_size() {
    let e = check_text(&vec![b'a'; 64 * 1024 + 1]).unwrap_err();
    assert_eq!(e, "the file is 65537 bytes; at most 65536 are accepted");
}

#[test]
fn a_bad_byte_is_named_by_offset_and_value_never_itself() {
    // The screen must stay clean: the message holds the offset and the byte's hex value,
    // never the byte, so a stray escape can't act on the terminal.
    let e = check_text(b"ok\x1b[2K").unwrap_err();
    assert_eq!(e, "byte 2 is 0x1b, not printable ASCII");
    assert!(e.is_ascii());
}

#[test]
fn a_too_long_hash_is_not_a_short_code() {
    let h = "9f2c41d70b88e81abcf815325242c586636d56a7d60a45e2490f2ce83279a3de";
    assert_eq!(short_code(&format!("{h}0")), None, "65 hex digits is not a sha256");
}

#[test]
fn a_nul_ends_a_line_like_a_newline() {
    let found: Vec<(usize, String)> = look_at("[Service]\nUser=root\0ExecStart=+/bin/sh\n").into_iter().map(|l| (l.line, l.key)).collect();
    assert_eq!(found, [(2, "User".to_string()), (3, "ExecStart".to_string())]);
}

#[test]
fn an_open_continuation_at_end_of_file_is_judged() {
    // A final line ending in a backslash still forms a (truncated) logical line; if it
    // were dropped, "+/bin/sh" would pass the page silent.
    let found: Vec<(usize, String)> = look_at("[Service]\nExecStart=+/bin/sh \\ ").into_iter().map(|l| (l.line, l.key)).collect();
    assert_eq!(found, [(2, "ExecStart".to_string())]);
}

#[test]
fn a_continuation_reaching_the_last_line_joins_without_a_final_newline() {
    let found: Vec<(usize, String)> = look_at("[Service]\nUser=\\\nroot").into_iter().map(|l| (l.line, l.key)).collect();
    assert_eq!(found, [(2, "User".to_string())]);
}
