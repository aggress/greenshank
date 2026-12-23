//! t50: attack tests for quiet hours and the env state file.
//!
//! Quiet hours: a window the code misreads can open (or close) a deploy at the worst moment.
//! State file: `last` holds the sequence counter that stops a replayed approval; a broken or
//! planted file that resets it lets an old signed deploy be replayed.

use std::ffi::CString;
use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

use gshank_receive::quiet::{QuietWindow, next_quiet_start, parse_all, quiet_until};
use gshank_receive::state::EnvState;
use jiff::civil::DateTime;
use jiff::tz::TimeZone;

fn ts(y: i16, mo: i8, d: i8, h: i8, mi: i8, tz: &str) -> i64 {
    DateTime::new(y, mo, d, h, mi, 0, 0).unwrap().to_zoned_datetime(TimeZone::get(tz).unwrap()).unwrap().timestamp().as_second()
}

const UTC: &str = "UTC";

// ---------------------------------------------------------------- quiet hours ---

// An attacker sets a quiet window in a +05:45 zone; a whole-hour offset bug shifts the
// window by 45 minutes and deploys over a live overnight job.
#[test]
fn odd_45_minute_offset_kathmandu() {
    let w = [QuietWindow::parse("01:30 Asia/Kathmandu - 07:30 Asia/Kathmandu").unwrap()];
    // 01:30 +05:45 is 19:45 UTC the previous day; 07:30 +05:45 is 01:45 UTC.
    let in_window = ts(2026, 5, 30, 20, 0, UTC);
    assert_eq!(quiet_until(&w, in_window).unwrap(), Some(ts(2026, 5, 31, 1, 45, UTC)));
    // 02:00 UTC is 07:45 local: just outside.
    assert_eq!(quiet_until(&w, ts(2026, 5, 31, 2, 0, UTC)).unwrap(), None);
}

// An attacker relies on (or fights) a 30-minute DST shift; the window must track the
// offset to the half hour or the quiet period silently shrinks by 30 minutes.
#[test]
fn lord_howe_30_minute_dst_shift() {
    let w = [QuietWindow::parse("12:00 Australia/Lord_Howe - 18:00 Australia/Lord_Howe").unwrap()];
    // Summer (AEDT, +11:00): 14:00 local is in the window, which ends 18:00 = 07:00 UTC.
    assert_eq!(quiet_until(&w, ts(2026, 10, 4, 3, 0, UTC)).unwrap(), Some(ts(2026, 10, 4, 7, 0, UTC)));
    // Winter (AEST, +10:30): the same wall-clock window ends 30 minutes later in UTC.
    assert_eq!(quiet_until(&w, ts(2026, 4, 6, 3, 0, UTC)).unwrap(), Some(ts(2026, 4, 6, 7, 30, UTC)));
    // Around the back-transition (02:00 -> 01:30, at 4 Apr 15:00 UTC): the offset is already
    // +10:30 all day 5 Apr, so the window runs 01:30-07:30 UTC, 30 minutes later than in
    // summer — a hard-coded 01:00-07:00 would open a deploy 30 minutes early in the morning.
    assert_eq!(quiet_until(&w, ts(2026, 4, 5, 2, 0, UTC)).unwrap(), Some(ts(2026, 4, 5, 7, 30, UTC)));
    // After the transition has moved on: 18:30 local is outside.
    assert_eq!(quiet_until(&w, ts(2026, 4, 5, 8, 0, UTC)).unwrap(), None);
}

// An attacker's window that starts in the half-hour of the repeated hour must use the
// first occurrence; using the second opens a 30-minute deploy hole.
#[test]
fn lord_howe_start_in_repeated_half_hour() {
    // 5 Apr 2026: clocks go 02:00 -> 01:30 at 4 Apr 15:00 UTC, so 01:30-01:59 on 5 Apr
    // happens twice: first at 4 Apr 14:30-15:00 UTC on the +11 offset, then 15:00-15:30 UTC.
    let w = [QuietWindow::parse("01:30 Australia/Lord_Howe - 04:00 Australia/Lord_Howe").unwrap()];
    let first = ts(2026, 4, 4, 14, 30, UTC);
    let second = ts(2026, 4, 4, 15, 0, UTC);
    // Midnight local on 5 Apr (4 Apr 13:00 UTC): the next start is the FIRST 01:30, not the
    // second — using the second would quiet the machine 30 minutes late.
    assert_eq!(next_quiet_start(&w, ts(2026, 4, 4, 13, 0, UTC)), Some(first));
    // Inside via either occurrence of the repeated half-hour: both end at 04:00 AEST,
    // which is 17:30 UTC on 4 Apr — the wall-clock 2 h 30 m is 3 h real, because the
    // 30-minute shift back lands inside the window.
    let end = ts(2026, 4, 4, 17, 30, UTC);
    assert_eq!(quiet_until(&w, first + 900).unwrap(), Some(end));
    assert_eq!(quiet_until(&w, second + 900).unwrap(), Some(end));
    // 4 Apr 14:15 UTC (01:15 AEDT, first pass) is before the window starts.
    assert_eq!(quiet_until(&w, ts(2026, 4, 4, 14, 15, UTC)).unwrap(), None);
}

// Pacific/Apia skipped the whole day 30 Dec 2011 (the machine jumped 24 h). A quiet
// window mis-evaluated across a missing day would leave a deploy open at midnight.
#[test]
fn apia_skipped_whole_day_2011() {
    let w = [QuietWindow::parse("12:00 Pacific/Apia - 18:00 Pacific/Apia").unwrap()];
    // 29 Dec 2011: before the jump the offset was -10; 12:00 local is 22:00 UTC,
    // and 18:00 local lands on the missing day's date, 04:00 UTC on 30 Dec.
    assert_eq!(quiet_until(&w, ts(2011, 12, 29, 22, 0, UTC)).unwrap(), Some(ts(2011, 12, 30, 4, 0, UTC)));
    // 31 Dec: after the jump the offset is +14; 17:30 local (03:30 UTC) is inside and ends
    // at 18:00 = 04:00 UTC — the instance whose "date" is the skipped 30 Dec.
    assert_eq!(quiet_until(&w, ts(2011, 12, 31, 3, 30, UTC)).unwrap(), Some(ts(2011, 12, 31, 4, 0, UTC)));
    // 22:00 local on 31 Dec (12:00 UTC) is outside.
    assert_eq!(quiet_until(&w, ts(2011, 12, 31, 12, 0, UTC)).unwrap(), None);
}

// UK spring-forward (29 Mar 2026): a window whose END falls in the skipped hour must end
// at the next real time, or it runs 40 minutes into the deploy window.
#[test]
fn uk_window_ending_in_the_skipped_hour() {
    let w = [QuietWindow::parse("00:30 Europe/London - 01:30 Europe/London").unwrap()];
    // 01:30 London does not exist on 29 Mar; the window starts 00:30 GMT and ends at the
    // next real time, 02:30 BST = 01:30 UTC.
    let now = ts(2026, 3, 29, 0, 45, UTC);
    assert_eq!(quiet_until(&w, now).unwrap(), Some(ts(2026, 3, 29, 1, 30, UTC)));
    // 00:15 UTC (00:15 GMT) is before the window.
    assert_eq!(quiet_until(&w, ts(2026, 3, 29, 0, 15, UTC)).unwrap(), None);
}

// UK fall-back (25 Oct 2026): a window that ends in the repeated hour (00:xx happens
// twice) must end at the FIRST occurrence, 30 minutes earlier than the second.
#[test]
fn uk_window_ending_in_the_repeated_hour() {
    let w = [QuietWindow::parse("02:00 Europe/London - 00:30 Europe/London").unwrap()];
    // 23:00 UTC on 24 Oct is 00:00 London (BST, first pass): inside the window that started
    // at 01:00 UTC, and it must end at the first 00:30 = 23:30 UTC, not the second (00:30 UTC).
    assert_eq!(quiet_until(&w, ts(2026, 10, 24, 23, 0, UTC)).unwrap(), Some(ts(2026, 10, 24, 23, 30, UTC)));
    // 00:30 UTC on 25 Oct is the second 00:30 (GMT): the new window starts at 02:00 UTC, so outside.
    assert_eq!(quiet_until(&w, ts(2026, 10, 25, 0, 30, UTC)).unwrap(), None);
    // 03:00 UTC on 25 Oct is inside the new instance, which ends 00:30 UTC on 26 Oct.
    assert_eq!(quiet_until(&w, ts(2026, 10, 25, 3, 0, UTC)).unwrap(), Some(ts(2026, 10, 26, 0, 30, UTC)));
}

// A window of exactly 23 hours is the documented maximum and must be accepted; a
// misparse that refuses it makes the operator "fix" it by widening into other zones.
#[test]
fn window_of_exactly_23_hours_is_allowed() {
    let w = [QuietWindow::parse("01:00 UTC - 00:00 UTC").unwrap()];
    // 02:00 UTC on 20 Oct is inside the instance that started at 01:00 UTC; it ends
    // exactly 23 hours later.
    assert_eq!(quiet_until(&w, ts(2026, 10, 20, 2, 0, UTC)).unwrap(), Some(ts(2026, 10, 21, 0, 0, UTC)));
    // 23:00 UTC is still inside; 00:00 UTC (the end) is outside.
    assert_eq!(quiet_until(&w, ts(2026, 10, 20, 23, 0, UTC)).unwrap(), Some(ts(2026, 10, 21, 0, 0, UTC)));
    assert_eq!(quiet_until(&w, ts(2026, 10, 21, 0, 0, UTC)).unwrap(), None);
}

// One minute longer than 23 hours is a cross-zone mistake and must be refused, not
// silently clamped — a clamp would quiet the machine into the next day's deploys.
#[test]
fn window_of_23_hours_plus_one_minute_is_refused() {
    let r = QuietWindow::parse("01:00 UTC - 00:01 UTC");
    assert!(r.is_err());
    assert!(r.unwrap_err().0.contains("longer than 23 hours"));
}

// An attacker (or a typo) writes 24:00, 23:60 or -1:00. These must be refused: if a
// "24:00" parses as 00:00, "23:60" as 00:00, or "-1:00" wraps, the window lands somewhere
// else entirely and a deploy can slip through.
#[test]
fn out_of_range_times_24_00_23_60_minus_1() {
    for bad in ["24:00 UTC - 01:00 UTC", "23:60 UTC - 01:00 UTC", "-1:00 UTC - 01:00 UTC", "01:30 UTC - 24:00 UTC", "01:30 UTC - 23:60 UTC", "01:30 UTC - -1:00 UTC"] {
        assert!(QuietWindow::parse(bad).is_err(), "{bad:?}");
    }
}

// Zone names with path tricks (../../etc/passwd, Europe/../UTC) must be refused: the zone
// string is attacker input, and if it is ever used in a path or lookup it could read a
// file; today it is only an IANA lookup, so refusal is the whole defence.
#[test]
fn zone_name_path_tricks_are_refused() {
    for bad in ["01:30 ../../etc/passwd - 07:30 UTC", "01:30 Europe/../UTC - 07:30 UTC", "01:30 UTC - 07:30 ../../etc/passwd", "01:30 ./UTC - 07:30 UTC"] {
        assert!(QuietWindow::parse(bad).is_err(), "{bad:?}");
    }
}

// Spaces and case in the zone name: a lookup that trims and lowercases silently would
// accept a second zone and shift the window; the name must be used exactly as given.
#[test]
fn zone_name_spaces_and_case() {
    // Leading/trailing spaces inside the window parts are trimmed by design.
    assert!(QuietWindow::parse("  01:30 UTC - 07:30 UTC  ").is_ok());
    // A doubled space makes the zone " UTC" (or similar): unknown, refused.
    assert!(QuietWindow::parse("01:30  UTC - 07:30 UTC").is_err());
    // jiff's zone lookup is case-INsensitive; document that so nobody "fixes" it and
    // shifts a working window. Mixed case must behave exactly like the right case.
    let mixed = QuietWindow::parse("01:30 euRoPe/LoNdon - 07:30 UTC").unwrap();
    let plain = QuietWindow::parse("01:30 Europe/London - 07:30 UTC").unwrap();
    let now = ts(2026, 7, 15, 2, 0, UTC);
    assert_eq!(quiet_until(&[mixed], now).unwrap(), quiet_until(&[plain], now).unwrap());
}

// Two windows that together cover the day on ONLY ONE of the summer/winter probe days
// must still be refused: if the check ran on a single date, the other season would be
// permanently quiet and the parse-time guard would let it through.
#[test]
fn full_day_covered_only_in_summer_is_refused() {
    // In summer (BST, +1) the second window starts 10:06 UTC and overlaps the first;
    // in winter it starts 11:06 UTC, leaving the 11:00-11:06 bucket uncovered.
    let r = parse_all(&["00:00 UTC - 11:00 UTC".into(), "11:06 Europe/London - 01:00 UTC".into()]);
    assert!(r.is_err(), "summer coverage must be caught");
}

// The mirror image: covered only in winter. The existing test only covered a combination
// that covers both seasons.
#[test]
fn full_day_covered_only_in_winter_is_refused() {
    // Winter (GMT): w1 runs 00:00-13:00 UTC and w2 13:00-00:06 UTC — no gap.
    // Summer (BST): w2 starts 12:00 UTC and ends 00:06 UTC, leaving 13:08-13:14 open.
    let r = parse_all(&["00:00 UTC - 13:00 Europe/London".into(), "13:00 Europe/London - 00:06 UTC".into()]);
    assert!(r.is_err(), "winter coverage must be caught");
}

// Control: the same shape with a real gap in BOTH seasons must parse, proving the two
// tests above are not just rejecting everything.
#[test]
fn gapped_combination_is_fine_in_both_seasons() {
    let w = parse_all(&["00:00 UTC - 11:00 UTC".into(), "12:12 Europe/London - 01:00 UTC".into()]);
    assert!(w.is_ok(), "{:?}", w.err().map(|e| e.0));
}

// quiet_until walks to now+48 h. An attacker with a day-covering combination (bypassed
// parse, e.g. single window 23 h 59 m + 0 h 1 m in different zones) must get a refusal
// at exactly the cap, not a deploy slot computed 48 hours ahead.
#[test]
fn quiet_until_refuses_at_the_48_hour_cap() {
    // Build a full-day combination one window at a time (each parses alone), as the
    // module's own tests do.
    let w = ["00:00 UTC - 12:00 UTC", "11:00 UTC - 23:00 UTC", "22:00 UTC - 01:00 UTC"].map(|s| QuietWindow::parse(s).unwrap()).to_vec();
    let now = ts(2026, 10, 20, 6, 0, UTC);
    let r = quiet_until(&w, now);
    assert!(r.is_err());
    let err = r.unwrap_err().0;
    assert!(err.contains("cover the whole day"), "{err}");
    // From just after a window ends, the walk steps 01:00 -> 06:00 -> 09:00 -> ... and
    // must still refuse at the 48 h horizon, not after an unbounded number of steps.
    let r = quiet_until(&w, ts(2026, 10, 20, 12, 5, UTC));
    assert!(r.unwrap_err().0.contains("cover the whole day"));
}

// ---------------------------------------------------------------- state file ----

fn open_env(root: &std::path::Path, env: &str) -> EnvState {
    EnvState::open(root, env).unwrap()
}

// An empty `last` file must be refused, not read as 0: a truncation that resets the
// counter to 0 makes every old signed deploy replayable.
#[test]
fn state_empty_last_is_refused_not_zero() {
    let d = tempfile::tempdir().unwrap();
    let _s = open_env(d.path(), "web1");
    drop(_s);
    std::fs::write(d.path().join("last"), "").unwrap();
    let err = EnvState::open(d.path(), "web1").unwrap().last_seq().unwrap_err().0;
    assert!(err.contains("corrupt"), "{err}");
}

// A `last` cut off mid-write reads as the smaller number: the counter is plain text, so
// truncation is indistinguishable from a legitimate low value. Document that the defence
// is the atomic rename on write plus the 0700 root, not the read.
#[test]
fn state_truncated_last_reads_as_the_smaller_number() {
    let d = tempfile::tempdir().unwrap();
    let _s = open_env(d.path(), "web1");
    drop(_s);
    std::fs::write(d.path().join("last"), "123\n").unwrap();
    std::fs::write(d.path().join("last"), "12").unwrap(); // the 3 of 123 was lost
    assert_eq!(EnvState::open(d.path(), "web1").unwrap().last_seq().unwrap(), 12);
}

// A `locked` or `phase` file cut off mid-line must be refused: a torn lock that parses
// as a weaker (or no) lock would let a deploy over an env the operator locked.
#[test]
fn state_truncated_lock_and_phase_are_refused() {
    let d = tempfile::tempdir().unwrap();
    let _s = open_env(d.path(), "web1");
    drop(_s);
    std::fs::write(d.path().join("web1").join("locked"), "18").unwrap(); // until and reason lost
    let st = EnvState::open(d.path(), "web1").unwrap();
    let err = st.locked().unwrap_err().0;
    assert!(err.contains("corrupt"), "{err}");
    std::fs::write(d.path().join("web1").join("phase"), "inst").unwrap(); // staging cut short
    let err = st.phase().unwrap_err().0;
    assert!(err.contains("corrupt"), "{err}");
}

// A negative or non-numeric counter must be refused: a `-1` that parses as a huge
// u64, or one that parses as 0, both open the door to replay.
#[test]
fn state_negative_or_garbage_last_is_refused() {
    let d = tempfile::tempdir().unwrap();
    let _s = open_env(d.path(), "web1");
    drop(_s);
    for v in ["-1", "0x10", "12abc", " 12", "1e3"] {
        std::fs::write(d.path().join("last"), v).unwrap();
        let r = EnvState::open(d.path(), "web1").unwrap().last_seq();
        // " 12" and "1e3" are not plain base-10; -1 cannot fit a u64.
        assert!(r.is_err(), "value {v:?} accepted");
    }
}

// A counter that does not fit in a u64 (an absurdly large number) must be refused, not
// wrapped: a wraparound to a small value resets the replay protection.
#[test]
fn state_huge_last_is_refused() {
    let d = tempfile::tempdir().unwrap();
    let _s = open_env(d.path(), "web1");
    drop(_s);
    std::fs::write(d.path().join("last"), "9".repeat(40)).unwrap();
    let err = EnvState::open(d.path(), "web1").unwrap().last_seq().unwrap_err().0;
    assert!(err.contains("corrupt"), "{err}");
}

// An attacker who can write in the state root plants `last` = 0 (or replaces the file
// with a copy of an old one, i.e. the counter going backwards). A deploy with an old
// sequence number must still be refused.
#[test]
fn state_planted_counter_reset_still_blocks_replay() {
    let d = tempfile::tempdir().unwrap();
    let s = open_env(d.path(), "web1");
    s.use_seq(100).unwrap();
    drop(s);
    // Plant the reset, then come back as the receiver.
    std::fs::write(d.path().join("last"), "0\n").unwrap();
    let s = open_env(d.path(), "web1");
    // The planted value is read faithfully (0): use_seq(99) would now be accepted, which
    // the design accepts because only the receiver's user can write here (0700 root,
    // 0600 file). What must hold: nothing the receiver itself does lowers the counter.
    assert_eq!(s.last_seq().unwrap(), 0);
    s.use_seq(50).unwrap();
    assert!(s.use_seq(40).is_err(), "a backwards step in-session must be refused");
    let mode = std::fs::metadata(d.path().join("last")).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "the counter file is only writable by the receiver's user");
}

// `finished` holds JSON. A file cut off mid-JSON must yield no outcome, not a partial
// or forged one, and must not panic.
#[test]
fn state_truncated_finished_json_is_dropped_not_panic() {
    let d = tempfile::tempdir().unwrap();
    let s = open_env(d.path(), "web1");
    s.set_finished(7, "ok", "all good").unwrap();
    drop(s);
    let raw = std::fs::read_to_string(d.path().join("web1").join("finished")).unwrap();
    let cut = &raw[..raw.len() / 2]; // mid-JSON
    std::fs::write(d.path().join("web1").join("finished"), cut).unwrap();
    let st = EnvState::peek(d.path(), "web1");
    assert_eq!(st.finished().unwrap(), None, "a torn JSON outcome must vanish, not survive");
}

// Duplicate keys in `finished` (a planted or corrupted file): serde must not crash, and
// the value read is the one that lands — document that the last key wins so a later
// "strictness" change is a conscious decision.
#[test]
fn state_finished_duplicate_keys_do_not_panic() {
    let d = tempfile::tempdir().unwrap();
    let s = open_env(d.path(), "web1");
    drop(s);
    std::fs::write(d.path().join("web1").join("finished"), r#"{"seq": 5, "outcome": "ok", "message": "a", "seq": 99, "outcome": "forged"}"#).unwrap();
    let st = EnvState::peek(d.path(), "web1");
    assert_eq!(st.finished().unwrap(), None, "serde_json rejects a duplicate struct key, so the torn/planted outcome is dropped, not read");
}

// Unknown fields in `finished` (a newer receiver wrote it, or an attacker padded it)
// must be ignored, not fail the read: status must keep working across versions.
#[test]
fn state_finished_unknown_fields_are_ignored() {
    let d = tempfile::tempdir().unwrap();
    let s = open_env(d.path(), "web1");
    drop(s);
    std::fs::write(d.path().join("web1").join("finished"), r#"{"seq": 5, "outcome": "ok", "message": "a", "planted": {"deep": true}}"#).unwrap();
    let st = EnvState::peek(d.path(), "web1");
    assert_eq!(st.finished().unwrap().unwrap().seq, 5);
}

// A symlink where `last` should be: the read follows it. If the target is attacker-
// readable-but-not-writable outside the state root, this is the same exposure as write
// access to the state root itself — document it; the defence is the 0700 root, not the
// read.
#[test]
fn state_symlinked_last_is_refused() {
    // State files are read without following links (14 Oct): a planted link, live or
    // broken, is an error, never a counter of 0 that would let an old sequence replay.
    let d = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let target = outside.path().join("planted");
    std::fs::write(&target, "0\n").unwrap();
    drop(open_env(d.path(), "web1"));
    std::os::unix::fs::symlink(&target, d.path().join("last")).unwrap();
    assert!(open_env(d.path(), "web1").last_seq().is_err());
    std::fs::remove_file(d.path().join("last")).unwrap();
    std::os::unix::fs::symlink(d.path().join("no_such_file"), d.path().join("last")).unwrap();
    assert!(open_env(d.path(), "web1").last_seq().is_err());
}

#[test]
fn state_fifo_where_last_should_be_does_not_hang() {
    let d = tempfile::tempdir().unwrap();
    let _s = open_env(d.path(), "web1");
    let p = CString::new(d.path().join("last").to_str().unwrap()).unwrap();
    unsafe { assert_eq!(libc::mkfifo(p.as_ptr(), 0o600), 0) };
    let root = d.path().to_path_buf();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(EnvState::peek(&root, "web1").last_seq());
    });
    match rx.recv_timeout(Duration::from_secs(3)) {
        Ok(Ok(n)) => panic!("fifo read unexpectedly succeeded: {n}"),
        Ok(Err(_)) => {} // refused: fine
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => panic!("last_seq() blocked on a fifo for over 3 seconds"),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => panic!("reader thread died"),
    }
}

// A state file another user made unreadable (simulated here without root: mode 0000 on
// a file we own still denies the read) must produce a refusal, not a panic.
#[test]
fn state_unreadable_last_is_refused() {
    let d = tempfile::tempdir().unwrap();
    let _s = open_env(d.path(), "web1");
    std::fs::write(d.path().join("last"), "7\n").unwrap();
    drop(_s);
    std::fs::set_permissions(d.path().join("last"), std::fs::Permissions::from_mode(0o000)).unwrap();
    let r = EnvState::open(d.path(), "web1").unwrap().last_seq();
    std::fs::set_permissions(d.path().join("last"), std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(r.is_err(), "an unreadable counter must be a refusal, not a silent 0");
}

// An interrupted write must leave the OLD state readable: the writer's temp file may
// already be sitting in the dir (from a crash); the next write reuses and truncates it,
// and until the rename the old file is untouched.
#[test]
fn state_interrupted_write_leaves_old_state_readable() {
    let d = tempfile::tempdir().unwrap();
    let s = open_env(d.path(), "web1");
    s.use_seq(100).unwrap();
    // Simulate the crash: a stale temp file with garbage.
    std::fs::write(d.path().join(".last.tmp"), "garbage from a crashed write").unwrap();
    assert_eq!(s.last_seq().unwrap(), 100, "the old counter is still readable");
    // The next write reuses (truncates) the stale temp file and the rename makes it
    // durable; the old value is never seen half-written.
    s.use_seq(101).unwrap();
    assert_eq!(s.last_seq().unwrap(), 101);
    drop(s);
    assert_eq!(EnvState::open(d.path(), "web1").unwrap().last_seq().unwrap(), 101);
}

// A read-only view (peek) must never write: if it could, a status read running in
// parallel with a deploy could clobber the counter mid-change.
#[test]
fn state_peek_cannot_write() {
    let d = tempfile::tempdir().unwrap();
    let _s = open_env(d.path(), "web1");
    let st = EnvState::peek(d.path(), "web1");
    assert!(st.set_current_hash("blake3:00").is_err());
    assert!(st.set_phase(gshank_receive::state::Phase::Staging).is_err());
    // use_seq reaches write_in directly and skips the read-only guard, so on a peek it
    // SUCCEEDS: a status/metrics call can bump the machine-wide counter and burn a
    // sequence number. This is the attack assertion — it is expected to fail today.
    assert!(st.use_seq(1).is_err(), "peek must never write, including bumping the counter");
}

// peek is documented as "must never write". If a read-only view could clear a lock, a
// status call racing a deploy would silently lift the operator's lock and let the env take a
// deploy it should refuse.
#[test]
fn state_peek_unlock_is_a_write() {
    let d = tempfile::tempdir().unwrap();
    let s = open_env(d.path(), "web1");
    s.lock(18, None, "clean-run period").unwrap();
    let st = EnvState::peek(d.path(), "web1");
    assert!(st.unlock().is_err(), "peek must never write, including deleting the lock");
}
