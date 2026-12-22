//! t227 (open): the push audit's decisions (`gshank_server::ciaudit`), from outside the
//! crate. The inline tests and `t196_audit_random` cover the streak, the held-alert rounds
//! and a 20,000-round random walk; this file covers the transitions they leave: a fresh
//! project's first failure, a missing `main`, an unchecked main that clears, a skip that
//! follows an alert, the tag carried through a round, and label escaping in `metrics`.

use std::collections::BTreeMap;

use gshank_server::ciaudit::{self, AuditKind, State, judge, metrics, skipped, tag_state};

fn passed(set: &[&str]) -> impl Fn(&str) -> bool {
    move |c| set.contains(&c)
}

#[test]
fn a_fresh_project_renders_zero_gauges_with_no_timestamps() {
    let s = State::fresh();
    assert!(!s.unchecked && !s.audited_ok && s.main_commit.is_none() && s.unchecked_since_ms.is_none() && s.last_success_ms.is_none() && s.tag.is_none() && s.noted.is_none());
    let mut m = BTreeMap::new();
    m.insert("demo".to_string(), s);
    let out = metrics(&m);
    assert!(out.contains(r#"greenshank_main_unchecked{service="greenshank",project="demo"} 0"#), "{out}");
    assert!(out.contains(r#"greenshank_ci_audit_ok{service="greenshank",project="demo"} 0"#), "{out}");
    assert!(!out.contains("greenshank_main_unchecked_since_timestamp_seconds{"), "no streak: no sample\n{out}");
    assert!(!out.contains("greenshank_ci_audit_last_success_timestamp_seconds{"), "no success yet: no sample\n{out}");
    assert!(!out.contains("greenshank_tag_unchecked{"), "no tag looked at: no samples\n{out}");
}

#[test]
fn a_first_failed_round_from_a_fine_state_is_unaudited_and_worded() {
    let (s, line) = judge("demo", 1_000, Err("ssh: Connection refused".into()), passed(&[]), &State::fresh());
    assert!(!s.unchecked, "a fresh project with a failed ls-remote is not unchecked");
    assert!(!s.audited_ok && s.last_success_ms.is_none());
    let l = line.unwrap();
    assert_eq!(l.kind, AuditKind::Unaudited);
    assert_eq!(l.message(), "Greenshank can't see demo's main: ssh: Connection refused");
    // Then `main` appears at a passed commit: the trouble goes away, noting nothing.
    let (s2, line2) = judge("demo", 2_000, Ok(Some("c1".into())), passed(&["c1"]), &s);
    assert!(line2.is_none() && s2.audited_ok && !s2.unchecked && s2.last_success_ms == Some(2_000));
}

#[test]
fn a_missing_main_on_a_fresh_project_is_unaudited_with_its_own_detail() {
    let (s, line) = judge("demo", 1_000, Ok(None), passed(&[]), &State::fresh());
    assert!(!s.unchecked && !s.audited_ok && s.main_commit.is_none());
    let l = line.unwrap();
    assert_eq!(l.kind, AuditKind::Unaudited);
    assert_eq!(l.message(), "Greenshank can't see demo's main: main is missing");
}

#[test]
fn an_unchecked_main_clears_when_a_checked_commit_arrives() {
    let (s1, l1) = judge("demo", 1_000, Ok(Some("c1".into())), passed(&[]), &State::fresh());
    assert_eq!(l1.unwrap().kind, AuditKind::Unchecked);
    assert_eq!(s1.unchecked_since_ms, Some(1_000));
    let (s2, line2) = judge("demo", 2_000, Ok(Some("c2".into())), passed(&["c2"]), &s1);
    assert!(line2.is_none(), "clearing notes nothing");
    assert!(!s2.unchecked && s2.unchecked_since_ms.is_none() && s2.main_commit.as_deref() == Some("c2") && s2.last_success_ms == Some(2_000));
    let mut m = BTreeMap::new();
    m.insert("demo".to_string(), s2.clone());
    let out = metrics(&m);
    assert!(out.contains(r#"project="demo"} 0"#), "{out}");
    assert!(!out.contains("greenshank_main_unchecked_since_timestamp_seconds{"), "the streak is over\n{out}");
}

#[test]
fn a_round_that_cannot_see_main_rejudges_the_commit_it_last_saw() {
    let (s1, _) = judge("demo", 1_000, Ok(Some("c1".into())), passed(&[]), &State::fresh());
    // Still unchecked by the last commit: the alert holds, its start kept; the kind changed
    // to "can't see main", so a line notes that.
    let (s2, line2) = judge("demo", 2_000, Ok(None), passed(&[]), &s1);
    assert!(s2.unchecked && s2.unchecked_since_ms == Some(1_000) && s2.main_commit.as_deref() == Some("c1"));
    assert_eq!(line2.as_ref().unwrap().kind, AuditKind::Unaudited);
    let mut m = BTreeMap::new();
    m.insert("demo".to_string(), s2.clone());
    assert!(metrics(&m).contains(r#"project="demo"} 1"#), "the alert holds through the outage");
    // The last commit got checked meanwhile: the alert clears even without seeing `main`.
    let (s3, _) = judge("demo", 3_000, Err("down".into()), passed(&["c1"]), &s1);
    assert!(!s3.unchecked && s3.unchecked_since_ms.is_none() && !s3.audited_ok && s3.last_success_ms == Some(1_000), "{s3:?}");
}

#[test]
fn a_skip_after_an_alert_is_noted_and_a_skip_respects_passes() {
    let (s1, _) = judge("demo", 1_000, Ok(Some("c1".into())), passed(&[]), &State::fresh());
    // The key is lost: a new kind is noted once, the alert holds.
    let (s2, line2) = skipped("demo", passed(&[]), &s1);
    assert_eq!(line2.unwrap().kind, AuditKind::Skipped);
    assert!(s2.unchecked && s2.unchecked_since_ms == Some(1_000) && !s2.audited_ok && s2.last_success_ms == Some(1_000));
    // Another skip notes nothing.
    let (_s3, line3) = skipped("demo", passed(&[]), &s2);
    assert!(line3.is_none());
    // A pass of the last commit lands: the skip clears the alert it inherited.
    let (s4, line4) = skipped("demo", passed(&["c1"]), &s2);
    assert!(line4.is_none() && !s4.unchecked && s4.unchecked_since_ms.is_none() && s4.last_success_ms == Some(1_000));
}

#[test]
fn a_round_keeps_the_tag_and_the_tag_gauge_follows_its_commit() {
    let tag = tag_state("v39", "t1", passed(&[]));
    assert!(tag.unchecked);
    let prev = State { tag: Some(tag), ..State::fresh() };
    let (s, _) = judge("demo", 1_000, Ok(Some("c1".into())), passed(&["c1"]), &prev);
    assert_eq!(s.tag.as_ref().unwrap().name, "v39", "the round judges main, not the tag");
    let mut m = BTreeMap::new();
    m.insert("demo".to_string(), s);
    let out = metrics(&m);
    assert!(out.contains(r#"greenshank_tag_unchecked{service="greenshank",project="demo"} 1"#), "{out}");
    // The same tag's commit passes: the gauge reads 0, and the info line keeps the name.
    let s = State { tag: Some(tag_state("v39", "t1", passed(&["t1"]))), ..State::fresh() };
    let mut m = BTreeMap::new();
    m.insert("demo".to_string(), s);
    let out = metrics(&m);
    assert!(out.contains(r#"project="demo"} 0"#), "{out}");
    assert!(out.contains(r#"tag="v39"} 1"#), "{out}");
}

#[test]
fn the_metrics_output_is_pinned_byte_for_byte() {
    let mut m = BTreeMap::new();
    // Everything set: an unchecked main mid-streak, a fresh success, an unchecked tag.
    m.insert(
        "aaa".to_string(),
        State {
            unchecked: true,
            main_commit: Some("c1".into()),
            unchecked_since_ms: Some(5_000),
            audited_ok: true,
            last_success_ms: Some(7_000),
            tag: Some(tag_state("v9", "t1", passed(&[]))),
            noted: Some(AuditKind::Unchecked),
        },
    );
    // No tag looked at; a fine main with a recent success.
    m.insert("bbb".to_string(), State { main_commit: Some("c2".into()), audited_ok: true, last_success_ms: Some(9_000), ..State::fresh() });
    // A name holding a quote and a backslash; no streak start, no first success yet.
    m.insert("q\"name\\".to_string(), State::fresh());
    let want = r#"
# HELP greenshank_main_unchecked 1 while a project's main holds a commit no passing check covered.
# TYPE greenshank_main_unchecked gauge
greenshank_main_unchecked{service="greenshank",project="aaa"} 1
greenshank_main_unchecked{service="greenshank",project="bbb"} 0
greenshank_main_unchecked{service="greenshank",project="q\"name\\"} 0
# HELP greenshank_main_unchecked_since_timestamp_seconds When the current unchecked streak began.
# TYPE greenshank_main_unchecked_since_timestamp_seconds gauge
greenshank_main_unchecked_since_timestamp_seconds{service="greenshank",project="aaa"} 5
# HELP greenshank_tag_unchecked 1 while a project's newest release tag was never checked.
# TYPE greenshank_tag_unchecked gauge
greenshank_tag_unchecked{service="greenshank",project="aaa"} 1
# HELP greenshank_tag_unchecked_info The newest release tag the audit looked at.
# TYPE greenshank_tag_unchecked_info gauge
greenshank_tag_unchecked_info{service="greenshank",project="aaa",tag="v9"} 1
# HELP greenshank_ci_audit_ok 1 after a successful audit, 0 when it fails or is skipped.
# TYPE greenshank_ci_audit_ok gauge
greenshank_ci_audit_ok{service="greenshank",project="aaa"} 1
greenshank_ci_audit_ok{service="greenshank",project="bbb"} 1
greenshank_ci_audit_ok{service="greenshank",project="q\"name\\"} 0
# HELP greenshank_ci_audit_last_success_timestamp_seconds When the audit last saw a project's main.
# TYPE greenshank_ci_audit_last_success_timestamp_seconds gauge
greenshank_ci_audit_last_success_timestamp_seconds{service="greenshank",project="aaa"} 7
greenshank_ci_audit_last_success_timestamp_seconds{service="greenshank",project="bbb"} 9
"#;
    let out = metrics(&m);
    assert_eq!(out, want.trim_start());
}

#[test]
fn a_skip_checks_the_last_commit_at_most_once() {
    let calls = std::cell::Cell::new(0u32);
    let prev = State { main_commit: Some("c1".into()), unchecked_since_ms: Some(1_000), ..State::fresh() };
    let passed = |_c: &str| {
        calls.set(calls.get() + 1);
        false
    };
    let (s, _line) = skipped("demo", passed, &prev);
    assert!(calls.get() <= 1, "passed was called {} times in one skip", calls.get());
    assert!(s.unchecked, "the inherited alert holds");
}

#[test]
fn metrics_escaping_keeps_a_weird_name_inside_its_label() {
    let mut m = BTreeMap::new();
    m.insert("a\"b\\c".to_string(), State::fresh());
    let out = metrics(&m);
    assert!(out.contains(r#"project="a\"b\\c""#), "{out}");
    // A newline in a tag name can never split the line.
    let s = State { tag: Some(ciaudit::tag_state("v1\nx", "t", passed(&[]))), ..State::fresh() };
    let mut m = BTreeMap::new();
    m.insert("demo".to_string(), s);
    let out = metrics(&m);
    assert!(out.contains(r#"tag="v1\nx"} 1"#), "{out}");
    for line in out.lines() {
        if !line.starts_with('#') {
            assert!(line.rsplit_once(' ').is_some(), "a sample lost its value: {line:?}");
        }
    }
}
