//! Real outputs captured from cargo 1.98.1 and cargo-nextest 0.9.148 on the build host.

use gshank_parse::{CargoLine, is_lockfile_stale, parse_cargo_line, parse_junit};

const COMPILE_ERROR: &str = include_str!("fixtures/cargo-compile-error.jsonl");
const LOCKFILE_STALE: &str = include_str!("fixtures/cargo-lockfile-stale.stderr");
const JUNIT: &str = include_str!("fixtures/junit-fail-flaky.xml");

#[test]
fn compile_error_and_warning() {
    let mut diags = vec![];
    let mut finished = None;
    for line in COMPILE_ERROR.lines() {
        match parse_cargo_line(line) {
            CargoLine::Message { diagnostic, rendered } => {
                assert!(rendered.is_some());
                diags.push(diagnostic);
            }
            CargoLine::Finished { success } => finished = Some(success),
            CargoLine::Other => {}
        }
    }
    assert_eq!(finished, Some(false));
    let err = diags.iter().find(|d| d.level == "error").expect("an error");
    assert_eq!(err.code.as_deref(), Some("E0308"));
    assert_eq!(err.file.as_deref(), Some("src/lib.rs"));
    assert_eq!(err.line, Some(1));
    assert!(err.message.contains("mismatched types"));
    // rustc skips lint warnings when there are errors, and the failure-note is dropped.
    assert_eq!(diags.len(), 1, "{diags:?}");
}

#[test]
fn lockfile_stale_is_recognised() {
    assert!(LOCKFILE_STALE.lines().any(is_lockfile_stale));
}

#[test]
fn junit_failed_and_flaky() {
    let r = parse_junit(JUNIT).unwrap();
    assert_eq!(r.tests.passed, 2, "it_works and the flaky one");
    assert_eq!(r.tests.flaky, vec!["more::flaky".to_string()]);
    assert_eq!(r.tests.failed.len(), 1);
    let f = &r.tests.failed[0];
    assert_eq!(f.name, "more::fails");
    assert_eq!(f.binary, "demo");
    assert!(f.output_tail.contains("deliberate"), "{}", f.output_tail);
    assert!(f.output_tail.lines().count() <= 40);
}
