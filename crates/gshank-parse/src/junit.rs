//! nextest's JUnit report.
//!
//! A `<testcase>` with `<failure>` or `<error>` failed. One with only `<flakyFailure>`
//! children failed at first and then passed on retry: it is flaky, and counts as passed.
//! `<skipped>` marks a skipped test. Output is taken from the last failure's
//! `<system-out>`/`<system-err>` (or the failure text itself), cut to the last 40 lines.

use gshank_core::summary::MAX_TAIL_LINES;
use gshank_core::{FailedTest, Tests};
use quick_xml::Reader;
use quick_xml::events::Event;

#[derive(Debug, Clone, PartialEq)]
pub struct JunitResult {
    pub tests: Tests,
}

#[derive(Default)]
struct Case {
    name: String,
    binary: String,
    failed: bool,
    flaky: bool,
    skipped: bool,
    output: String,
}

pub fn parse_junit(xml: &str) -> Result<JunitResult, String> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);

    let mut tests = Tests::default();
    let mut suite = String::new();
    let mut case: Option<Case> = None;
    // Which element's text we are collecting, if any.
    let mut collecting: Option<String> = None;
    let mut buf_text = String::new();
    // Output gathered from the current failure element (its text plus system-out/err).
    let mut failure_output = String::new();
    let mut in_failure = false;

    loop {
        let ev = reader.read_event().map_err(|e| format!("bad JUnit XML at byte {}: {e}", reader.buffer_position()))?;
        match ev {
            Event::Start(e) | Event::Empty(e) if e.name().as_ref() == "testsuite" => {
                suite = attr(&e, "name").unwrap_or_default();
            }
            Event::Start(ref e) if e.name().as_ref() == "testcase" => {
                case = Some(new_case(e, &suite));
            }
            Event::Empty(ref e) if e.name().as_ref() == "testcase" => {
                let c = new_case(e, &suite);
                finish_case(c, &mut tests);
            }
            Event::End(e) if e.name().as_ref() == "testcase" => {
                if let Some(mut c) = case.take() {
                    // An empty failure element has no End of its own: hand over what its
                    // streams gathered, and don't carry the state into the next case.
                    if in_failure {
                        append(&mut failure_output, &buf_text);
                        c.output = failure_output.clone();
                    }
                    in_failure = false;
                    collecting = None;
                    buf_text.clear();
                    finish_case(c, &mut tests);
                }
            }
            Event::Start(e) if matches!(e.name().as_ref(), "failure" | "error" | "flakyFailure" | "rerunFailure" | "skipped") => {
                let name = e.name().as_ref().to_string();
                mark_case(case.as_mut(), &name);
                if name != "skipped" {
                    in_failure = true;
                    failure_output.clear();
                    collecting = Some(name);
                    buf_text.clear();
                }
            }
            Event::Empty(e) if matches!(e.name().as_ref(), "failure" | "error" | "flakyFailure" | "rerunFailure" | "skipped") => {
                // No End will come: mark the case, open no text collection, so a
                // <system-out> later in the case still reaches it (taken at the case's End).
                let name = e.name().as_ref().to_string();
                mark_case(case.as_mut(), &name);
                if name != "skipped" {
                    in_failure = true;
                    failure_output.clear();
                    collecting = None;
                    buf_text.clear();
                }
            }
            Event::Start(e) if matches!(e.name().as_ref(), "system-out" | "system-err") => {
                // Flush the failure's own text first, then collect this stream.
                if in_failure {
                    append(&mut failure_output, &buf_text);
                }
                buf_text.clear();
                collecting = Some(e.name().as_ref().to_string());
            }
            Event::End(e) if matches!(e.name().as_ref(), "system-out" | "system-err") => {
                if in_failure {
                    append(&mut failure_output, &buf_text);
                }
                buf_text.clear();
                collecting = None;
            }
            Event::End(e) if matches!(e.name().as_ref(), "failure" | "error" | "flakyFailure" | "rerunFailure") => {
                append(&mut failure_output, &buf_text);
                buf_text.clear();
                if let Some(c) = case.as_mut() {
                    c.output = failure_output.clone();
                }
                in_failure = false;
                collecting = None;
            }
            Event::Text(t) => {
                if collecting.is_some() {
                    let raw: &str = t.as_ref();
                    buf_text.push_str(&quick_xml::escape::unescape(raw).map_err(|e| e.to_string())?);
                }
            }
            Event::CData(t) => {
                if collecting.is_some() {
                    let raw: &str = t.as_ref();
                    buf_text.push_str(raw);
                }
            }
            Event::GeneralRef(r) => {
                if collecting.is_some() {
                    let name: &str = r.as_ref();
                    let entity = format!("&{name};");
                    let resolved = quick_xml::escape::unescape(&entity).map_err(|e| e.to_string())?;
                    buf_text.push_str(&resolved);
                }
            }
            Event::Eof => break,
            _ => {}
        }
    }
    Ok(JunitResult { tests })
}

fn mark_case(c: Option<&mut Case>, name: &str) {
    if let Some(c) = c {
        match name {
            "failure" | "error" => c.failed = true,
            "flakyFailure" => c.flaky = true,
            "skipped" => c.skipped = true,
            _ => {}
        }
    }
}

fn new_case(e: &quick_xml::events::BytesStart<'_>, suite: &str) -> Case {
    Case { name: attr(e, "name").unwrap_or_default(), binary: attr(e, "classname").unwrap_or_else(|| suite.to_string()), ..Case::default() }
}

fn finish_case(c: Case, tests: &mut Tests) {
    if c.failed {
        tests.failed.push(FailedTest { name: c.name, binary: c.binary, output_tail: tail(&c.output, MAX_TAIL_LINES) });
    } else if c.skipped {
        tests.skipped += 1;
    } else {
        tests.passed += 1;
        if c.flaky {
            tests.flaky.push(c.name);
        }
    }
}

fn attr(e: &quick_xml::events::BytesStart<'_>, key: &str) -> Option<String> {
    e.attributes()
        .flatten()
        .find(|a| {
            let k: &str = a.key.as_ref();
            k == key
        })
        .and_then(|a| a.normalized_value(quick_xml::XmlVersion::Implicit1_0).ok().map(|v| v.into_owned()))
}

fn append(out: &mut String, text: &str) {
    // Drop the indentation-only lines XML pretty-printing leaves around child elements.
    let lines: Vec<&str> = text.lines().collect();
    let first = lines.iter().position(|l| !l.trim().is_empty());
    let last = lines.iter().rposition(|l| !l.trim().is_empty());
    let (Some(a), Some(b)) = (first, last) else { return };
    let t = lines[a..=b].join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    out.push_str(&t);
}

/// The last `n` lines of `s`.
pub fn tail(s: &str, n: usize) -> String {
    let lines: Vec<&str> = s.lines().collect();
    let start = lines.len().saturating_sub(n);
    lines[start..].join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_report() {
        let r = parse_junit(r#"<?xml version="1.0"?><testsuites name="nextest-run" tests="0"></testsuites>"#).unwrap();
        assert_eq!(r.tests, Tests::default());
    }

    #[test]
    fn skipped_and_error() {
        let r = parse_junit(
            r#"<testsuites><testsuite name="b">
                 <testcase name="s" classname="b"><skipped/></testcase>
                 <testcase name="e" classname="b"><error message="m">boom</error></testcase>
               </testsuite></testsuites>"#,
        )
        .unwrap();
        assert_eq!(r.tests.skipped, 1);
        assert_eq!(r.tests.failed.len(), 1);
        assert_eq!(r.tests.failed[0].name, "e");
        assert_eq!(r.tests.failed[0].output_tail, "boom");
    }

    #[test]
    fn tail_keeps_last_lines() {
        assert_eq!(tail("a\nb\nc", 2), "b\nc");
        assert_eq!(tail("a", 5), "a");
    }

    #[test]
    fn a_testcase_outside_a_testsuite_is_still_counted() {
        for xml in [
            r#"<testsuites><testcase name="t" classname="b"><failure>boom</failure></testcase></testsuites>"#,
            r#"<testcase name="t" classname="b"><failure>boom</failure></testcase>"#,
        ] {
            let r = parse_junit(xml).unwrap();
            assert_eq!(r.tests.failed.len(), 1, "xml: {xml}");
            assert_eq!(r.tests.failed[0].binary, "b", "the classname stands in for the suite: {xml}");
            assert_eq!(r.tests.failed[0].output_tail, "boom");
        }
    }

    #[test]
    fn duplicate_names_are_kept_separately() {
        let xml = r#"<testsuites><testsuite name="b">
            <testcase name="t" classname="b"/>
            <testcase name="t" classname="b"><failure>boom</failure></testcase>
            <testcase name="f" classname="b"><flakyFailure>boo</flakyFailure></testcase>
            <testcase name="f" classname="b"><flakyFailure>boo</flakyFailure></testcase>
          </testsuite></testsuites>"#;
        let r = parse_junit(xml).unwrap();
        assert_eq!(r.tests.passed, 3, "the empty case plus both flaky cases (flaky passed on retry)");
        assert_eq!(r.tests.failed.len(), 1, "the failing duplicate is its own entry");
        assert_eq!(r.tests.flaky, vec!["f".to_string(), "f".to_string()], "each flaky occurrence is listed");
    }

    #[test]
    fn a_truncated_report_is_an_error_or_drops_the_unclosed_case() {
        // Cut mid attribute: malformed XML, a clean error.
        assert!(parse_junit(r#"<testsuites><testsuite name="b"><testcase name=""#).is_err());
        // Cut mid element: the unclosed testcase never finishes, so it is dropped, but
        // what closed before the cut is kept.
        let r = parse_junit(r#"<testsuites><testsuite name="b"><testcase name="ok" classname="b"/><testcase name="t" classname="b"><failure>boo"#);
        match r {
            Ok(res) => {
                assert_eq!(res.tests.passed, 1, "the closed case survives: {res:?}");
                assert!(res.tests.failed.is_empty(), "the truncated case is not counted: {res:?}");
            }
            Err(e) => assert!(e.contains("bad JUnit XML"), "{e}"),
        }
        assert_eq!(parse_junit("").unwrap().tests, Tests::default());
    }

    #[test]
    fn a_nextest_09_report_counts_its_cases_the_way_the_summary_reads_them() {
        // The shape cargo-nextest 0.9 writes: streams nested in the failure, plus the
        // testcase-level ones (which are not the last failure's and so are not read).
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<testsuites name="nextest-run" tests="4" failures="1" errors="0" skipped="1" time="1.234">
  <testsuite name="foo::bar" tests="4" failures="1" skipped="1" time="1.2">
    <testcase name="ok_test" classname="foo::bar" time="0.01"/>
    <testcase name="flaky_test" classname="foo::bar" time="0.3">
      <flakyFailure message="failed once, passed on retry" type="test failure with exit code 101">first run failed
        <system-err>first run panicked</system-err>
      </flakyFailure>
    </testcase>
    <testcase name="bad_test" classname="foo::bar" time="0.2">
      <failure message="assertion `left == right` failed" type="test failure with exit code 101">thread 'bad_test' panicked at src/lib.rs:9:5:
assertion `left == right` failed
  left: 1
 right: 2
        <system-err>note: run with RUST_BACKTRACE=1 environment variable to display a backtrace</system-err>
      </failure>
      <system-out>SIBLING-MARKER</system-out>
    </testcase>
    <testcase name="skip_test" classname="foo::bar" time="0.0">
      <skipped message="ignored"/>
    </testcase>
  </testsuite>
</testsuites>"#;
        let r = parse_junit(xml).unwrap();
        assert_eq!(r.tests.passed, 2, "the plain pass and the flaky retry: {r:?}");
        assert_eq!(r.tests.flaky, vec!["flaky_test".to_string()]);
        assert_eq!(r.tests.skipped, 1);
        assert_eq!(r.tests.failed.len(), 1, "{r:?}");
        assert_eq!(r.tests.failed[0].name, "bad_test");
        assert_eq!(r.tests.failed[0].binary, "foo::bar");
        let t = &r.tests.failed[0].output_tail;
        assert!(t.contains("left: 1") && t.contains("right: 2") && t.contains("RUST_BACKTRACE"), "the failure text and its nested system-err come back: {t:?}");
        assert!(!t.contains("SIBLING-MARKER"), "the testcase-level stream is not the failure's: {t:?}");
    }

    #[test]
    fn predefined_entities_in_failure_text_are_unescaped() {
        let xml = r#"<testsuites><testsuite name="b"><testcase name="t" classname="b"><failure>a &lt; b &amp;&amp; c</failure></testcase></testsuite></testsuites>"#;
        let r = parse_junit(xml).unwrap();
        assert_eq!(r.tests.failed[0].output_tail, "a < b && c");
    }
}
