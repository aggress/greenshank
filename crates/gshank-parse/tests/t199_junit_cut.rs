//! nextest's JUnit report cut short anywhere: a report that ends mid-tag or mid-text must
//! parse to an error or a partial result that never overstates what the whole report says.

use gshank_parse::parse_junit;
use std::path::Path;

#[test]
fn a_junit_report_cut_short_anywhere_never_overstates_its_cases() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests").join("fixtures");
    let mut fixtures = vec![];
    for e in std::fs::read_dir(&dir).unwrap() {
        let p = e.unwrap().path();
        if p.extension().and_then(|x| x.to_str()) == Some("xml") {
            fixtures.push(p);
        }
    }
    assert!(!fixtures.is_empty(), "the JUnit fixtures are gone: {dir:?}");
    for fixture in &fixtures {
        let xml = std::fs::read_to_string(fixture).unwrap();
        let whole = parse_junit(&xml).unwrap_or_else(|e| panic!("{fixture:?} does not parse whole: {e}"));
        let whole_cases = whole.tests.passed + whole.tests.failed.len() as u64 + whole.tests.skipped;
        let whole_not_failed = whole.tests.passed + whole.tests.skipped;
        let whole_failed: Vec<&str> = whole.tests.failed.iter().map(|f| f.name.as_str()).collect();
        // Over 20 kB, every 7th boundary is enough; a cut can only end more often than that.
        let step = if xml.len() > 20_000 { 7 } else { 1 };
        for at in (0..=xml.len()).step_by(step).filter(|&at| xml.is_char_boundary(at)) {
            let r = match parse_junit(&xml[..at]) {
                Ok(r) => r,
                Err(_) => continue, // an error is a fine answer for a cut report
            };
            let cases = r.tests.passed + r.tests.failed.len() as u64 + r.tests.skipped;
            assert!(cases <= whole_cases, "{fixture:?} cut at {at}: {cases} cases, the whole report has {whole_cases}");
            // A case the prefix closed is closed in the whole report too, so the prefix can't
            // count, as passed or skipped, a case the whole report shows as failed.
            assert!(r.tests.passed + r.tests.skipped <= whole_not_failed, "{fixture:?} cut at {at}: passed/skipped overstates the whole report");
            for f in &r.tests.failed {
                assert!(whole_failed.contains(&f.name.as_str()), "{fixture:?} cut at {at}: {} shown as failed, the whole report shows it passed", f.name);
            }
        }
    }
}
