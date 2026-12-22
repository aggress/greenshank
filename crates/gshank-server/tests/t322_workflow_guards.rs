//! Every GitHub Actions job runs only in the public repo, never in a private copy or fork
//! of it: private repos spend the owner's Actions minutes, public ones don't.

use std::path::Path;

const GUARD: &str = "github.repository == 'aggress/greenshank' && !github.event.repository.private";

/// The jobs of a workflow file and each one's `if:` line, if it has one, read by indentation:
/// a job is a two-space key under `jobs:`, and its `if:` a four-space key inside it.
fn jobs(text: &str) -> Vec<(String, Option<String>)> {
    let mut out: Vec<(String, Option<String>)> = Vec::new();
    let mut in_jobs = false;
    for line in text.lines() {
        if line.starts_with("jobs:") {
            in_jobs = true;
        } else if in_jobs && !line.is_empty() && !line.starts_with(' ') && !line.starts_with('#') {
            in_jobs = false;
        } else if in_jobs && let Some(name) = line.strip_prefix("  ").filter(|l| !l.starts_with(' ') && !l.starts_with('#')) {
            out.push((name.trim_end().trim_end_matches(':').to_string(), None));
        } else if in_jobs
            && let Some(cond) = line.strip_prefix("    if:")
            && let Some(last) = out.last_mut()
        {
            last.1 = Some(cond.trim().to_string());
        }
    }
    out
}

#[test]
fn every_job_is_guarded_to_the_public_repo() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.github/workflows");
    let mut seen = 0;
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        if !matches!(path.extension().and_then(|e| e.to_str()), Some("yml" | "yaml")) {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let found = jobs(&text);
        assert!(!found.is_empty(), "{} has no jobs this test can read", path.display());
        for (job, cond) in found {
            let cond = cond.unwrap_or_default();
            assert!(cond == GUARD || cond.starts_with(&format!("{GUARD} && (")), "{} job {job}: `if:` must start with {GUARD:?}, got {cond:?}", path.display());
            seen += 1;
        }
    }
    assert!(seen >= 6, "only {seen} jobs found");
}

#[test]
fn the_job_reader_sees_a_missing_guard() {
    let text = "on: push\njobs:\n  a:\n    if: x\n    runs-on: u\n  b:\n    runs-on: u\n    steps:\n      - if: y\n";
    assert_eq!(jobs(text), vec![("a".into(), Some("x".into())), ("b".into(), None)]);
}
