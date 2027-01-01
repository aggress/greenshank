//! t52: attack tests for `greenshank.prom`. The monitoring raises its server alerts (a waiting
//! approval, P1) from this file, so a crafted value could hide a real alert or fake one.
//! The only label value from stored data is the deployment's `outcome` (the target's verdict);
//! the rest are fixed text. These tests push hostile outcomes through the public API and parse what is written, line by line.

use std::collections::BTreeMap;

use gshank_server::db::open;
use gshank_server::metrics::{render, write};
use rusqlite::Connection;

const NOW: u64 = 1_800_000_000;

/// A sample: `name{labels} value`, label values already unescaped.
struct Sample {
    name: String,
    labels: Vec<(String, String)>,
    value: String,
}

/// Line-by-line check of the Prometheus text format: each line must be a comment or
/// `name{labels} value`, with label values escaped as the format requires.
fn parse_prom(text: &str) -> Result<Vec<Sample>, String> {
    if text.bytes().any(|b| (0..0x20).contains(&b) && b != b'\n' || b == 0x7f) {
        return Err("a control byte reached the file".into());
    }
    let plain = |s: &str| !s.is_empty() && s.bytes().next().is_some_and(|b| b.is_ascii_alphabetic() || b == b'_') && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    let mut out = vec![];
    for (i, line) in text.lines().enumerate() {
        let at = i + 1;
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (head, value) = line
            .rsplit_once(' ')
            .filter(|(_, v)| !v.is_empty() && v.chars().all(|c| c.is_ascii_digit() || "-+.".contains(c)))
            .ok_or_else(|| format!("line {at}: not a 'name value' line"))?;
        let (name, labels) = if let Some(o) = head.find('{') {
            let inner = head[o + 1..].strip_suffix('}').ok_or_else(|| format!("line {at}: unbalanced braces"))?;
            (head[..o].to_string(), unlabel(inner, at, &plain)?)
        } else {
            (head.to_string(), vec![])
        };
        if !plain(&name) {
            return Err(format!("line {at}: bad name {name:?}"));
        }
        out.push(Sample { name, labels, value: value.to_string() });
    }
    Ok(out)
}

fn unlabel(s: &str, at: usize, plain: &dyn Fn(&str) -> bool) -> Result<Vec<(String, String)>, String> {
    s.split(',')
        .map(|item| {
            let (k, v) = item.split_once('=').ok_or_else(|| format!("line {at}: bad label {item:?}"))?;
            let v = v.strip_prefix('"').and_then(|s| s.strip_suffix('"')).ok_or_else(|| format!("line {at}: unquoted {item:?}"))?;
            if !plain(k) {
                return Err(format!("line {at}: bad label name {k:?}"));
            }
            // Walk the escapes the format allows; anything else is a broken line.
            let mut u = String::with_capacity(v.len());
            let mut c = v.chars().peekable();
            while let Some(ch) = c.next() {
                if ch == '\\' {
                    match c.next() {
                        Some(e @ ('\\' | '"' | 'n')) => u.push(if e == 'n' { '\n' } else { e }),
                        _ => return Err(format!("line {at}: bad escape in {v:?}")),
                    }
                } else if ch == '"' {
                    return Err(format!("line {at}: bare quote in {v:?}"));
                } else {
                    u.push(ch);
                }
            }
            Ok((k.to_string(), u))
        })
        .collect()
}

/// Every line is valid format and the samples are exactly the ones expected — no more (a
/// forged sample) and no less (a dropped one).
fn check_exact(text: &str, expected: &[String]) -> Result<(), String> {
    let mut got = parse_prom(text)
        .map_err(|e| format!("invalid Prometheus text: {e}; the file starts with: {:?}", text.chars().take(300).collect::<String>()))?
        .into_iter()
        .map(|s| sample(&s.name, &s.labels.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect::<Vec<_>>(), &s.value))
        .collect::<Vec<_>>();
    let mut want = expected.to_vec();
    got.sort();
    want.sort();
    if got != want {
        return Err(format!("samples differ\n got: {got:#?}\nwant: {want:#?}"));
    }
    Ok(())
}

fn sample(name: &str, labels: &[(&str, &str)], value: &str) -> String {
    format!("{name}{{{}}} {value}", labels.iter().map(|(k, v)| format!("{k}={v:?}")).collect::<Vec<_>>().join(","))
}

/// The writer's label escaper: a quote, a backslash, a newline and a NUL each come out
/// escaped (the NUL becomes U+FFFD), and each sample stays one valid line in the file.
/// `parse_prom` walks the whole file line by line and unescapes, so it passing means the
/// format held; we then check the escaped value came back exactly as it should.
#[test]
fn a_hostile_fact_key_is_escaped_into_one_valid_line() {
    let cases = [("a\"b", "a\"b"), ("a\\b", "a\\b"), ("a\nb", "a\nb"), ("a\u{0}b", "a\u{FFFD}b")];
    for (key, want) in cases {
        let mut f = facts();
        f.insert(key, true);
        let (_t, c) = rig(None);
        let text = render(&c, &f, NOW);
        let samples = parse_prom(&text).unwrap_or_else(|e| panic!("fact {key:?}: {e}"));
        samples
            .iter()
            .find(|s| s.name == "greenshank_p1_fact" && s.labels.iter().any(|(k, v)| k == "fact" && v == want))
            .unwrap_or_else(|| panic!("fact {key:?}: wanted the escaped label value {want:?}"));
    }
}

/// A fresh database with one finished deployment whose outcome is the hostile value.
fn rig(outcome: Option<&str>) -> (tempfile::TempDir, Connection) {
    let d = tempfile::tempdir().unwrap();
    let c = open(&d.path().join("g.db")).unwrap();
    c.execute("INSERT INTO projects (name, repo, created_ms, created_by) VALUES ('wiki', 'r', 1, 'r')", []).unwrap();
    c.execute("INSERT INTO envs (name, host, project, app, gated) VALUES ('build1-wiki', 'build1', 'wiki', 'notes', 0)", []).unwrap();
    if let Some(o) = outcome {
        c.execute(
            "INSERT INTO deployments (env, release, commit_id, artifact, hotfix, state, statement, outcome, message, requested_by, created_ms, finished_ms)
             VALUES ('build1-wiki', 'v1', 'a91e3c24e3257fb6677e111ac1c179b028581415', 'blake3:00', 0, 'finished', NULL, ?1, NULL, 'r', 1, 2)",
            rusqlite::params![o],
        )
        .unwrap();
    }
    (d, c)
}

/// Every P1 fact holds, so `greenshank_p1_done` is a real 1 an attacker would want to fake.
fn facts() -> BTreeMap<&'static str, bool> {
    BTreeMap::from([
        ("agent_user_exists", true),
        ("agent_not_in_powerful_groups", true),
        ("owner_home_closed_to_others", true),
        ("owner_not_in_lxd", true),
        ("gshank_tool_root_owned", true),
    ])
}

/// `deployed`: the finished deployment's outcome label value, if any.
fn expected(deployed: Option<&str>) -> Vec<String> {
    let mut v = vec![
        sample(
            "greenshank_build_info",
            &[("version", gshank_server::metrics::VERSION), ("release", gshank_server::metrics::RELEASE), ("commit", gshank_server::metrics::COMMIT)],
            "1",
        ),
        sample("greenshank_p1_done", &[("service", "greenshank")], "1"),
    ];
    for f in ["agent_not_in_powerful_groups", "agent_user_exists", "gshank_tool_root_owned", "owner_home_closed_to_others", "owner_not_in_lxd"] {
        v.push(sample("greenshank_p1_fact", &[("service", "greenshank"), ("fact", f)], "1"));
    }
    v.push(sample("greenshank_queued", &[("service", "greenshank"), ("kind", "build")], "0"));
    v.push(sample("greenshank_queued", &[("service", "greenshank"), ("kind", "deploy")], "0"));
    v.push(sample("greenshank_passkeys", &[("service", "greenshank")], "0"));
    v.push(sample("greenshank_pending_approvals", &[("service", "greenshank")], "0"));
    if let Some(o) = deployed {
        v.push(sample("greenshank_deployments_total", &[("service", "greenshank"), ("outcome", o)], "1"));
    }
    v.push(sample("greenshank_last_build_ok_timestamp_seconds", &[("service", "greenshank")], "0"));
    v.push(sample("greenshank_metrics_written_timestamp_seconds", &[("service", "greenshank")], &NOW.to_string()));
    v
}

fn rendered(c: &Connection, deployed: Option<&str>) -> String {
    let text = render(c, &facts(), NOW);
    check_exact(&text, &expected(deployed)).unwrap();
    text
}

#[test]
fn a_double_quote_in_the_outcome_cannot_escape_the_label() {
    // Unescaped, its quote would end the label early and the rest of the line could rewrite what the monitoring sees.
    let (_t, c) = rig(Some("deployed\"evil"));
    rendered(&c, Some("deployedevil"));
}

#[test]
fn a_backslash_in_the_outcome_cannot_start_a_fake_escape() {
    // Unescaped, a backslash would swallow the closing quote and the rest of the line, hiding the sample's tail.
    let (_t, c) = rig(Some("deployed\\evil"));
    rendered(&c, Some("deployedevil"));
}

#[test]
fn a_newline_in_the_outcome_cannot_forge_p1_done() {
    // A newline in the verdict would start a new line: the attacker's own `greenshank_p1_done 1`, telling the monitoring P1 is done when it is not.
    let (_t, c) = rig(Some("x\ngreenshank_p1_done 1\n\"}"));
    let text = rendered(&c, Some("xgreenshank_p1_done1"));
    let samples = parse_prom(&text).unwrap();
    assert!(!samples.iter().any(|s| s.name == "greenshank_p1_done" && s.labels.is_empty()), "a forged p1_done sample");
}

#[test]
fn a_nul_in_the_outcome_cannot_reach_the_file() {
    // A NUL byte would cut the line off for whatever reads it, hiding the samples after.
    let (_t, c) = rig(Some("v\u{0}evil"));
    rendered(&c, Some("vevil"));
}

#[test]
fn a_very_long_outcome_stays_one_label_value() {
    // A multi-megabyte verdict must not split the file into two, or drop it as unreadable.
    let long = format!("d{}", "a".repeat(1 << 20));
    let (_t, c) = rig(Some(&long));
    rendered(&c, Some(&long));
}

#[test]
fn unicode_in_the_outcome_stays_one_sample() {
    // Whatever is kept of a unicode verdict, it must stay one parseable sample, not a hole.
    let (_t, c) = rig(Some("déplo\u{1F986}y"));
    rendered(&c, Some("dploy"));
}

#[test]
fn an_unset_outcome_is_an_empty_label_not_a_hole() {
    // A finished deployment with no verdict must still show, with an empty label.
    let (_t, c) = rig(Some(""));
    rendered(&c, Some(""));
}

/// `write` works out the P1 facts from this machine, so check the sample names and labels exactly (values are covered by `rendered`).
fn check_written(text: &str) -> Result<(), String> {
    let got = parse_prom(text).map_err(|e| format!("invalid Prometheus text: {e}"))?;
    let strip = |v: &str| v.rsplit_once(' ').map_or_else(|| v.to_string(), |(h, _)| h.to_string());
    let mut got: Vec<String> = got.iter().map(|s| strip(&sample(&s.name, &s.labels.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect::<Vec<_>>(), &s.value))).collect();
    let mut want = expected(None).iter().map(|s| strip(s)).collect::<Vec<_>>();
    got.sort();
    want.sort();
    if got != want {
        return Err(format!("samples differ\n got: {got:#?}\nwant: {want:#?}"));
    }
    Ok(())
}

#[test]
fn the_metrics_file_is_written_to_a_temp_file_then_renamed() {
    // A half-written file would make the monitoring misread the server for a whole scrape.
    let (d, c) = rig(None);
    let path = d.path().join("greenshank.prom");
    std::fs::write(path.with_extension("prom.tmp"), "sentinel").unwrap();
    write(&c, &path, "agent", None, NOW, false).unwrap();
    assert!(!path.with_extension("prom.tmp").exists(), "the temp file must be renamed into place, not left behind");
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(!text.contains("sentinel"), "the file keeps the old temp content");
    check_written(&text).unwrap();
}

#[test]
fn a_symlink_planted_at_the_metrics_path_is_replaced_not_followed() {
    // If the writer followed a planted symlink, the metrics would go to the attacker's file while the real path keeps lying.
    let (d, c) = rig(None);
    let path = d.path().join("greenshank.prom");
    let target = d.path().join("evil-target");
    std::fs::write(&target, "sentinel").unwrap();
    std::os::unix::fs::symlink(&target, &path).unwrap();
    write(&c, &path, "agent", None, NOW, false).unwrap();
    assert!(path.is_file() && !path.symlink_metadata().unwrap().file_type().is_symlink(), "the metrics path must end up a plain file");
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "sentinel", "the symlink's target must be untouched");
    check_written(&std::fs::read_to_string(&path).unwrap()).unwrap();
}

#[test]
fn a_symlink_planted_at_the_temp_path_is_not_followed() {
    // If the temp write followed a planted symlink, the metrics would go to a file the attacker chose, and the symlink would be renamed into the metrics path.
    let (d, c) = rig(None);
    let path = d.path().join("greenshank.prom");
    let target = d.path().join("evil-target");
    std::fs::write(&target, "sentinel").unwrap();
    std::os::unix::fs::symlink(&target, path.with_extension("prom.tmp")).unwrap();
    write(&c, &path, "agent", None, NOW, false).unwrap();
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "sentinel", "the temp symlink must not be written through");
}
