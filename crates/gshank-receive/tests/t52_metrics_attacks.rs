//! t52: attack tests for `greenshank_receiver.prom`. The monitoring raises its target alerts (a locked
//! target, a deploy stuck) from this file, so a crafted value could hide a real alert or fake one.
//! The label values come from the receiver's own state (release names, outcomes); these tests push
//! hostile values through the public API and parse what is written, line by line.

use std::io::Cursor;

use gshank_receive::serve::{Paths, serve};
use gshank_receive::state::EnvState;

const NOW: u64 = 1_800_000_000;
const COMMIT: &str = "a91e3c24e3257fb6677e111ac1c179b028581415";
const ENV: &str = "build1-wiki";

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
                        Some(e @ ('\\' | '"')) => u.push(e),
                        Some('n') => u.push('\n'),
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

/// One env, its own state folder, and the metrics file.
struct Rig {
    _d: tempfile::TempDir,
    paths: Paths,
}

fn rig() -> Rig {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("recv");
    std::fs::create_dir_all(root.join("metrics")).unwrap();
    std::fs::create_dir_all(root.join("freeze")).unwrap(); // a missing freeze dir reads as "locked"
    let app = d.path().join("app");
    std::fs::write(
        root.join("envs.toml"),
        format!(
            "host = \"build1\"\napps_root = \"{}\"\n[env.{ENV}]\napp = \"notes\"\napp_dir = \"{}\"\napp_user = \"wiki\"\nunits = [\"wiki.service\"]\ngated = false\n",
            d.path().display(),
            app.display()
        ),
    )
    .unwrap();
    let live = d.path().join("live").display().to_string();
    Rig {
        _d: d,
        paths: Paths {
            waiting: root.join("waiting"),
            live_root: live,
            settings: root.join("envs.toml"),
            state: root.join("state"),
            freeze: root.join("freeze"),
            incoming: root.join("incoming"),
            metrics: root.join("metrics/greenshank_receiver.prom"),
            helper: vec![],
            run_dir: root.join("run"),
            root_requests: false,
            sealing: root.join("sealing"),
            root_steps_done: root.join("root-steps/done.json"),
            seal_here: None,
        },
    }
}

/// Record a last deploy and last attempt with the hostile values, then rewrite the file.
fn with_state(r: &Rig, release: &str, outcome: &str) -> String {
    let st = EnvState::open(&r.paths.state, ENV).unwrap();
    st.set_last_deploy(&format!("{release} {COMMIT} blake3:00 7")).unwrap();
    st.set_last_attempt(&format!("{release} 7 {outcome}")).unwrap();
    serve(&r.paths, "metrics", &mut Cursor::new(vec![]), NOW, false);
    std::fs::read_to_string(&r.paths.metrics).unwrap()
}

/// The full expected file: the two samples that carry the hostile values, plus the rest.
fn expected(release: &str, outcome: &str) -> Vec<String> {
    let mut v = vec![
        sample("greenshank_receiver_last_deploy_info", &[("env", ENV), ("release", release), ("commit", COMMIT), ("artifact", "blake3:00"), ("seq", "7")], "1"),
        sample("greenshank_receiver_last_attempt_info", &[("env", ENV), ("release", release), ("seq", "7"), ("outcome", outcome)], "1"),
    ];
    v.extend(bare());
    v
}

/// What the file says when no deploy has been recorded.
fn bare() -> [String; 8] {
    [
        sample(
            "greenshank_receiver_build_info",
            &[("version", gshank_receive::buildinfo::VERSION), ("release", gshank_receive::buildinfo::RELEASE), ("commit", gshank_receive::buildinfo::COMMIT)],
            "1",
        ),
        sample("greenshank_receiver_live_info", &[("env", ENV), ("folder", "none")], "1"),
        sample("greenshank_receiver_locked", &[("env", ENV)], "0"),
        sample("greenshank_receiver_applying", &[("env", ENV)], "0"),
        sample("greenshank_receiver_waiting_root", &[("env", ENV)], "0"),
        sample("greenshank_receiver_deploy_attempts", &[], "0"),
        sample("greenshank_receiver_last_seq", &[], "0"),
        sample("greenshank_receiver_metrics_written_timestamp_seconds", &[], &NOW.to_string()),
    ]
}

/// The binary's `--version` reports the same identity the metric carries.
#[test]
fn the_binary_reports_the_same_identity_as_the_metric() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_gshank-receive")).arg("--version").output().expect("run gshank-receive --version");
    assert!(out.status.success());
    let want = format!("gshank-receive {} (release {}, commit {})", gshank_receive::buildinfo::VERSION, gshank_receive::buildinfo::RELEASE, gshank_receive::buildinfo::COMMIT);
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), want);
}

#[test]
fn a_double_quote_in_the_release_cannot_escape_the_label() {
    // Unescaped, its quote would end the label early and the rest of the line could rewrite what the monitoring sees.
    let r = rig();
    let text = with_state(&r, "v\"evil", "deployed\"");
    check_exact(&text, &expected("v\"evil", "deployed\"")).unwrap();
}

#[test]
fn a_backslash_in_the_release_cannot_start_a_fake_escape() {
    // Unescaped, a backslash would swallow the closing quote and the fields after it, hiding the rest of the sample.
    let r = rig();
    let text = with_state(&r, "v\\evil", "deployed");
    check_exact(&text, &expected("v\\evil", "deployed")).unwrap();
}

/// The file is valid, and no sample claims the env `phoney` is locked.
fn no_forged_lock(text: &str) {
    let samples = parse_prom(text).unwrap_or_else(|e| panic!("{e}: {text}"));
    assert!(!samples.iter().any(|s| s.name == "greenshank_receiver_locked" && s.labels.iter().any(|(k, v)| k == "env" && v == "phoney")), "a forged locked sample");
}

#[test]
fn a_newline_in_the_release_cannot_forge_a_locked_alert() {
    // A newline in the value would start a new line: the attacker's own `greenshank_receiver_locked` sample, alerting on an env that is not locked.
    let r = rig();
    // The receiver leaves out the samples that would carry it, rather than write the line.
    let rel = "x\ngreenshank_receiver_locked{env=\"phoney\"} 1\n\"}";
    no_forged_lock(&with_state(&r, rel, "deployed"));
}

#[test]
fn a_newline_in_the_outcome_cannot_forge_a_locked_alert() {
    // The same attack from the last field of the last attempt, where nothing follows to break the forged line up.
    let r = rig();
    let outcome = "x\ngreenshank_receiver_locked{env=\"phoney\"} 1\n\"";
    no_forged_lock(&with_state(&r, "v1", outcome));
}

#[test]
fn a_nul_in_the_release_cannot_reach_the_file() {
    // A NUL byte would cut the line off for whatever reads it, hiding the samples after: it
    // shows as U+FFFD instead, so the monitoring sees that something was replaced.
    let r = rig();
    let text = with_state(&r, "v\u{0}evil", "deployed");
    check_exact(&text, &expected("v\u{fffd}evil", "deployed")).unwrap();
}

#[test]
fn a_very_long_release_stays_one_sample() {
    // A multi-megabyte value must not split the file into two, or drop it as unreadable.
    let r = rig();
    let rel = format!("v{}", "a".repeat(1 << 20));
    let text = with_state(&r, &rel, "deployed");
    check_exact(&text, &expected(&rel, "deployed")).unwrap();
}

#[test]
fn unicode_in_the_release_stays_one_sample() {
    // Unicode is legal in a label value; it must arrive intact, not stripped mid-sample.
    let r = rig();
    let text = with_state(&r, "v-é-🦆", "deployed");
    check_exact(&text, &expected("v-é-🦆", "deployed")).unwrap();
}

#[test]
fn the_metrics_file_is_written_to_a_temp_file_then_renamed() {
    // A half-written file would make the monitoring misread this machine for a whole scrape.
    let r = rig();
    let tmp = r.paths.metrics.with_extension("prom.tmp");
    std::fs::write(&tmp, "sentinel").unwrap();
    serve(&r.paths, "metrics", &mut Cursor::new(vec![]), NOW, false);
    assert!(!tmp.exists(), "the temp file must be renamed into place, not left behind");
    let text = std::fs::read_to_string(&r.paths.metrics).unwrap();
    assert!(!text.contains("sentinel"), "the file keeps the old temp content");
    check_exact(&text, &bare()).unwrap();
}

#[test]
fn a_symlink_planted_at_the_metrics_path_is_replaced_not_followed() {
    // If the writer followed a planted symlink, the metrics would go to the attacker's file while the real path keeps lying.
    let r = rig();
    let target = r._d.path().join("evil-target");
    std::fs::write(&target, "sentinel").unwrap();
    std::os::unix::fs::symlink(&target, &r.paths.metrics).unwrap();
    serve(&r.paths, "metrics", &mut Cursor::new(vec![]), NOW, false);
    assert!(r.paths.metrics.is_file() && !r.paths.metrics.symlink_metadata().unwrap().file_type().is_symlink(), "the metrics path must end up a plain file");
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "sentinel", "the symlink's target must be untouched");
    check_exact(&std::fs::read_to_string(&r.paths.metrics).unwrap(), &bare()).unwrap();
}

#[test]
fn a_symlink_planted_at_the_temp_path_is_not_followed() {
    // If the temp write followed a planted symlink, the metrics would go to a file the attacker chose, and the symlink would be renamed into the metrics path.
    let r = rig();
    let target = r._d.path().join("evil-target");
    std::fs::write(&target, "sentinel").unwrap();
    std::os::unix::fs::symlink(&target, r.paths.metrics.with_extension("prom.tmp")).unwrap();
    serve(&r.paths, "metrics", &mut Cursor::new(vec![]), NOW, false);
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "sentinel", "the temp symlink must not be written through");
}
