//! Guards against the f902785 regression coming back: a test that starts the `gshank` binary
//! with a scratch `GSHANK_HOME` must also give it a scratch `GSHANK_CONFIG_DIR`, or the
//! binary reads the real `~/.config/gshank`.

use std::path::Path;

/// The line numbers of each `.env("GSHANK_HOME", …)` call whose Command chain — from the
/// nearest `Command::new(` up to the `.output()`, `.spawn()` or `.status()` that ends it, so
/// a `let mut c = Command::new(…)` built over several statements counts as one chain — has no
/// `GSHANK_CONFIG_DIR`.
fn offenders(text: &str) -> Vec<usize> {
    let needle = r#".env("GSHANK_HOME""#;
    let mut from = 0;
    let mut out = vec![];
    while let Some(rel) = text[from..].find(needle) {
        let p = from + rel;
        from = p + needle.len();
        let line = text[..p].matches('\n').count() + 1;
        let line_start = text[..p].rfind('\n').map_or(0, |i| i + 1);
        if text[line_start..].trim_start().starts_with("//") {
            continue; // a comment about the pattern, not a call
        }
        let Some(start) = text[..p].rfind("Command::new(") else {
            out.push(line); // a GSHANK_HOME we can't trace to a Command chain: a finding
            continue;
        };
        let end = [".output()", ".spawn()", ".status()"].into_iter().filter_map(|t| text[p..].find(t).map(|i| p + i + t.len())).min().unwrap_or(text.len());
        if !text[start..end].contains("GSHANK_CONFIG_DIR") {
            out.push(line);
        }
    }
    out
}

#[test]
fn no_test_starts_gshank_with_a_home_but_no_config_dir() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    for e in std::fs::read_dir(&dir).unwrap() {
        let p = e.unwrap().path();
        if p.extension().and_then(|x| x.to_str()) != Some("rs") {
            continue;
        }
        let text = std::fs::read_to_string(&p).unwrap();
        let bad = offenders(&text);
        assert!(bad.is_empty(), "{:?} starts gshank with GSHANK_HOME but no GSHANK_CONFIG_DIR on line(s) {bad:?}", p.display());
    }
}

#[test]
fn the_scanner_sees_a_chain_missing_the_config_dir_and_not_one_that_has_it() {
    let bad = "fn a() {\n let c = Command::new(BIN);\n c.args(x).env(\"GSHANK_HOME\", home).env_remove(\"SSH_AUTH_SOCK\");\n c\n}\nfn b() { a().output() }\n";
    assert_eq!(offenders(bad), vec![3], "a chain without GSHANK_CONFIG_DIR is found");

    let config_after = "Command::new(BIN).env(\"GSHANK_HOME\", h).env(\"GSHANK_CONFIG_DIR\", c).output()";
    assert!(offenders(config_after).is_empty(), "config dir after the home is fine");
    let config_before = "Command::new(BIN).env(\"GSHANK_CONFIG_DIR\", c).env(\"GSHANK_HOME\", h).status()";
    assert!(offenders(config_before).is_empty(), "config dir before the home is fine");
}
