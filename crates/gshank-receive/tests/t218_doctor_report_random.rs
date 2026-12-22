//! t218 — the module program's doctor's report: `modulecheck::parse_report` and `judge` over 3,000
//! random reports (the shape `parse_report` documents, with random `ok`, levels from the
//! four plus bad ones, extra fields, a field given twice at the top level, in a line, and
//! for an extra field such as `module`) and 2,000 damaged ones (random bytes, cut short).
//! `duplicate_fields`: a repeated typed field refuses; a repeated extra field (such as
//! `module`) is ignored, as the doc comment says since this test found it overstated.

use gshank_receive::modulecheck::{MAX_SHOWN, judge, parse_report};

fn draw(x: &mut u64, n: usize) -> usize {
    *x ^= *x << 13;
    *x ^= *x >> 7;
    *x ^= *x << 17;
    (*x % n as u64) as usize
}

fn word(x: &mut u64, pool: &str, len: usize) -> String {
    (0..len).map(|_| pool.as_bytes()[draw(x, pool.len())] as char).collect()
}

/// The Unicode format characters (`clean` removes them), as the source's private helper
/// lists them.
fn cf(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}' | '\u{0600}'..='\u{0605}' | '\u{061C}' | '\u{06DD}' | '\u{070F}' | '\u{180E}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{206F}' | '\u{FEFF}' | '\u{FFF9}'..='\u{FFFB}'
            | '\u{2028}' | '\u{2029}' | '\u{110BD}' | '\u{110CD}' | '\u{13430}'..='\u{1343F}' | '\u{1BCA0}'..='\u{1BCA3}' | '\u{1D173}'..='\u{1D17A}' | '\u{E0001}' | '\u{E0020}'..='\u{E007F}'
    )
}

/// What `modulecheck::clean` does, written plain: no control or format character, at most
/// `MAX_SHOWN` characters.
fn plain_clean(s: &str) -> String {
    s.chars().filter(|c| !c.is_control() && !cf(*c)).take(MAX_SHOWN).collect()
}

fn has_control(s: &str) -> bool {
    s.chars().any(|c| c.is_control())
}

/// A JSON string literal.
fn jstr(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

const WORD: &str = "abcdefghmnoptuvxy";
const TEXT_POOL: &[char] = &['a', 'b', 'c', 'e', 'k', 'm', 'n', 'r', 't', 'x', ' ', '.', ':', '\n', '\r', '\u{1b}', '\u{7f}', '\u{202e}', '\u{200b}', '\u{e}', '\u{4e2d}'];
const LEVELS: [&str; 4] = ["ok", "warn", "FAIL", "ignored"];
const BAD_LEVELS: [&str; 5] = ["INFO", "fail", "FAILX", "", "FAIL "];
const STDERRS: [&str; 6] = [
    "",
    "Error: could not load modules",
    "warning: something\nError: load failed\ncaused by:\n    missing module\n",
    "line one\nline two\n",
    "Error: \u{1b}[31mbroken\u{1b}[0m \u{7}\ncaused by:\n  \u{ad}bad \u{202e}text\n",
    "Error: first\nError: second\n  detail\n",
];

struct Line {
    level: &'static str,
    key: String,
    text: String,
    module: bool,
    bad: bool,
}

/// How a field is given twice; `None` never duplicates.
#[derive(PartialEq, Clone, Copy)]
enum Dup {
    None,
    KnownTop,  // `ok` twice at the top level: refused.
    KnownLine, // a typed line field twice: refused.
    ExtraTop,  // `module` twice at the top level: accepted.
    ExtraLine, // `module` twice in a line: accepted.
}

fn gen_line(x: &mut u64) -> Line {
    let key = match draw(x, 10) {
        0..=5 => {
            let len = 1 + draw(x, 8);
            word(x, WORD, len)
        }
        6..=7 => format!("{}\u{1b}[31m{}", word(x, WORD, 2), word(x, WORD, 2)),
        _ => format!("{}\u{202e}{}", word(x, WORD, 2), word(x, WORD, 2)),
    };
    let text: String = (0..draw(x, 81)).map(|_| TEXT_POOL[draw(x, TEXT_POOL.len())]).collect();
    let bad = draw(x, 5) == 0;
    let level = if bad { BAD_LEVELS[draw(x, BAD_LEVELS.len())] } else { LEVELS[draw(x, 4)] };
    Line { level, key, text, module: draw(x, 5) == 0, bad }
}

fn line_json(x: &mut u64, l: &Line, dup: Dup) -> String {
    let mut s = format!("{{\"level\":{},\"key\":{},\"text\":{}", jstr(l.level), jstr(&l.key), jstr(&l.text));
    if l.module || dup == Dup::ExtraLine {
        s.push_str(",\"module\":\"m1\"");
    }
    if dup == Dup::KnownLine {
        // The same typed field a second time, with a different value.
        let which = draw(x, 3);
        let field = match which {
            0 => format!("\"level\":{}", jstr(LEVELS[draw(x, 4)])),
            1 => format!("\"key\":{}", jstr(&word(x, WORD, 3))),
            _ => format!("\"text\":{}", jstr(&word(x, WORD, 5))),
        };
        s.push_str(&format!(",{field}"));
    } else if dup == Dup::ExtraLine {
        s.push_str(",\"module\":\"m2\"");
    }
    s.push('}');
    s
}

fn report_json(x: &mut u64, ok: bool, lines: &[Line], dup: Dup) -> String {
    let mut s = format!("{{\"ok\":{ok},\"lines\":[");
    let mut first = true;
    for l in lines {
        if !first {
            s.push(',');
        }
        first = false;
        s.push_str(&line_json(x, l, dup));
    }
    s.push(']');
    if draw(x, 5) == 0 || dup == Dup::ExtraTop {
        s.push_str(",\"module\":\"top\"");
    }
    match dup {
        Dup::KnownTop => s.push_str(&format!(",\"ok\":{}", !ok)),
        Dup::ExtraTop => s.push_str(",\"module\":\"top2\""),
        _ => {}
    }
    s.push('}');
    s
}

/// What the plain reading of `parse_report`'s doc comment gives for a well-shaped report:
/// refused if any line's level is not one of the four; otherwise the cleaned FAIL and
/// ignored lines in order. A duplicated typed field is refused before the levels are even
/// read; a duplicated extra field is accepted.
fn expected(lines: &[Line], dup: Dup) -> Option<Vec<(String, String)>> {
    if dup == Dup::KnownTop || dup == Dup::KnownLine || lines.iter().any(|l| l.bad) {
        return None;
    }
    Some(lines.iter().filter(|l| l.level == "FAIL").map(|l| (plain_clean(&l.key), plain_clean(&l.text))).collect())
}

#[test]
fn duplicate_fields() {
    let known_top: &[u8] = br#"{"ok":true,"lines":[],"ok":false}"#;
    let known_line: &[u8] = br#"{"ok":true,"lines":[{"level":"ok","key":"a","text":"b","key":"c"}]}"#;
    let extra_top: &[u8] = br#"{"ok":true,"lines":[],"module":"a","module":"b"}"#;
    let extra_line: &[u8] = br#"{"ok":true,"lines":[{"level":"ok","key":"a","text":"b","module":"x","module":"y"}]}"#;
    let plain: &[u8] = br#"{"ok":true,"lines":[]}"#;
    assert!(parse_report(known_top).is_err(), "a duplicated `ok` must be refused");
    assert!(parse_report(known_line).is_err(), "a duplicated line field must be refused");
    assert!(parse_report(extra_top).is_ok(), "the code accepts a duplicated extra field (top level)");
    assert!(parse_report(extra_line).is_ok(), "the code accepts a duplicated extra field (line)");
    assert!(parse_report(plain).unwrap().0);
}

#[test]
fn random_reports_agree_with_the_plain_reading() {
    let mut x: u64 = 0x9e3779b97f4a7c15;
    for i in 0..3000 {
        let ok = draw(&mut x, 2) == 0;
        let dup = match draw(&mut x, 7) {
            0 => Dup::KnownTop,
            1 => Dup::KnownLine,
            2 => Dup::ExtraTop,
            3 => Dup::ExtraLine,
            _ => Dup::None,
        };
        let n = draw(&mut x, 7);
        let mut lines: Vec<Line> = (0..n).map(|_| gen_line(&mut x)).collect();
        // A line-level duplicate needs a line to live in.
        if dup == Dup::KnownLine && lines.is_empty() {
            lines.push(gen_line(&mut x));
        }
        let bytes = report_json(&mut x, ok, &lines, dup);

        // 1. parse_report: refused exactly when the plain reading says refused.
        let got = parse_report(bytes.as_bytes());
        if let Err(e) = &got {
            assert!(!has_control(&e.0), "report {i}: the refusal holds a control character: {:?}", e.0);
        }
        match expected(&lines, dup) {
            None => assert!(got.is_err(), "report {i} should be refused: {bytes}"),
            Some(fails) => {
                let (o, v) = match got {
                    Ok(v) => v,
                    Err(e) => panic!("report {i} refused: {bytes}: {e}"),
                };
                assert_eq!(o, ok, "report {i}: {bytes}");
                assert_eq!(v.fails, fails, "report {i}: {bytes}");
                let others: Vec<(String, String)> = lines.iter().filter(|l| l.level == "ignored").map(|l| (plain_clean(&l.key), plain_clean(&l.text))).collect();
                assert_eq!(v.others, others, "report {i}: {bytes}");
                for (k, t) in &v.fails {
                    assert!(!has_control(k) && !has_control(t), "report {i}: a FAIL holds a control character");
                }
            }
        }

        // 2. judge: Ok exactly when the status is 0, the report parses, ok is true and
        //    there is no FAIL.
        let status = draw(&mut x, 4) as i32;
        let stderr = STDERRS[draw(&mut x, STDERRS.len())];
        let expect_ok = status == 0 && expected(&lines, dup).is_some() && ok && lines.iter().all(|l| l.level != "FAIL");
        let gj = judge(status, bytes.as_bytes(), stderr.as_bytes());
        if expect_ok {
            assert!(gj.is_ok(), "report {i}: judge should pass (status {status}): {gj:?}: {bytes}");
        } else {
            let e = match gj {
                Err(e) => e.0,
                Ok(()) => panic!("report {i}: judge should refuse: {bytes}"),
            };
            assert!(!has_control(&e), "report {i}: the judge refusal holds a control character: {:?}", e);
        }
    }
}

#[test]
fn damaged_reports_never_panic_and_never_invent() {
    let mut x: u64 = 0x2f6e2b1c0a5e3d7f;
    for i in 0..2000 {
        // A well-shaped base: valid levels, no duplicates.
        let ok = draw(&mut x, 2) == 0;
        let lines: Vec<Line> = (0..draw(&mut x, 5))
            .map(|_| {
                let mut l = gen_line(&mut x);
                if l.bad {
                    l.level = LEVELS[draw(&mut x, 4)];
                    l.bad = false;
                }
                l
            })
            .collect();
        let mut b: Vec<u8> = report_json(&mut x, ok, &lines, Dup::None).into_bytes();

        // Damage: cut short, or a few random bytes changed (possibly off UTF-8).
        if draw(&mut x, 2) == 0 {
            b.truncate(draw(&mut x, b.len().saturating_add(1)));
        } else {
            for _ in 0..1 + draw(&mut x, 6) {
                let pos = draw(&mut x, b.len());
                b[pos] = draw(&mut x, 256) as u8;
            }
        }

        let got = parse_report(&b); // must not panic
        match got {
            Err(e) => assert!(!has_control(&e.0), "damaged {i}: the refusal holds a control character: {:?}", e.0),
            Ok((o, v)) => {
                // Still a valid report: it must say exactly what the bytes say.
                let val: serde_json::Value = serde_json::from_slice(&b).expect("accepted but not one JSON value");
                let obj = val.as_object().unwrap_or_else(|| panic!("damaged {i}: accepted but not an object"));
                assert_eq!(obj.get("ok").and_then(serde_json::Value::as_bool), Some(o), "damaged {i}");
                let mut ef: Vec<(String, String)> = vec![];
                let mut eo: Vec<(String, String)> = vec![];
                if let Some(linesv) = obj.get("lines").and_then(serde_json::Value::as_array) {
                    for l in linesv {
                        let lo = l.as_object().unwrap_or_else(|| panic!("damaged {i}: a line is not an object"));
                        let level = lo.get("level").and_then(serde_json::Value::as_str).unwrap_or_else(|| panic!("damaged {i}: no level"));
                        let key = lo.get("key").and_then(serde_json::Value::as_str).unwrap_or_else(|| panic!("damaged {i}: no key"));
                        let text = lo.get("text").and_then(serde_json::Value::as_str).unwrap_or_else(|| panic!("damaged {i}: no text"));
                        assert!(LEVELS.contains(&level), "damaged {i}: level {level:?}");
                        match level {
                            "FAIL" => ef.push((plain_clean(key), plain_clean(text))),
                            "ignored" => eo.push((plain_clean(key), plain_clean(text))),
                            _ => {}
                        }
                    }
                }
                assert_eq!(v.fails, ef, "damaged {i}: FAILs invented or dropped");
                assert_eq!(v.others, eo, "damaged {i}: ignored lines invented or dropped");
                for (k, t) in &v.fails {
                    assert!(!has_control(k) && !has_control(t), "damaged {i}: a FAIL holds a control character");
                }
            }
        }
    }
}
