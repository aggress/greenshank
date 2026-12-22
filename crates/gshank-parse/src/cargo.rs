//! Cargo's `--message-format=json` lines.
//!
//! Only the fields Greenshank uses are read, so new fields in cargo's output never
//! break parsing. Lines that are not JSON (or are JSON of another kind) are reported
//! as `Other` and logged as they are.

use gshank_core::Diagnostic;
use serde::Deserialize;

#[derive(Debug, Clone, PartialEq)]
pub enum CargoLine {
    /// A compiler diagnostic, with the text cargo would have shown a person.
    Message { diagnostic: Diagnostic, rendered: Option<String> },
    /// `build-finished`: whether the whole build succeeded.
    Finished { success: bool },
    /// Any other JSON message (artifacts, build scripts) or plain text.
    Other,
}

#[derive(Deserialize)]
struct Line {
    reason: String,
    message: Option<Message>,
    success: Option<bool>,
}

#[derive(Deserialize)]
struct Message {
    level: String,
    message: String,
    code: Option<Code>,
    rendered: Option<String>,
    #[serde(default)]
    spans: Vec<Span>,
}

#[derive(Deserialize)]
struct Code {
    code: String,
}

#[derive(Deserialize)]
struct Span {
    file_name: String,
    line_start: u64,
    column_start: u64,
    is_primary: bool,
}

pub fn parse_cargo_line(line: &str) -> CargoLine {
    let line = line.trim();
    if !line.starts_with('{') {
        return CargoLine::Other;
    }
    let Ok(parsed) = serde_json::from_str::<Line>(line) else {
        return CargoLine::Other;
    };
    match parsed.reason.as_str() {
        "compiler-message" => match parsed.message {
            // Only errors, warnings and rustc's internal compiler errors are
            // diagnostics; notes like "For more information…" repeat what the error
            // already says.
            Some(m) if m.level == "error" || m.level == "warning" || m.level == "error: internal compiler error" => {
                let primary = m.spans.iter().find(|s| s.is_primary).or(m.spans.first());
                CargoLine::Message {
                    diagnostic: Diagnostic {
                        level: m.level,
                        code: m.code.map(|c| c.code),
                        file: primary.map(|s| s.file_name.clone()),
                        line: primary.map(|s| s.line_start),
                        col: primary.map(|s| s.column_start),
                        message: m.message,
                    },
                    rendered: m.rendered,
                }
            }
            _ => CargoLine::Other,
        },
        "build-finished" => CargoLine::Finished { success: parsed.success.unwrap_or(false) },
        _ => CargoLine::Other,
    }
}

/// True when cargo refused because `Cargo.lock` needs updating under `--locked`.
pub fn is_lockfile_stale(stderr_line: &str) -> bool {
    let l = stderr_line;
    (l.contains("lock file") || l.contains("Cargo.lock")) && l.contains("--locked")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_json_is_other() {
        assert_eq!(parse_cargo_line("   Compiling foo v0.1.0"), CargoLine::Other);
        assert_eq!(parse_cargo_line("{not json"), CargoLine::Other);
        assert_eq!(parse_cargo_line(r#"{"reason":"compiler-artifact"}"#), CargoLine::Other);
    }

    #[test]
    fn malformed_json_lines_are_other_not_a_panic() {
        for line in [
            r#"{"reason": 123}"#,
            "{}",
            "[1,2,3]",
            r#"{"reason":"compiler-message","message":"not an object"}"#,
            r#"{"reason":"compiler-message","message":{"level":"error","message":"x","spans":"not an array"}}"#,
            r#"{"reason":"compiler-message","message":{"level":"error","message":"x","spans":null}}"#,
            r#"{"reason":"compiler-message","message":{"level":"error","message":"x","spans":[]}} trailing"#,
        ] {
            assert_eq!(parse_cargo_line(line), CargoLine::Other, "{line}");
        }
    }

    #[test]
    fn unknown_reasons_are_other_even_with_real_looking_fields() {
        assert_eq!(parse_cargo_line(r#"{"reason":"build-script-executed","success":true,"message":{"level":"error","message":"x","spans":[]}}"#), CargoLine::Other);
        assert_eq!(parse_cargo_line(r#"{"reason":"BUILD-FINISHED","success":true}"#), CargoLine::Other);
    }

    #[test]
    fn only_errors_and_warnings_become_diagnostics() {
        for (level, want) in [("note", true), ("help", true), ("error", false), ("warning", false)] {
            let line = format!(r#"{{"reason":"compiler-message","message":{{"level":"{level}","message":"x","spans":[]}}}}"#);
            assert_eq!(parse_cargo_line(&line) == CargoLine::Other, want, "level {level}");
        }
    }

    #[test]
    fn a_message_without_spans_has_no_location() {
        for line in
            [r#"{"reason":"compiler-message","message":{"level":"error","message":"x","spans":[]}}"#, r#"{"reason":"compiler-message","message":{"level":"error","message":"x"}}"#]
        {
            let CargoLine::Message { diagnostic, .. } = parse_cargo_line(line) else { panic!("{line}") };
            assert_eq!(diagnostic.file, None, "no file: {line}");
            assert_eq!(diagnostic.line, None, "no line: {line}");
            assert_eq!(diagnostic.col, None, "no col: {line}");
        }
    }

    #[test]
    fn spans_with_odd_line_numbers_do_not_panic() {
        let span = |ls: &str| {
            format!(
                r#"{{"reason":"compiler-message","message":{{"level":"error","message":"x","spans":[{{"file_name":"f","line_start":{ls},"column_start":1,"is_primary":true}}]}}}}"#
            )
        };
        let max = parse_cargo_line(&span("18446744073709551615"));
        let CargoLine::Message { diagnostic, .. } = max else { panic!("u64::MAX line number must parse") };
        assert_eq!(diagnostic.line, Some(u64::MAX));
        let zero = parse_cargo_line(&span("0"));
        let CargoLine::Message { diagnostic, .. } = zero else { panic!("line 0 must parse") };
        assert_eq!(diagnostic.line, Some(0));
        for odd in ["-1", "1.5", "\"3\"", "null"] {
            assert_eq!(parse_cargo_line(&span(odd)), CargoLine::Other, "line_start {odd} must be Other");
        }
    }

    #[test]
    fn a_megabyte_line_does_not_panic() {
        assert_eq!(parse_cargo_line(&"x".repeat(1_000_000)), CargoLine::Other);
        let big = format!(r#"{{"reason":"compiler-message","message":{{"level":"error","message":"{}","spans":[]}}}}"#, "m".repeat(1_000_000));
        assert!(matches!(parse_cargo_line(&big), CargoLine::Message { .. }));
    }

    #[test]
    fn real_cargo_lines_give_their_kinds_and_fields() {
        // Cargo 1.98, `--message-format=json`: one captured-looking line of each kind the
        // parser reads, and what it gives.
        let artifact = r#"{"reason":"compiler-artifact","package_id":"path+file:///repo#foo@0.1.0","target":{"kind":["lib"],"name":"foo"},"features":[],"filenames":["/repo/target/debug/libfoo.rlib"],"profile":{"opt_level":"0"},"executable":null,"fresh":false}"#;
        assert_eq!(parse_cargo_line(artifact), CargoLine::Other, "an artifact line is not a diagnostic");
        let error = r#"{"reason":"compiler-message","package_id":"path+file:///repo#foo@0.1.0","manifest_path":"/repo/Cargo.toml","message":{"reason":"compiler-message","level":"error","message":"cannot find value `x` in this scope","code":{"code":"E0425","explanation":null},"spans":[{"file_name":"/repo/src/lib.rs","byte_start":5,"byte_end":6,"line_start":2,"line_end":2,"column_start":1,"column_end":2,"is_primary":false,"expansion":null},{"file_name":"/repo/src/lib.rs","byte_start":17,"byte_end":18,"line_start":3,"line_end":3,"column_start":9,"column_end":10,"is_primary":true,"expansion":null}],"children":[],"rendered":"error[E0425]: cannot find value `x` in this scope\n --> src/lib.rs:3:9\n"}}"#;
        let CargoLine::Message { diagnostic, rendered } = parse_cargo_line(error) else { panic!("the real error line must be a Message") };
        assert_eq!(
            (diagnostic.level.as_str(), diagnostic.code.as_deref(), diagnostic.file.as_deref(), diagnostic.line, diagnostic.col),
            ("error", Some("E0425"), Some("/repo/src/lib.rs"), Some(3), Some(9)),
            "the primary span wins over the note span"
        );
        assert_eq!(diagnostic.message, "cannot find value `x` in this scope");
        assert!(rendered.as_deref().unwrap().starts_with("error[E0425]"), "the rendered text is kept");
        let warning = error
            .replace(r#""level":"error""#, r#""level":"warning""#)
            .replace(r#""code":{"code":"E0425","explanation":null}"#, r#""code":{"code":"unused_variables","explanation":null}"#)
            .replace("cannot find value `x` in this scope", "unused variable: `y`");
        let CargoLine::Message { diagnostic, .. } = parse_cargo_line(&warning) else { panic!("the real warning line must be a Message") };
        assert_eq!((diagnostic.level.as_str(), diagnostic.code.as_deref()), ("warning", Some("unused_variables")));
        assert_eq!(parse_cargo_line(r#"{"reason":"build-finished","success":true}"#), CargoLine::Finished { success: true });
        assert_eq!(parse_cargo_line(r#"{"reason":"build-finished","success":false}"#), CargoLine::Finished { success: false });
        assert_eq!(parse_cargo_line(r#"{"reason":"build-finished"}"#), CargoLine::Finished { success: false }, "no success field is a failure, never a panic");
    }

    #[test]
    fn lockfile_stale_both_wordings() {
        assert!(is_lockfile_stale("error: cannot update the lock file /x/Cargo.lock because --locked was passed to prevent this"));
        assert!(is_lockfile_stale("error: the lock file /x/Cargo.lock needs to be updated but --locked was passed to prevent this"));
        assert!(!is_lockfile_stale("error: could not compile `foo`"));
    }
}
