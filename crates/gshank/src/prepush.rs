//! The lines git's pre-push hook receives: one
//! `<local ref> <local sha> <remote ref> <remote sha>` per line.
//!
//! No git calls here: peeling a tag to its commit (`<sha>^{commit}`) needs git and
//! belongs to the hook, not to this parser.

// Its only caller, the hook's `pre-push` command, comes in a later step (t106).
#![allow(dead_code)]

use gshank_core::tags::tag_matches;

/// One line of a pre-push stdin.
#[derive(Debug)]
pub struct PushedRef {
    pub local_ref: String,
    pub local_sha: String,
    pub remote_ref: String,
    pub remote_sha: String,
}

/// What a pushed ref is, for the hook's rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A deletion (the local sha is all zeros): needs nothing. A new ref has an all-zero
    /// *remote* sha and is checked like any other.
    Delete,
    /// The remote ref is `refs/heads/main`: a failing check refuses the push.
    Main,
    /// A tag matching the project's `release_tags` pattern: like `main`.
    ReleaseTag,
    /// A tag that does not match: needs nothing.
    OtherTag,
    /// Anything else: checked and recorded, never refused.
    Branch,
}

/// A full sha as git prints it (lower case, which is all the server accepts).
fn is_sha(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

const ZERO_SHA: &str = "0000000000000000000000000000000000000000";

/// Parse pre-push stdin. Empty input (a push with nothing to send) gives an
/// empty list. The local ref is the user's own expression and may hold spaces
/// (`HEAD@{1 minute ago}`), so the three right-hand fields are split off first.
/// A short line or a sha that is not 40 lower-case hex is an error naming the line;
/// the hook refuses the push on any error.
pub fn parse(stdin: &str) -> Result<Vec<PushedRef>, String> {
    let mut refs = Vec::new();
    let text = stdin.strip_suffix('\n').unwrap_or(stdin);
    if text.is_empty() {
        return Ok(refs); // a push with nothing to send
    }
    for (n, line) in text.split('\n').enumerate() {
        let fields: Vec<&str> = line.rsplitn(4, ' ').collect();
        let (local_ref, local_sha, remote_ref, remote_sha) = match fields.as_slice() {
            [d, c, b, a] if !a.is_empty() && !b.is_empty() && !c.is_empty() && !d.is_empty() => (*a, *b, *c, *d),
            _ => return Err(format!("line {}: expected \"<local ref> <local sha> <remote ref> <remote sha>\"", n + 1)),
        };
        for (what, v) in [("local sha", local_sha), ("remote sha", remote_sha)] {
            if !is_sha(v) {
                return Err(format!("line {}: {what} {v:?} is not 40 hex characters", n + 1));
            }
        }
        refs.push(PushedRef { local_ref: local_ref.to_string(), local_sha: local_sha.to_string(), remote_ref: remote_ref.to_string(), remote_sha: remote_sha.to_string() });
    }
    Ok(refs)
}

/// What the hook owes a pushed ref.
pub fn classify(r: &PushedRef, release_pattern: Option<&str>) -> Kind {
    if r.local_sha == ZERO_SHA {
        return Kind::Delete;
    }
    if r.remote_ref == "refs/heads/main" {
        return Kind::Main;
    }
    if let Some(tag) = r.remote_ref.strip_prefix("refs/tags/") {
        if release_pattern.map(|p| tag_matches(p, tag)).unwrap_or(false) {
            return Kind::ReleaseTag;
        }
        return Kind::OtherTag;
    }
    Kind::Branch
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0";
    const B: &str = "0011223344556677889900112233445566778899";
    const ZERO: &str = "0000000000000000000000000000000000000000";

    #[test]
    fn parse_table() {
        let cases: [(String, Result<usize, usize>); 10] = [
            ("".to_string(), Ok(0)),
            ("\n".to_string(), Ok(0)), // nothing but the trailing newline
            (format!("refs/heads/main {A} refs/heads/main {A}\nrefs/heads/wip {B} refs/heads/wip {B}\n"), Ok(2)),
            (format!("refs/heads/main {A} refs/heads/main {B}\n"), Ok(1)),
            // errors, each naming the line
            (format!("refs/heads/main {A} refs/heads/main\n"), Err(1)),       // short line
            (format!("refs/heads/main {A}x refs/heads/main {B}\n"), Err(1)),  // 41 chars
            (format!("refs/heads/main {A} refs/heads/main zz{B}\n"), Err(1)), // not hex
            (format!("refs/heads/main {A} refs/heads/wip {B}\nrefs/heads/main {B} refs/heads/main nope\n"), Err(2)), // line 2 bad
            (format!("HEAD@{{1 minute ago}} {A} refs/heads/main {B}\n"), Ok(1)), // git's own spelling of a source
            (format!("refs/heads/main {} refs/heads/main {B}\n", A.to_uppercase()), Err(1)), // upper case
        ];
        for (input, want) in &cases {
            match (parse(input), want) {
                (Ok(refs), Ok(n)) => assert_eq!(refs.len(), *n, "parse({input:?})"),
                (Err(e), Err(line)) => assert!(e.contains(&format!("line {line}")), "parse({input:?}) gave {e:?}"),
                (a, b) => panic!("parse({input:?}) = {a:?}, want {b:?}"),
            }
        }
    }

    #[test]
    fn classify_table() {
        let ref_ =
            |local: &str, lsha: &str, remote: &str, rsha: &str| PushedRef { local_ref: local.into(), local_sha: lsha.into(), remote_ref: remote.into(), remote_sha: rsha.into() };
        let cases: [(&PushedRef, Option<&str>, Kind); 11] = [
            // (ref, pattern, kind)
            (&ref_("(delete)", ZERO, "refs/heads/wip", B), None, Kind::Delete),
            (&ref_("(delete)", ZERO, "refs/heads/main", B), Some("v*"), Kind::Delete), // a deletion needs nothing
            // A new ref has an all-zero remote sha: it is checked, never waved through.
            (&ref_("refs/heads/main", A, "refs/heads/main", ZERO), None, Kind::Main),
            (&ref_("v9", A, "refs/tags/v9", ZERO), Some("v*"), Kind::ReleaseTag),
            (&ref_("refs/heads/main", A, "refs/heads/main", B), None, Kind::Main),
            (&ref_("refs/heads/wip", A, "refs/heads/wip", B), None, Kind::Branch),
            (&ref_("refs/pull/1/head", A, "refs/pull/1/head", B), None, Kind::Branch),
            (&ref_("v9", A, "refs/tags/v9", B), Some("v*"), Kind::ReleaseTag),
            (&ref_("v9", A, "refs/tags/v9", B), None, Kind::OtherTag), // no pattern: no release tags
            (&ref_("release-2-final", A, "refs/tags/release-2-final", B), Some("release-*-final"), Kind::ReleaseTag),
            (&ref_("wip-tag", A, "refs/tags/wip-tag", B), Some("v*"), Kind::OtherTag),
        ];
        for (r, pattern, want) in &cases {
            assert_eq!(&classify(r, *pattern), want, "classify({:?}, {pattern:?})", r.remote_ref);
        }
    }

    #[test]
    fn main_is_decided_by_the_remote_ref_not_the_local_name() {
        let ref_ = |local: &str, remote: &str| PushedRef { local_ref: local.into(), local_sha: A.into(), remote_ref: remote.into(), remote_sha: B.into() };
        // A feature branch (or a detached source) pushed to the remote main is a main push.
        assert_eq!(classify(&ref_("refs/heads/feature-x", "refs/heads/main"), None), Kind::Main);
        assert_eq!(classify(&ref_("HEAD", "refs/heads/main"), None), Kind::Main);
        // … and a ref pushed to a tag's name is a tag, whatever the local side is.
        assert_eq!(classify(&ref_("v9", "refs/tags/v9"), Some("v*")), Kind::ReleaseTag);
    }
}
