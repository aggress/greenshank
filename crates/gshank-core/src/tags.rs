//! Release-tag patterns: the owner's glob, where only `*` is special. Shared by
//! the server's tag poller and the pre-push hook, so the two can never drift
//! (moved here from `gshank-server`'s build.rs).

/// Does a release tag match the owner's pattern? Only `*` is special (any run of
/// characters). The usual two-pointer match: linear-ish, never exponential,
/// whatever the pattern.
pub fn tag_matches(pattern: &str, tag: &str) -> bool {
    let (p, t) = (pattern.as_bytes(), tag.as_bytes());
    let (mut i, mut j) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while j < t.len() {
        if i < p.len() && p[i] == b'*' {
            star = Some((i, j));
            i += 1;
        } else if i < p.len() && p[i] == t[j] {
            i += 1;
            j += 1;
        } else if let Some((si, sj)) = star {
            i = si + 1;
            j = sj + 1;
            star = Some((si, sj + 1));
        } else {
            return false;
        }
    }
    p[i..].iter().all(|&b| b == b'*')
}

/// A tag pattern the owner may set: short, and only letters, digits, `.`, `_`,
/// `+`, `-` and `*`.
pub fn tag_pattern_ok(p: &str) -> bool {
    (1..=64).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_alphanumeric() || b"._+-*".contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tag_patterns() {
        assert!(tag_matches("v*", "v39") && tag_matches("v*", "v") && !tag_matches("v*", "release-1"));
        assert!(tag_matches("release-*-final", "release-2-final") && !tag_matches("release-*-final", "release-2"));
        assert!(tag_matches("v1.0", "v1.0") && !tag_matches("v1.0", "v1.00"));
        assert!(tag_pattern_ok("v*") && !tag_pattern_ok("v*/../x") && !tag_pattern_ok(""));
        assert!(tag_matches("*", "") && tag_matches("**v", "v") && !tag_matches("v", ""));
        // The pattern that makes naive matchers take forever answers at once.
        let t = std::time::Instant::now();
        assert!(!tag_matches("*a*a*a*a*a*a*a*a*a*a*b", &"a".repeat(5000)));
        assert!(t.elapsed() < std::time::Duration::from_secs(1));
    }

    #[test]
    fn a_pattern_is_at_most_sixty_four_characters() {
        assert!(tag_pattern_ok(&"*".repeat(64)));
        assert!(!tag_pattern_ok(&"*".repeat(65)));
    }

    #[test]
    fn a_pattern_with_a_forbidden_character_is_refused() {
        for p in ["v ", "v/x", "v#x", "v\u{e9}x"] {
            assert!(!tag_pattern_ok(p), "{p:?}");
        }
    }

    #[test]
    fn a_star_in_the_pattern_matches_an_empty_run() {
        assert!(tag_matches("a*b", "a*b"));
        assert!(tag_matches("a*b", "ab"), "a star matches the empty run");
    }
}
