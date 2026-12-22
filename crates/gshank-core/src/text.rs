//! Shared text handling for untrusted strings (repo names, build logs, notes): what is
//! dropped before the text is shown or stored, and how far a summary may run.

/// A character never shown: a control character, or an invisible Unicode format character
/// (zero-widths, direction reorders, word joiners, the byte order mark) that can hide or
/// rearrange the visible text. `\n` and `\t` count as control too — callers that may keep
/// them check for those first.
pub fn is_invisible(c: char) -> bool {
    c.is_control()
        || matches!(
            c as u32,
            // Unicode "format" characters (category Cf) and other invisibles: the soft hyphen,
            // Arabic and Syriac marks, the Mongolian vowel separator, zero-widths, direction
            // marks and isolates, word joiners, the byte order mark, interlinear annotation,
            // variation selectors, Hangul fillers, and the tag characters that can carry
            // hidden text to an agent.
            0x00AD | 0x034F | 0x0600..=0x0605 | 0x061C | 0x06DD | 0x070F | 0x0890..=0x0891 | 0x08E2 | 0x115F | 0x1160 | 0x180B..=0x180F
                | 0x200B..=0x200F | 0x2028..=0x202E | 0x2060..=0x206F | 0x3164 | 0xFE00..=0xFE0F | 0xFEFF | 0xFFA0 | 0xFFF9..=0xFFFB
                | 0x110BD | 0x110CD | 0x13430..=0x1343F | 0x1BCA0..=0x1BCA3 | 0x1D173..=0x1D17A | 0xE0000..=0xE0FFF
        )
}

/// The most characters one summary line may hold, and the most bytes the whole summary.
pub const SUMMARY_LINE_MAX: usize = 300;
pub const SUMMARY_MAX: usize = 8 * 1024;

/// Untrusted lines made safe and bounded: invisible characters stripped, each line cut at
/// 300 characters, the whole summary cut at 8 KB.
pub fn summarize(lines: &[String]) -> String {
    let mut out = String::new();
    for l in lines {
        let l: String = l.chars().filter(|c| !is_invisible(*c)).take(SUMMARY_LINE_MAX).collect();
        let extra = l.len() + if out.is_empty() { 0 } else { 1 };
        if out.len() + extra > SUMMARY_MAX {
            break;
        }
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&l);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invisible_characters_are_found() {
        assert!(is_invisible('\t') && is_invisible('\n') && is_invisible('\u{1b}'));
        for c in ['\u{200B}', '\u{200E}', '\u{200F}', '\u{2028}', '\u{2029}', '\u{202E}', '\u{2066}', '\u{2069}', '\u{FEFF}', '\u{61C}'] {
            assert!(is_invisible(c), "{c:?}");
        }
        for c in ['\u{AD}', '\u{180E}', '\u{FE0F}', '\u{E0041}', '\u{E007F}', '\u{E0100}', '\u{3164}', '\u{1D173}'] {
            assert!(is_invisible(c), "{c:?}");
        }
        assert!(!is_invisible('a') && !is_invisible('é') && !is_invisible('·') && !is_invisible('😀'));
    }

    #[test]
    fn every_control_character_is_invisible_including_c1() {
        // The whole Cc category: C0, DEL, all 32 C1 characters, and the three
        // interlinear-annotation characters, which `char::is_control` does not cover.
        let cps: Vec<u32> = (0x00..=0x1F).chain(std::iter::once(0x7F)).chain(0x80..=0x9F).chain(0xFFF9..=0xFFFB).collect();
        for cp in cps {
            assert!(is_invisible(char::from_u32(cp).unwrap()), "{cp:#x}");
        }
    }

    #[test]
    fn the_bidirectional_controls_and_format_characters_are_invisible() {
        let cps = [
            0x200B, 0x200C, 0x200D, 0x200E, 0x200F, // ZWSP, ZWNJ, ZWJ, LRM, RLM
            0x061C, // Arabic letter mark
            0x2028, 0x2029, // line and paragraph separators (not Cc)
            0x202A, 0x202B, 0x202C, 0x202D, 0x202E, // LRE, RLE, PDF, LRO, RLO
            0x2066, 0x2067, 0x2068, 0x2069, // FSI, LRI, RLI, PDI
            0xFEFF, // BOM
        ];
        for cp in cps {
            assert!(is_invisible(char::from_u32(cp).unwrap()), "{cp:#x}");
        }
        // Neighbours that look like arrows but are visible punctuation or math.
        assert!(!is_invisible('\u{2039}'));
        assert!(!is_invisible('\u{2190}'));
    }

    #[test]
    fn every_named_range_in_is_invisible_is_tested_at_its_ends() {
        // (first, last) of every range named in `is_invisible`.
        let ranges: [(u32, u32); 24] = [
            (0x00AD, 0x00AD),
            (0x034F, 0x034F),
            (0x0600, 0x0605),
            (0x061C, 0x061C),
            (0x06DD, 0x06DD),
            (0x070F, 0x070F),
            (0x0890, 0x0891),
            (0x08E2, 0x08E2),
            (0x115F, 0x1160),
            (0x180B, 0x180F),
            (0x200B, 0x200F),
            (0x2028, 0x202E),
            (0x2060, 0x206F),
            (0x3164, 0x3164),
            (0xFE00, 0xFE0F),
            (0xFEFF, 0xFEFF),
            (0xFFA0, 0xFFA0),
            (0xFFF9, 0xFFFB),
            (0x110BD, 0x110BD),
            (0x110CD, 0x110CD),
            (0x13430, 0x1343F),
            (0x1BCA0, 0x1BCA3),
            (0x1D173, 0x1D17A),
            (0xE0000, 0xE0FFF),
        ];
        for (first, last) in ranges {
            for cp in [first, last] {
                assert!(is_invisible(char::from_u32(cp).unwrap()), "{cp:#x}");
            }
        }
    }

    #[test]
    fn ordinary_text_is_not_invisible() {
        // Letters, digits, and punctuation in several scripts.
        for c in "aZ09 .,;:!?'\"()-.".chars() {
            assert!(!is_invisible(c), "{c:?}");
        }
        for c in ['\u{E9}', '\u{FC}', '\u{DF}', '\u{5D0}', '\u{44F}', '\u{F1}'] {
            assert!(!is_invisible(c), "{c:?}");
        }
        for c in ['\u{B7}', '\u{2022}', '\u{2026}', '\u{2018}', '\u{2019}', '\u{201C}', '\u{201D}', '\u{2014}', '\u{2013}'] {
            assert!(!is_invisible(c), "{c:?}");
        }
        // CJK and emoji, including an astral character (a surrogate pair in UTF-8).
        for c in ['\u{4E2D}', '\u{6587}', '\u{D55C}', '\u{5B57}', '\u{672C}', '\u{8A9E}', '\u{1F600}', '\u{1D11E}'] {
            assert!(!is_invisible(c), "{c:?}");
        }
    }

    #[test]
    fn the_bounds_around_the_surrogate_range_behave() {
        // U+D800..=U+DFFF cannot be a `char` — valid UTF-8 input never contains them.
        let c = |cp: u32| char::from_u32(cp).unwrap();
        assert!(!is_invisible(c(0xD7FF))); // just below the surrogate gap (unassigned)
        assert!(!is_invisible(c(0xE000))); // just above it (PUA) — visible per the spec
        assert!(!is_invisible(c(0x10000))); // first astral scalar
        assert!(!is_invisible(c(0x10FFFF))); // last Unicode scalar
        assert!(is_invisible(c(0xE0FFF))); // last code point in the tag range
        assert!(!is_invisible(c(0xE1000))); // just outside it
        // An astral character (a surrogate pair in UTF-8) passes `summarize` as one unit —
        // not split, not stripped — while an astral tag character is stripped.
        assert_eq!(summarize(&["\u{1F600}".to_string()]), "\u{1F600}");
        assert_eq!(summarize(&["a\u{E0001}b".to_string()]), "ab");
    }

    #[test]
    fn summaries_are_capped_and_cleaned() {
        let long = "x".repeat(400);
        let s = summarize(&[long.clone(), long.clone()]);
        assert!(s.lines().all(|l| l.chars().count() <= SUMMARY_LINE_MAX));
        assert_eq!(s.lines().count(), 2);
        let many: Vec<String> = (0..300).map(|i| format!("line {i}: \u{202E}reordered\u{1b}[31m")).collect();
        let s = summarize(&many);
        assert!(s.len() <= SUMMARY_MAX, "{}", s.len());
        assert!(!s.contains('\u{202E}') && !s.contains('\u{1b}'));
        assert!(summarize(&[]).is_empty());
    }
}
