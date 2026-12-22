//! Checksum files over 3,000 random lines: looking up a name with `checksum_hash` agrees
//! with the plain reading of its doc comment (the lowercase hash when the name is listed
//! once with a usable 64-hex hash; refused when missing, or listed twice).

use gshank_server::signed::checksum_hash;

/// One draw from a xorshift state (the same recipe as gshank-receive's t81 test).
fn draw(x: &mut u64, n: usize) -> usize {
    *x ^= *x << 13;
    *x ^= *x >> 7;
    *x ^= *x << 17;
    (*x % n as u64) as usize
}

const NAMES: &[&str] = &["app.tar", "app-2.tar.gz", "README", "other-file", "my file"];

fn hex(xs: &mut u64) -> String {
    let c: &[u8] = b"0123456789abcdef";
    (0..64).map(|_| c[draw(xs, 16)] as char).collect()
}

/// A usable hash, or a damaged one (short, upper-case, or a non-hex letter).
fn hash(xs: &mut u64) -> String {
    let mut h = hex(xs);
    match draw(xs, 4) {
        0 => {}
        1 => h.truncate(1 + draw(xs, 63)),
        2 => {
            for i in 0..h.len() {
                h.replace_range(i..i + 1, &h[i..i + 1].to_ascii_uppercase());
            }
        }
        _ => h.replace_range(32..33, "g"),
    }
    h
}

fn line(xs: &mut u64, kind: usize, name: &str) -> String {
    let h = hash(xs);
    let sep = if draw(xs, 3) == 0 { "  " } else { " " };
    match kind {
        0 => format!("{h}{sep}{name}"),
        1 => format!("{h}{sep}*{name}"),
        2 => format!("# a comment about {name}"),
        3 => String::new(),
        4 => format!("{h}{sep}{name} extra field"),
        _ => format!("{h}{sep}"),
    }
}

/// The doc comment, read plainly: skip empty and comment lines; the line's name is its
/// second space-separated token (a leading `*` stripped); the hash is usable only when it is
/// 64 hex characters; the name listed once gives the lowercase hash, missing or listed
/// twice is refused.
fn ref_hash(text: &str, name: &str) -> Option<Option<String>> {
    let mut found: Option<String> = None;
    let mut twice = false;
    for t in text.lines().map(str::trim) {
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let mut it = t.split_whitespace();
        let (Some(hex), Some(entry)) = (it.next(), it.next()) else {
            continue;
        };
        let entry = entry.strip_prefix('*').unwrap_or(entry);
        if entry != name || hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        if found.is_some() {
            twice = true;
        }
        found.get_or_insert_with(|| hex.to_ascii_lowercase());
    }
    if twice { None } else { Some(found) }
}

#[test]
fn lookups_agree_with_the_doc_comment_over_random_files() {
    let mut xs: u64 = 0x27d4eb2f165667c5;
    for i in 0..3000u64 {
        let nlines = draw(&mut xs, 13);
        let wanted = NAMES[draw(&mut xs, NAMES.len())];
        // The wanted name, listed 0, 1 or 2 times with usable hashes.
        let usable = draw(&mut xs, 3);
        let mut body = String::new();
        let mut usable_count = 0;
        for _ in 0..nlines {
            let name = if draw(&mut xs, 2) == 0 { wanted } else { NAMES[draw(&mut xs, NAMES.len())] };
            let kind = draw(&mut xs, 6);
            let l = if name == wanted && usable_count < usable && (kind == 0 || kind == 1) {
                usable_count += 1;
                line(&mut xs, kind, name) // a usable line for the wanted name
            } else {
                line(&mut xs, kind, name)
            };
            body.push_str(&l);
            body.push('\n');
        }
        // Force the wanted count when the random mix fell short.
        while usable_count < usable {
            body.push_str(&line(&mut xs, 0, wanted));
            body.push('\n');
            usable_count += 1;
        }
        // A name with a space is two tokens, so it never matches.
        let got = checksum_hash(&body, wanted);
        let want = ref_hash(&body, wanted);
        assert_eq!(got.is_ok(), want.as_ref().is_some_and(|w| w.is_some()), "file {i}: wanted {wanted:?}\n{body}");
        if let (Ok(g), Some(Some(w))) = (&got, want.as_ref()) {
            assert_eq!(g, w, "file {i}: wanted {wanted:?}\n{body}");
        }
    }
}
