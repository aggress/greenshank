//! t122: the t35 attacks, applied to *every* line of a valid deploy statement.
//! t35 shows each attack on one representative line; these pin that no line is special.
//! A failing test is a real bug: keep it, don't weaken it.

use gshank_statement::Statement;

const COMMIT: &str = "a91e3c24e3257fb6677e111ac1c179b028581415";
const HASH: &str = "blake3:9f2c41d70b88e81abcf815325242c586636d56a7d60a45e2490f2ce83279a3de";
const NONCE: &str = "33e80f836e5904ba28c5676d6f48d894";

fn deploy() -> String {
    format!(
        "greenshank-deploy/1\ntarget_seq=17\ndeployment=1042\nproject=shop\nenv=web1\nhost=web1\napp=shop\nrelease=v39\ncommit={COMMIT}\nartifact={HASH}\nfrom=none\nnot_before=2026-11-12T10:02:00Z\nnot_after=2026-11-12T11:02:00Z\nlock_override=none\nnonce={NONCE}\n"
    )
}

fn reject(text: &str, what: &str) {
    if let Ok(e) = Statement::parse(text) {
        panic!("accepted where it should have refused ({what}):\n{text}\ngot: {e:?}");
    }
}

/// The Cyrillic look-alikes of the ASCII letters every key contains.
fn lookalike(c: char) -> Option<char> {
    Some(match c {
        'a' => '\u{0430}',
        'c' => '\u{0441}',
        'e' => '\u{0435}',
        'o' => '\u{043E}',
        'p' => '\u{0440}',
        _ => return None,
    })
}

#[test]
fn moving_each_line_to_the_end_is_refused() {
    // Attacker gain: a line shifted past its neighbours (e.g. the nonce last-but-one,
    // after a line a position-reading parser skips) that a reader still maps to the same
    // fields. t35 swaps adjacent pairs; this moves one line to the very end.
    let base = deploy();
    assert!(Statement::parse(&base).is_ok());
    let lines: Vec<String> = base.lines().skip(1).map(|l| l.to_string()).collect();
    for i in 0..lines.len() - 1 {
        let mut moved = lines.clone();
        let v = moved.remove(i);
        moved.push(v);
        let mut text = String::from("greenshank-deploy/1\n");
        for l in &moved {
            text.push_str(l);
            text.push('\n');
        }
        reject(&text, &format!("line {i} ({}…) moved to the end", &lines[i][..8.min(lines[i].len())]));
    }
}

#[test]
fn a_trailing_space_on_each_line_is_refused() {
    // Attacker gain: a UI that trims before signing, so the approver's text differs from the
    // parsed bytes on whatever line carries the space.
    let base = deploy();
    for line in base.lines().skip(1) {
        reject(&base.replace(&format!("{line}\n"), &format!("{line} \n")), &format!("trailing space after {line}"));
    }
}

#[test]
fn a_crlf_ending_on_each_line_is_refused() {
    // Attacker gain: exactly one Windows line ending, rendered invisibly in the signing
    // UI, on whichever line the signer's tool wrote.
    let base = deploy();
    for line in base.lines().skip(1) {
        reject(&base.replace(&format!("{line}\n"), &format!("{line}\r\n")), &format!("CRLF on {line}"));
    }
}

#[test]
fn a_lookalike_in_each_line_key_is_refused() {
    // Attacker gain: a Cyrillic letter in the *key* of whatever line (e.g. "еnv") that a
    // human reads as the real field name, so a value lands on a field it was never
    // checked against. t35 did one key; this does every line.
    let base = deploy();
    for line in base.lines().skip(1) {
        let (key, value) = line.split_once('=').unwrap();
        let (pos, la) = key.char_indices().find_map(|(i, c)| lookalike(c).map(|l| (i, l))).expect("every key has a look-alike letter");
        let mut forged = String::new();
        forged.push_str(&key[..pos]);
        forged.push(la);
        forged.push_str(&key[pos + 1..]);
        forged.push('=');
        forged.push_str(value);
        reject(&base.replace(line, &forged), &format!("look-alike in key of {line}"));
    }
}
