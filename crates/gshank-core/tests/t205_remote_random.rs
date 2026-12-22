//! Over 10,000 random URL-ish strings: the remote helpers never panic,
//! `strip_credentials` is idempotent and its output has no credential, and a plain remote
//! never carries one. Over 2,000 random owner/repo names and tokens: a token in an https
//! URL never survives the strip, and the three github.com spellings give one display key.

use gshank_core::remote::{display_key, has_credentials, is_plain_remote, strip_credentials};

/// One draw from a xorshift state (the same recipe as gshank-receive's t81 test).
fn draw(x: &mut u64, n: usize) -> usize {
    *x ^= *x << 13;
    *x ^= *x >> 7;
    *x ^= *x << 17;
    (*x % n as u64) as usize
}

const PIECES: &[&str] = &["https://", "http://", "ssh://", "git@", "file://", "user", ":", "@", "/", "?", "#", ".git", "github.com", "[::1]", "é"];

fn piece(xs: &mut u64) -> String {
    let n = draw(xs, PIECES.len() + 3);
    if n < PIECES.len() {
        return PIECES[n].to_string();
    }
    let c = match draw(xs, 3) {
        0 => b'a' + draw(xs, 26) as u8,
        1 => b'A' + draw(xs, 26) as u8,
        _ => b'0' + draw(xs, 10) as u8,
    };
    (c as char).to_string()
}

#[test]
fn random_url_spellings_are_idempotent_and_credential_free() {
    let mut xs: u64 = 0x9e3779b97f4a7c15;
    for _ in 0..10_000 {
        let s: String = (0..1 + draw(&mut xs, 8)).map(|_| piece(&mut xs)).collect();
        let stripped = strip_credentials(&s);
        assert_eq!(strip_credentials(&stripped), stripped, "not idempotent: {s:?}");
        assert!(!has_credentials(&stripped), "a strip left a credential: {s:?} gave {stripped:?}");
        if is_plain_remote(&s) {
            assert!(!has_credentials(&s), "a plain remote carries a credential: {s:?}");
        }
        let _ = display_key(&s); // no panic
    }
}

/// Repository-name characters: letters, digits and `-._~:` (no `@` or a leading `/`: those
/// are not repository names, and the ssh:// spelling would misread them anyway).
const NAME: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~:";

/// The token pool: letters, digits and `-._~:/@`.
const TOK: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~:/@";

fn tok(xs: &mut u64) -> String {
    (0..1 + draw(xs, 12)).map(|_| TOK[draw(xs, TOK.len())] as char).collect()
}

fn name(xs: &mut u64) -> String {
    (0..1 + draw(xs, 12)).map(|_| NAME[draw(xs, NAME.len())] as char).collect()
}

#[test]
fn a_token_in_an_https_url_never_survives_and_the_spellings_share_a_key() {
    let mut xs: u64 = 0x2f6e2b1c07502f6e;
    let mut tested = 0usize;
    while tested < 2000 {
        let (o, r, tok) = (name(&mut xs), name(&mut xs), tok(&mut xs));
        // A repo whose name ends ".git" would make the three prescribed spellings
        // disagree in path_of itself (the scp form appends a second ".git").
        if r.ends_with(".git") {
            continue;
        }
        // Both https forms strip to this exact text; if it happens to contain the token
        // text, the "never contains" check can't say anything, so draw again.
        let stripped = format!("https://github.com/{o}/{r}.git");
        if stripped.contains(&tok) {
            continue;
        }
        for url in [format!("https://{tok}@github.com/{o}/{r}.git"), format!("https://user:{tok}@github.com/{o}/{r}.git")] {
            let stripped = strip_credentials(&url);
            assert!(!stripped.contains(&tok), "the token survived: {url:?} → {stripped:?}");
            assert!(!is_plain_remote(&url), "a credential-bearing URL is plain: {url:?}");
        }
        let (ou, ru) = (o.to_uppercase(), r.to_uppercase());
        let k1 = display_key(&format!("git@github.com:{ou}/{ru}.git"));
        let k2 = display_key(&format!("ssh://git@github.com/{ou}/{ru}"));
        let k3 = display_key(&format!("https://github.com/{o}/{r}/"));
        assert_eq!(k1, k2, "the scp and ssh spellings differ: {ou}/{ru}");
        assert_eq!(k2, k3, "the ssh and https spellings differ: {ou}/{ru}");
        tested += 1;
    }
}
