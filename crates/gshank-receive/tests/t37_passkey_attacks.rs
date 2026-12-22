//! Attack tests for the target-side passkey check, `passkey::verify` (task t37).
//!
//! On a gated target a deploy runs only if the approver's passkey signed the exact statement.
//! Every test here builds a hostile approval with a real software P-256 key and asks
//! whether `verify` lets it through. If one does, a compromised build host (or any other
//! attacker who can talk to the target) could deploy without the operator.
//!
//! The key encoding, DER and JSON cases below are new; the coarse statement/type/origin/
//! flag/cross-origin attacks are already covered by the unit tests in the gshank-passkey crate.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use gshank_receive::passkey::{Assertion, challenge_for, parse_pinned_key, verify};
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey};
use p256::elliptic_curve::PrimeField;
use sha2::{Digest, Sha256};

const ORIGIN: &str = "https://greenshank.example.com";
const RP: &str = "greenshank.example.com";
/// P-256 curve order n.
const N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25,
    0x51,
];

/// The statement an approval must bind, and a copy with exactly one byte changed.
const ST_A: &str = "greenshank-unlock/1\ntarget_seq=19\nenv=web1\nhost=web1\nlock_seq=18\nnot_before=2026-11-10T08:00:00Z\nnot_after=2026-11-10T08:30:00Z\nnonce=0123456789abcdef0123456789abcdef\n";
const ST_B: &str = "greenshank-unlock/1\ntarget_seq=19\nenv=web1\nhost=web1\nlock_seq=18\nnot_before=2026-11-10T08:00:00Z\nnot_after=2026-11-10T08:30:00Z\nnonce=0123456789abcdef0123456789abcde0\n";

fn key(seed: u8) -> SigningKey {
    SigningKey::from_slice(&[seed; 32]).unwrap()
}

fn pin65(k: &SigningKey) -> String {
    let pt = k.verifying_key().to_sec1_point(false);
    format!("es256:{}", URL_SAFE_NO_PAD.encode(pt.as_bytes()))
}

fn pin_spki(k: &SigningKey) -> String {
    const SPKI_PREFIX: [u8; 26] =
        [0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00];
    let pt = k.verifying_key().to_sec1_point(false);
    let spki: Vec<u8> = SPKI_PREFIX.iter().chain(pt.as_bytes()).copied().collect();
    format!("es256:{}", URL_SAFE_NO_PAD.encode(spki))
}

fn client_for(statement: &str) -> String {
    format!(r#"{{"type":"webauthn.get","challenge":"{}","origin":"{}"}}"#, challenge_for(statement), ORIGIN)
}

/// Sign `client` over `auth` and wrap the three base64url parts.
fn approval_with_auth(k: &SigningKey, client: &str, auth: &[u8]) -> Assertion {
    let mut signed = auth.to_vec();
    signed.extend_from_slice(&Sha256::digest(client.as_bytes()));
    let sig: Signature = k.sign(&signed);
    Assertion {
        authenticator_data: URL_SAFE_NO_PAD.encode(auth),
        client_data_json: URL_SAFE_NO_PAD.encode(client.as_bytes()),
        signature: URL_SAFE_NO_PAD.encode(sig.to_der().as_bytes()),
    }
}

/// A correct approval of `statement` for `ORIGIN`.
fn approval(k: &SigningKey, statement: &str) -> Assertion {
    let mut auth = Sha256::digest(RP.as_bytes()).to_vec();
    auth.push(0x05); // user present + user verified
    auth.extend_from_slice(&[0, 0, 0, 0]);
    approval_with_auth(k, &client_for(statement), &auth)
}

// ---- the signature must bind every byte ------------------------------------

#[test]
fn unsigned_extension_data_in_authenticator_data_is_rejected() {
    // If accepted, the build host could append or alter authenticator extension data (which no
    // field check inspects) after the passkey signed, and the deploy would still run.
    let k = key(7);
    let mut auth = Sha256::digest(RP.as_bytes()).to_vec();
    auth.push(0x05);
    auth.extend_from_slice(&[0, 0, 0, 0]);
    auth.extend_from_slice(&[0x01, 0x00, 0x00, 0x00, 0x10]); // AAGUID extension, 16 bytes...
    auth.extend_from_slice(&[0u8; 16]);
    let mut a = approval_with_auth(&k, &client_for(ST_A), &auth);
    assert!(verify(ST_A, &a, ORIGIN, &[pin65(&k)]).is_ok(), "signed extension data must verify");
    auth.pop();
    auth.push(0xde); // change one extension byte after signing
    a.authenticator_data = URL_SAFE_NO_PAD.encode(&auth);
    let e = verify(ST_A, &a, ORIGIN, &[pin65(&k)]).expect_err("post-signing extension edit");
    assert!(e.0.contains("does not match"), "{e}");
}

#[test]
fn client_data_whitespace_change_after_signing_is_rejected() {
    // If accepted, the build host could alter what the client data JSON says (whitespace included)
    // after signing, and only the checked fields would need to survive.
    let k = key(7);
    let mut a = approval(&k, ST_A);
    let mut client = URL_SAFE_NO_PAD.decode(&a.client_data_json).unwrap();
    client.insert(1, b' '); // a space the passkey never saw signed
    a.client_data_json = URL_SAFE_NO_PAD.encode(&client);
    let e = verify(ST_A, &a, ORIGIN, &[pin65(&k)]).expect_err("whitespace edit after signing");
    assert!(e.0.contains("does not match"), "{e}");
}

#[test]
fn ignored_client_data_field_rewrite_after_signing_is_rejected() {
    // Extra client data fields are documented as ignored; if the signature did not cover
    // them, the build host could rewrite them silently and the deploy would still run.
    let k = key(7);
    let base = client_for(ST_A);
    let client = format!(r#"{},"ignored":"AAAA"}}"#, &base[..base.len() - 1]);
    let mut a = approval_with_auth(&k, &client, &{
        let mut auth = Sha256::digest(RP.as_bytes()).to_vec();
        auth.push(0x05);
        auth.extend_from_slice(&[0, 0, 0, 0]);
        auth
    });
    assert!(verify(ST_A, &a, ORIGIN, &[pin65(&k)]).is_ok(), "extra signed field must verify");
    let mut client = URL_SAFE_NO_PAD.decode(&a.client_data_json).unwrap();
    let len = client.len();
    client[len - 6..len - 2].copy_from_slice(b"BBBB");
    a.client_data_json = URL_SAFE_NO_PAD.encode(&client);
    let e = verify(ST_A, &a, ORIGIN, &[pin65(&k)]).expect_err("ignored field rewritten");
    assert!(e.0.contains("does not match"), "{e}");
}

// ---- statement binding ------------------------------------------------------

#[test]
fn approval_replayed_for_a_one_byte_different_statement_is_refused() {
    // If accepted, one tap by the operator could authorize a second statement (different nonce,
    // not_after, target_seq...) that the build host feeds the target.
    let k = key(7);
    let a = approval(&k, ST_A);
    assert_ne!(ST_A, ST_B);
    assert_eq!(ST_A.len(), ST_B.len());
    assert_eq!(ST_A.bytes().zip(ST_B.bytes()).filter(|(x, y)| x != y).count(), 1);
    verify(ST_B, &a, ORIGIN, &[pin65(&k)]).expect_err("replay for a different statement");
}

// ---- pinned key encoding ----------------------------------------------------

#[test]
fn compressed_point_pinned_key_is_refused() {
    // The pinned form is documented as the 65-byte uncompressed point; a lenient parser
    // could accept a form that the web page and target fingerprint differently by eye.
    let k = key(7);
    let pt = k.verifying_key().to_sec1_point(true); // 33-byte compressed
    assert_eq!(pt.as_bytes().len(), 33);
    let pin = format!("es256:{}", URL_SAFE_NO_PAD.encode(pt.as_bytes()));
    parse_pinned_key(&pin).expect_err("compressed point must not parse");
    let a = approval(&k, ST_A);
    verify(ST_A, &a, ORIGIN, &[pin]).expect_err("compressed point must not verify");
}

#[test]
fn padded_base64_pinned_key_is_refused() {
    // Accepting padding would mean the pinned text is not the exact documented
    // `es256:<base64url-no-pad>` string the fingerprint is computed over.
    let k = key(7);
    let pt = k.verifying_key().to_sec1_point(false);
    let pin = format!("es256:{}", URL_SAFE_NO_PAD.encode(pt.as_bytes()));
    let padded = format!("es256:{}==", &pin["es256:".len()..]);
    parse_pinned_key(&padded).expect_err("padded base64 must not parse");
}

#[test]
fn uppercase_base64_pinned_key_is_refused() {
    // Case-insensitive decoding would silently accept a different spelling of the pinned
    // key, defeating the by-eye fingerprint comparison.
    let k = key(7);
    let pin = pin65(&k);
    let upper = format!("es256:{}", pin["es256:".len()..].to_uppercase());
    assert_ne!(upper, pin, "sanity: the case must actually change");
    parse_pinned_key(&upper).expect_err("uppercase base64 must not parse");
}

#[test]
fn uppercase_es256_prefix_is_refused() {
    // A case-insensitive prefix check would accept a key text the fingerprint does not
    // match, so the web page and target could disagree about which key is pinned.
    let k = key(7);
    let pin = pin65(&k);
    let upper = format!("ES256:{}", &pin["es256:".len()..]);
    parse_pinned_key(&upper).expect_err("ES256: prefix must not parse");
}

#[test]
fn spki_form_of_pinned_key_still_verifies() {
    // The 91-byte SPKI form is documented as accepted (it is what the browser hands the
    // registration page); rejecting it would lock the operator out with their real passkey.
    let k = key(7);
    assert_ne!(pin65(&k), pin_spki(&k));
    let a = approval(&k, ST_A);
    assert!(verify(ST_A, &a, ORIGIN, &[pin_spki(&k)]).is_ok(), "SPKI form must verify");
}

// ---- signature DER ----------------------------------------------------------

/// Build `SEQUENCE { INTEGER r, INTEGER s }` with the given raw integer bytes.
fn der_sig(r: &[u8], s: &[u8]) -> Vec<u8> {
    let mut inner = Vec::new();
    for c in [r, s] {
        inner.push(0x02);
        inner.push(c.len() as u8);
        inner.extend_from_slice(c);
    }
    let mut out = vec![0x30, inner.len() as u8];
    out.extend_from_slice(&inner);
    out
}

/// DER-encode a 32-byte value with a 0x00 pad if the top bit is set (positive integer).
fn canon(v: &[u8; 32]) -> Vec<u8> {
    let mut v = v.to_vec();
    if v[0] & 0x80 != 0 {
        v.insert(0, 0x00);
    }
    v
}

fn try_sig(k: &SigningKey, der: &[u8]) {
    let mut a = approval(k, ST_A);
    a.signature = URL_SAFE_NO_PAD.encode(der);
    verify(ST_A, &a, ORIGIN, &[pin65(k)]).expect_err("malformed DER must not verify");
}

#[test]
fn der_signature_with_trailing_byte_is_refused() {
    // A parser that ignores trailing bytes could be paired with one elsewhere that does
    // not, so the "same" signature would mean different things on the two ends.
    let k = key(7);
    let a = approval(&k, ST_A);
    let mut der = URL_SAFE_NO_PAD.decode(&a.signature).unwrap();
    der.push(0x00);
    try_sig(&k, &der);
}

#[test]
fn der_signature_with_wrong_sequence_length_is_refused() {
    // A parser that trusts the length byte over the actual buffer could be fed a
    // signature whose claimed contents do not match what the other end sees.
    let k = key(7);
    let der = der_sig(&[0x12, 0x34], &[0x56]);
    let mut bad = der;
    bad[1] += 4; // claim four more bytes of sequence content than exist
    try_sig(&k, &bad);
}

#[test]
fn der_signature_with_zero_r_is_refused() {
    // r = 0 is not an ECDSA signature; if accepted, a degenerate signature could be
    // crafted against the public key without knowing anything the approver signed.
    let k = key(7);
    try_sig(&k, &der_sig(&[0x00], &[0x01]));
}

#[test]
fn der_signature_with_zero_s_is_refused() {
    // s = 0 likewise: verify of s^-1 mod n is undefined, so any acceptance means the
    // range checks on s are missing.
    let k = key(7);
    try_sig(&k, &der_sig(&[0x01], &[0x00]));
}

#[test]
fn der_signature_with_r_equal_to_curve_order_is_refused() {
    // r = n is out of range; accepting it means scalars are not reduced/checked and the
    // verify arithmetic could be driven into a degenerate path.
    let k = key(7);
    try_sig(&k, &der_sig(&canon(&N), &[0x01]));
}

#[test]
fn der_signature_with_s_equal_to_curve_order_is_refused() {
    // s = n is out of range for the same reason as above.
    let k = key(7);
    try_sig(&k, &der_sig(&[0x01], &canon(&N)));
}

#[test]
fn der_signature_with_negative_r_is_refused() {
    // A DER integer with the sign bit set and no 0x00 pad is negative; an unsigned
    // decoder that accepted it would interpret r differently from the signer.
    let k = key(7);
    try_sig(&k, &der_sig(&[0x80, 0x01], &[0x01]));
}

#[test]
fn high_s_signature_is_rejected() {
    // WebAuthn signatures are low-S. The code does not claim a low-S check itself, but if
    // the library also accepted high-S, a valid approval and its flipped twin would both
    // pass; the library does reject it, and this pins that down.
    let k = key(7);
    let msg = [42u8; 64];
    let sig: Signature = k.sign(&msg);
    let s_low = *sig.s();
    let hi = Signature::from_scalars(s_low.to_repr(), (-s_low).to_repr()).unwrap();
    assert_ne!(hi.s().to_repr(), s_low.to_repr(), "sanity: the flipped s must differ");
    assert!(k.verifying_key().verify(&msg, &sig).is_ok(), "sanity: the low-S twin verifies");
    k.verifying_key().verify(&msg, &hi).expect_err("high-S must not verify");
    // And through the target's own path: the flipped twin of a real approval.
    let mut a = approval(&k, ST_A);
    let real = Signature::from_der(&URL_SAFE_NO_PAD.decode(&a.signature).unwrap()).unwrap();
    let rs = *real.s();
    let flipped = Signature::from_scalars(rs.to_repr(), (-rs).to_repr()).unwrap();
    a.signature = URL_SAFE_NO_PAD.encode(flipped.to_der().as_bytes());
    verify(ST_A, &a, ORIGIN, &[pin65(&k)]).expect_err("high-S through verify()");
}

// ---- authenticatorData ------------------------------------------------------

#[test]
fn authenticator_data_under_37_bytes_is_refused() {
    // If accepted, an authenticatorData missing flags or the whole counter could still
    // "verify", dropping the user-present/user-verified guarantees.
    let k = key(7);
    let client = client_for(ST_A);
    let rp = Sha256::digest(RP.as_bytes());
    let short32: Vec<u8> = rp[..32].to_vec(); // no flags at all
    assert!(verify(ST_A, &approval_with_auth(&k, &client, &short32), ORIGIN, &[pin65(&k)]).is_err());
    let short36: Vec<u8> = [&rp[..32], &[0x05], &[0, 0, 0]].concat(); // flags, 3-byte counter
    let e = verify(ST_A, &approval_with_auth(&k, &client, &short36), ORIGIN, &[pin65(&k)]).expect_err("36-byte auth data");
    assert!(e.0.contains("too short"), "{e}");
}

// ---- clientDataJSON ---------------------------------------------------------

#[test]
fn challenge_in_standard_base64_with_padding_is_refused() {
    // If accepted, a client that reports the challenge in padded standard base64 would
    // match, so the documented exact encoding no longer binds what was actually signed.
    let k = key(7);
    let hash = Sha256::digest(ST_A.as_bytes());
    let std_enc = STANDARD.encode(hash);
    assert_ne!(std_enc, challenge_for(ST_A), "sanity: the encoding must actually differ");
    let client = format!(r#"{{"type":"webauthn.get","challenge":"{std_enc}","origin":"{ORIGIN}"}}"#);
    let mut auth = Sha256::digest(RP.as_bytes()).to_vec();
    auth.push(0x05);
    auth.extend_from_slice(&[0, 0, 0, 0]);
    let a = approval_with_auth(&k, &client, &auth);
    verify(ST_A, &a, ORIGIN, &[pin65(&k)]).expect_err("padded standard-base64 challenge");
}

#[test]
fn challenge_in_standard_base64_with_plus_and_slash_is_refused() {
    // Same attack through the +/ vs -_ difference rather than padding: a url-safe
    // comparison must not be satisfied by a standard encoding of the same hash.
    let k = key(7);
    let probe = (0u32..)
        .find(|i| {
            let s = format!("padding-free probe {i}");
            let enc = STANDARD.encode(Sha256::digest(s.as_bytes()));
            enc.contains('+') || enc.contains('/')
        })
        .expect("some hash must use + or / in standard base64");
    let s = format!("padding-free probe {probe}");
    let std_enc = STANDARD.encode(Sha256::digest(s.as_bytes()));
    assert_ne!(std_enc.replace('+', "-").replace('/', "_"), std_enc, "sanity: the characters must actually differ");
    let client = format!(r#"{{"type":"webauthn.get","challenge":"{std_enc}","origin":"{ORIGIN}"}}"#);
    let mut auth = Sha256::digest(RP.as_bytes()).to_vec();
    auth.push(0x05);
    auth.extend_from_slice(&[0, 0, 0, 0]);
    let a = approval_with_auth(&k, &client, &auth);
    verify(s.as_str(), &a, ORIGIN, &[pin65(&k)]).expect_err("standard +/- challenge");
}

#[test]
fn duplicate_json_keys_in_client_data_are_refused() {
    // If the parser kept one occurrence (first or last), an attacker could order the
    // copies so the check acts on the wrong origin; the duplicate must be rejected.
    let k = key(7);
    let good_origin_last = format!(r#"{{"type":"webauthn.get","challenge":"{}","origin":"https://evil.example","origin":"{ORIGIN}"}}"#, challenge_for(ST_A));
    let evil_origin_last = format!(r#"{{"type":"webauthn.get","challenge":"{}","origin":"{ORIGIN}","origin":"https://evil.example"}}"#, challenge_for(ST_A));
    let mut auth = Sha256::digest(RP.as_bytes()).to_vec();
    auth.push(0x05);
    auth.extend_from_slice(&[0, 0, 0, 0]);
    for client in [good_origin_last, evil_origin_last] {
        let a = approval_with_auth(&k, &client, &auth);
        let e = verify(ST_A, &a, ORIGIN, &[pin65(&k)]).expect_err("duplicate origin key");
        assert!(e.0.contains("duplicate field"), "{e}");
    }
}

#[test]
fn utf8_bom_before_client_data_is_refused() {
    // If accepted, an invisible BOM could make the same visible text parse here but not
    // in the tool the operator uses to inspect the approval, hiding a mismatch.
    let k = key(7);
    let client = format!("\u{feff}{}", client_for(ST_A));
    let mut auth = Sha256::digest(RP.as_bytes()).to_vec();
    auth.push(0x05);
    auth.extend_from_slice(&[0, 0, 0, 0]);
    let a = approval_with_auth(&k, &client, &auth);
    let e = verify(ST_A, &a, ORIGIN, &[pin65(&k)]).expect_err("BOM-prefixed client data");
    assert!(e.0.contains("not valid"), "{e}");
}

#[test]
fn signed_client_data_with_extra_whitespace_is_accepted() {
    // Companion to the whitespace attack above: the signature binds the exact bytes, so a
    // browser that emitted pretty-printed JSON must still verify (no false rejection),
    // while any whitespace added after signing is caught (see the other test).
    let k = key(7);
    let client = format!(
        r#"{{
  "type" : "webauthn.get",
  "challenge" : "{}",
  "origin" : "{ORIGIN}"
}}"#,
        challenge_for(ST_A)
    );
    let mut auth = Sha256::digest(RP.as_bytes()).to_vec();
    auth.push(0x05);
    auth.extend_from_slice(&[0, 0, 0, 0]);
    let a = approval_with_auth(&k, &client, &auth);
    assert!(verify(ST_A, &a, ORIGIN, &[pin65(&k)]).is_ok(), "signed whitespace must verify");
}
