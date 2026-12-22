//! Greenshank's passkey check, shared by the receiver and other projects:
//! its only dependencies are p256, sha2, base64, serde and serde_json.
//!
//! The target-side passkey check (design §3.3, "Passkey checks"), done with small, well-known
//! crates (P-256, SHA-256, JSON, base64) rather than a WebAuthn library.
//!
//! An approval is the browser's standard WebAuthn assertion over a challenge that is the
//! SHA-256 of the exact statement text. The target checks, against its own settings:
//! - the ES256 signature verifies, for one of the env's pinned keys, over
//!   `authenticatorData || SHA-256(clientDataJSON)`;
//! - clientDataJSON has `type` exactly `webauthn.get`, the right `challenge`, the pinned
//!   `origin`, is not cross-origin and has no `topOrigin` (other fields are ignored);
//! - authenticatorData's site hash is SHA-256 of the origin's host, with "user present"
//!   and "user verified" set. The signature counter is ignored (synced passkeys send 0).

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use serde::Deserialize;
use sha2::{Digest, Sha256};

/// Why an approval was refused, in plain words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused(pub String);

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Refused {}

fn refuse<T>(msg: impl Into<String>) -> Result<T, Refused> {
    Err(Refused(msg.into()))
}

const FLAG_USER_PRESENT: u8 = 0x01;
const FLAG_USER_VERIFIED: u8 = 0x04;
/// Generous caps: real assertions are a few hundred bytes.
const MAX_CLIENT_DATA: usize = 4096;
const MAX_AUTH_DATA: usize = 1024;

/// What the browser returned for one approval, as sent to the target (base64url, no padding).
#[derive(Debug, Clone, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Assertion {
    pub authenticator_data: String,
    pub client_data_json: String,
    pub signature: String,
}

/// The fixed 26-byte front of a P-256 public key in the standard wrapped form (SPKI DER)
/// that browsers' `getPublicKey()` returns; the 65-byte point follows it.
pub const SPKI_P256_PREFIX: [u8; 26] =
    [0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00];

/// A pinned key from envs.toml: `es256:<base64url>` of either the 65-byte uncompressed
/// P-256 point or the 91-byte SPKI form a browser hands the registration page.
pub fn parse_pinned_key(s: &str) -> Result<VerifyingKey, Refused> {
    let b64 = s.strip_prefix("es256:").ok_or_else(|| Refused(format!("pinned key {s:?} does not start with es256:")))?;
    let mut bytes = URL_SAFE_NO_PAD.decode(b64).map_err(|_| Refused("pinned key is not base64url".into()))?;
    if bytes.len() == 91 && bytes[..26] == SPKI_P256_PREFIX {
        bytes.drain(..26);
    }
    if bytes.len() != 65 || bytes[0] != 0x04 {
        return refuse("pinned key must be an uncompressed P-256 point (65 bytes)");
    }
    VerifyingKey::from_sec1_bytes(&bytes).map_err(|_| Refused("pinned key is not a valid P-256 point".into()))
}

/// A short fingerprint of a pinned key, the same on the web page and on each target, so the
/// two can be compared by eye: the first 6 bytes of SHA-256 of the `es256:...` text.
pub fn fingerprint(pinned: &str) -> String {
    let h = Sha256::digest(pinned.as_bytes());
    h[..6].iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().chunks(2).map(|c| c.concat()).collect::<Vec<_>>().join("-")
}

/// The site name passkeys are bound to: the host of an `https://host` origin.
pub fn rp_id(origin: &str) -> Result<&str, Refused> {
    let host = origin.strip_prefix("https://").ok_or_else(|| Refused(format!("origin {origin:?} is not https")))?;
    let ok = !host.is_empty() && host.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.');
    if !ok {
        return refuse(format!("origin {origin:?} must be https:// and a lowercase host name, with no port or path"));
    }
    Ok(host)
}

/// The challenge a browser is asked to sign for `statement`, as clientDataJSON spells it.
pub fn challenge_for(statement: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(statement.as_bytes()))
}

#[derive(Deserialize)]
struct ClientData {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
    #[serde(rename = "crossOrigin", default)]
    cross_origin: Option<bool>,
    #[serde(rename = "topOrigin", default)]
    top_origin: Option<serde_json::Value>,
}

/// Check that `a` is a passkey approval of exactly `statement`, made on `origin`, with one
/// of `pinned_keys`.
pub fn verify(statement: &str, a: &Assertion, origin: &str, pinned_keys: &[String]) -> Result<(), Refused> {
    let rp = rp_id(origin)?;
    let decode = |what: &str, s: &str, max: usize| -> Result<Vec<u8>, Refused> {
        if s.len() > max * 4 / 3 + 4 {
            return refuse(format!("{what} is too long"));
        }
        URL_SAFE_NO_PAD.decode(s).map_err(|_| Refused(format!("{what} is not base64url")))
    };
    let auth = decode("authenticator data", &a.authenticator_data, MAX_AUTH_DATA)?;
    let client = decode("client data", &a.client_data_json, MAX_CLIENT_DATA)?;
    let sig_der = decode("signature", &a.signature, 128)?;

    // Client data: what the browser says it was asked to sign, and where.
    let cd: ClientData = serde_json::from_slice(&client).map_err(|e| Refused(format!("client data is not valid: {e}")))?;
    if cd.kind != "webauthn.get" {
        return refuse(format!("client data type is {:?}, not webauthn.get", cd.kind));
    }
    if cd.challenge != challenge_for(statement) {
        return refuse("the passkey signed a different statement");
    }
    if cd.origin != origin {
        return refuse(format!("the approval came from {:?}, not {origin:?}", cd.origin));
    }
    if cd.cross_origin == Some(true) || cd.top_origin.is_some() {
        return refuse("the approval was made inside another site's frame");
    }

    // Authenticator data: site hash (32), flags (1), counter (4), then optional extras.
    if auth.len() < 37 {
        return refuse("authenticator data is too short");
    }
    if auth[..32] != Sha256::digest(rp.as_bytes())[..] {
        return refuse("the passkey belongs to a different site");
    }
    let flags = auth[32];
    if flags & FLAG_USER_PRESENT == 0 || flags & FLAG_USER_VERIFIED == 0 {
        return refuse("the passkey did not confirm the approver was present and verified");
    }

    // Signature: ES256 (DER), over authenticatorData || SHA-256(clientDataJSON).
    let sig = Signature::from_der(&sig_der).map_err(|_| Refused("signature is not ES256 DER".into()))?;
    let mut signed = auth.clone();
    signed.extend_from_slice(&Sha256::digest(&client));
    if pinned_keys.is_empty() {
        return refuse("no passkeys are pinned for this env");
    }
    for k in pinned_keys {
        if parse_pinned_key(k)?.verify(&signed, &sig).is_ok() {
            return Ok(());
        }
    }
    refuse("the signature does not match any pinned passkey")
}

/// Keys and assertions for tests, in this crate and in crates that use it
/// (feature `testkit`).
#[cfg(any(test, feature = "testkit"))]
pub mod testkit {
    use super::*;
    use p256::ecdsa::SigningKey;
    use p256::ecdsa::signature::Signer;

    pub const ORIGIN: &str = "https://greenshank.example.com";

    pub fn key(seed: u8) -> SigningKey {
        SigningKey::from_slice(&[seed; 32]).unwrap()
    }

    pub fn pinned(k: &SigningKey) -> String {
        let pt = k.verifying_key().to_sec1_point(false);
        format!("es256:{}", URL_SAFE_NO_PAD.encode(pt.as_bytes()))
    }

    /// What a browser and authenticator would produce, with knobs to break each part.
    pub struct Knobs {
        pub kind: &'static str,
        pub origin: &'static str,
        pub rp: &'static str,
        pub flags: u8,
        pub extra_client: &'static str,
    }

    impl Default for Knobs {
        fn default() -> Self {
            Knobs { kind: "webauthn.get", origin: ORIGIN, rp: "greenshank.example.com", flags: 0x05, extra_client: "" }
        }
    }

    pub fn assertion(k: &SigningKey, statement: &str, n: Knobs) -> Assertion {
        let client = format!(r#"{{"type":"{}","challenge":"{}","origin":"{}"{}}}"#, n.kind, challenge_for(statement), n.origin, n.extra_client);
        let mut auth = Sha256::digest(n.rp.as_bytes()).to_vec();
        auth.push(n.flags);
        auth.extend_from_slice(&[0, 0, 0, 0]);
        let mut signed = auth.clone();
        signed.extend_from_slice(&Sha256::digest(client.as_bytes()));
        let sig: Signature = k.sign(&signed);
        Assertion {
            authenticator_data: URL_SAFE_NO_PAD.encode(&auth),
            client_data_json: URL_SAFE_NO_PAD.encode(client.as_bytes()),
            signature: URL_SAFE_NO_PAD.encode(sig.to_der().as_bytes()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testkit::*;
    use super::*;
    use p256::ecdsa::signature::Signer;

    /// Change 1-4 random bytes of a base64url field and re-encode it the way the helper does.
    fn damaged_b64(x: &mut u64, field: &str) -> String {
        let mut v = URL_SAFE_NO_PAD.decode(field).unwrap();
        for _ in 0..1 + draw(x, 4) {
            let i = draw(x, v.len());
            let d = (1 + draw(x, 255)) as u8;
            v[i] ^= d;
        }
        URL_SAFE_NO_PAD.encode(&v)
    }

    /// One draw from a xorshift state (the same recipe as tests/t81).
    fn draw(x: &mut u64, n: usize) -> usize {
        *x ^= *x << 13;
        *x ^= *x >> 7;
        *x ^= *x << 17;
        (*x % n as u64) as usize
    }

    const ST: &str = "greenshank-unlock/1\ntarget_seq=19\nenv=web1\nhost=web1\nlock_seq=18\nnot_before=2026-11-10T08:00:00Z\nnot_after=2026-11-10T08:30:00Z\nnonce=0123456789abcdef0123456789abcdef\n";

    #[test]
    fn a_real_approval_verifies() {
        let k = key(7);
        let a = assertion(&k, ST, Knobs { extra_client: r#","crossOrigin":false,"other_keys_can_be_added_here":"x""#, ..Knobs::default() });
        verify(ST, &a, ORIGIN, &[pinned(&key(9)), pinned(&k)]).unwrap();
    }

    #[test]
    fn every_listed_check_bites() {
        let k = key(7);
        let keys = [pinned(&k)];
        let cases: Vec<(&str, Assertion, &str)> = vec![
            ("other statement", assertion(&k, ST, Knobs::default()), &ST[..ST.len() - 2]),
            ("registration", assertion(&k, ST, Knobs { kind: "webauthn.create", ..Knobs::default() }), ST),
            ("other origin", assertion(&k, ST, Knobs { origin: "https://evil.example", ..Knobs::default() }), ST),
            ("other site hash", assertion(&k, ST, Knobs { rp: "other.example.com", ..Knobs::default() }), ST),
            ("not present", assertion(&k, ST, Knobs { flags: 0x04, ..Knobs::default() }), ST),
            ("not verified", assertion(&k, ST, Knobs { flags: 0x01, ..Knobs::default() }), ST),
            ("cross origin", assertion(&k, ST, Knobs { extra_client: r#","crossOrigin":true"#, ..Knobs::default() }), ST),
            ("top origin", assertion(&k, ST, Knobs { extra_client: r#","topOrigin":"https://evil.example""#, ..Knobs::default() }), ST),
        ];
        for (what, a, st) in cases {
            assert!(verify(st, &a, ORIGIN, &keys).is_err(), "{what} was accepted");
        }
        let a = assertion(&key(8), ST, Knobs::default());
        assert!(verify(ST, &a, ORIGIN, &keys).is_err(), "unpinned key accepted");
        assert!(verify(ST, &a, ORIGIN, &[]).is_err(), "no keys");

        // Tampering with any signed byte breaks the signature.
        let mut a = assertion(&k, ST, Knobs::default());
        let mut auth = URL_SAFE_NO_PAD.decode(&a.authenticator_data).unwrap();
        auth[33] ^= 1; // the counter
        a.authenticator_data = URL_SAFE_NO_PAD.encode(&auth);
        assert!(verify(ST, &a, ORIGIN, &keys).is_err(), "tampered counter accepted");
    }

    #[test]
    fn keys_and_origins_are_strict() {
        assert!(parse_pinned_key(&pinned(&key(3))).is_ok());
        let pt = key(3).verifying_key().to_sec1_point(false);
        let spki = [&SPKI_P256_PREFIX[..], pt.as_bytes()].concat();
        assert_eq!(parse_pinned_key(&format!("es256:{}", URL_SAFE_NO_PAD.encode(&spki))).unwrap(), *key(3).verifying_key(), "browser SPKI form");
        assert!(parse_pinned_key("es256:AAAA").is_err());
        assert!(parse_pinned_key(&pinned(&key(3)).replace("es256:", "rs256:")).is_err());
        assert_eq!(rp_id(ORIGIN).unwrap(), "greenshank.example.com");
        for bad in ["http://x", "https://x:443", "https://x/", "https://X", "https://"] {
            assert!(rp_id(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_challenge_is_the_statement_hash_in_url_safe_base64() {
        let want = URL_SAFE_NO_PAD.encode(Sha256::digest("s\n".as_bytes()));
        assert_eq!(challenge_for("s\n"), want, "sha256 of the statement text, base64url without padding");
        assert_eq!(want.len(), 43);
        assert_ne!(challenge_for("s\n"), challenge_for("t\n"));
    }

    #[test]
    fn the_fingerprint_is_six_sha256_bytes_in_three_dashes() {
        let pin = pinned(&key(7));
        let fp = fingerprint(&pin);
        let h = Sha256::digest(pin.as_bytes());
        let want: String = h[..6].iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(fp, format!("{}-{}-{}", &want[..4], &want[4..8], &want[8..12]));
        assert_eq!(fp, fingerprint(&pin), "stable");
        assert_ne!(fp, fingerprint(&pinned(&key(8))), "a different key, a different fingerprint");
    }

    #[test]
    fn a_valid_signature_over_different_client_bytes_is_refused_and_no_pinned_keys_says_so() {
        let k = key(7);
        let keys = [pinned(&k)];

        // The clientDataJSON sent is perfectly valid, but the signature is of a
        // different byte string (the same JSON with one extra byte): every check but
        // the signature itself passes, so only the signature can catch it.
        let mut a = assertion(&k, ST, Knobs::default());
        let sent = URL_SAFE_NO_PAD.decode(&a.client_data_json).unwrap();
        let mut other = sent;
        other.push(b' ');
        let mut signed = URL_SAFE_NO_PAD.decode(&a.authenticator_data).unwrap();
        signed.extend_from_slice(&Sha256::digest(&other));
        let sig: Signature = k.sign(&signed);
        a.signature = URL_SAFE_NO_PAD.encode(sig.to_der().as_bytes());
        let e = verify(ST, &a, ORIGIN, &keys).unwrap_err();
        assert!(e.0.contains("does not match any pinned passkey"), "{e:?}");

        // With nothing pinned, the refusal names the reason rather than "no match".
        let a = assertion(&k, ST, Knobs::default());
        let e = verify(ST, &a, ORIGIN, &[]).unwrap_err();
        assert!(e.0.contains("no passkeys are pinned"), "{e:?}");
    }

    #[test]
    fn a_damaged_approval_never_verifies_over_three_thousand_damages() {
        let k = key(7);
        let keys = [pinned(&k)];
        let a0 = assertion(&k, ST, Knobs::default());
        verify(ST, &a0, ORIGIN, &keys).unwrap();

        let mut x: u64 = 0x9e3779b97f4a7c15;
        const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

        for _ in 0..3000 {
            let (mut a, mut st) = (a0.clone(), ST.to_string());
            match draw(&mut x, 5) {
                0 => a.authenticator_data = damaged_b64(&mut x, &a.authenticator_data),
                1 => a.client_data_json = damaged_b64(&mut x, &a.client_data_json),
                2 => a.signature = damaged_b64(&mut x, &a.signature),
                3 => {
                    // ST is ASCII and the xor keeps the byte ASCII, so this is a one-char edit.
                    let i = draw(&mut x, st.len());
                    let d = (1 + draw(&mut x, 127)) as u8;
                    st.replace_range(i..i + 1, &((st.as_bytes()[i] ^ d) as char).to_string());
                }
                _ => {
                    let f = draw(&mut x, 3);
                    let t = match f {
                        0 => a.authenticator_data.clone(),
                        1 => a.client_data_json.clone(),
                        _ => a.signature.clone(),
                    };
                    let mut v = t.into_bytes();
                    let c = B64[draw(&mut x, B64.len())];
                    match draw(&mut x, 3) {
                        0 => {
                            let i = draw(&mut x, v.len());
                            v[i] = c;
                        }
                        1 => v.insert(draw(&mut x, v.len() + 1), c),
                        _ => {
                            v.remove(draw(&mut x, v.len()));
                        }
                    }
                    let new = String::from_utf8(v).unwrap();
                    match f {
                        0 => a.authenticator_data = new,
                        1 => a.client_data_json = new,
                        _ => a.signature = new,
                    }
                }
            }
            // A base64 text edit can decode to the same bytes (the input verify sees is
            // unchanged); that copy doesn't count.
            let dec = |s: &str| URL_SAFE_NO_PAD.decode(s).ok();
            if dec(&a.authenticator_data) == dec(&a0.authenticator_data)
                && dec(&a.client_data_json) == dec(&a0.client_data_json)
                && dec(&a.signature) == dec(&a0.signature)
                && st == ST
            {
                continue;
            }
            assert!(verify(&st, &a, ORIGIN, &keys).is_err(), "damaged approval verified: {a:?}");
        }
        verify(ST, &a0, ORIGIN, &keys).unwrap();
    }

    #[test]
    fn the_encoded_parts_have_caps_and_must_be_base64url_or_json() {
        let k = key(7);
        let keys = [pinned(&k)];
        let mut a = assertion(&k, ST, Knobs::default());
        a.client_data_json = "A".repeat(4096 * 4 / 3 + 5);
        assert!(verify(ST, &a, ORIGIN, &keys).unwrap_err().0.contains("client data is too long"));
        let mut a = assertion(&k, ST, Knobs::default());
        a.authenticator_data = "A".repeat(1024 * 4 / 3 + 5);
        assert!(verify(ST, &a, ORIGIN, &keys).unwrap_err().0.contains("authenticator data is too long"));
        let mut a = assertion(&k, ST, Knobs::default());
        a.signature = "A".repeat(128 * 4 / 3 + 5);
        assert!(verify(ST, &a, ORIGIN, &keys).unwrap_err().0.contains("signature is too long"));
        let mut a = assertion(&k, ST, Knobs::default());
        a.authenticator_data = "not-base64url!!!".into();
        assert!(verify(ST, &a, ORIGIN, &keys).unwrap_err().0.contains("not base64url"));
        let mut a = assertion(&k, ST, Knobs::default());
        a.client_data_json = URL_SAFE_NO_PAD.encode(b"not json");
        assert!(verify(ST, &a, ORIGIN, &keys).unwrap_err().0.contains("client data is not valid"));
    }
}
