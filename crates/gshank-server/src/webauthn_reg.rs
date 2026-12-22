//! Checking a passkey registration (`navigator.credentials.create`) properly: the
//! authenticator's own data, not just what the page says. From the `attestationObject`
//! (CBOR) we read `authData` and check:
//!
//! - the site hash is this site's, and the user was present and verified;
//! - it carries a credential, whose id is the one the page reports;
//! - the key is ES256 (COSE alg -7, P-256), and is the same key as the browser's SPKI copy.
//!
//! The attestation statement itself is not checked (we ask for "none"): what makes a key
//! count is the approver pinning it on each target by hand.

use anyhow::{Result, anyhow, bail};
use sha2::{Digest, Sha256};

/// A tiny CBOR reader: just what attestation objects and COSE keys use.
#[derive(Debug, Clone, PartialEq)]
enum Cbor {
    Int(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Cbor>),
    Map(Vec<(Cbor, Cbor)>),
    Simple(u8),
}

struct Reader<'a> {
    b: &'a [u8],
    i: usize,
    depth: usize,
}

impl Reader<'_> {
    fn byte(&mut self) -> Result<u8> {
        let v = *self.b.get(self.i).ok_or_else(|| anyhow!("CBOR ends early"))?;
        self.i += 1;
        Ok(v)
    }

    fn take(&mut self, n: usize) -> Result<&[u8]> {
        if n > self.b.len().saturating_sub(self.i) {
            bail!("CBOR length runs past the end");
        }
        let s = &self.b[self.i..self.i + n];
        self.i += n;
        Ok(s)
    }

    fn arg(&mut self, info: u8) -> Result<u64> {
        Ok(match info {
            0..=23 => info as u64,
            24 => self.byte()? as u64,
            25 => u16::from_be_bytes(self.take(2)?.try_into()?) as u64,
            26 => u32::from_be_bytes(self.take(4)?.try_into()?) as u64,
            27 => u64::from_be_bytes(self.take(8)?.try_into()?),
            _ => bail!("indefinite or reserved CBOR lengths are not accepted"),
        })
    }

    fn value(&mut self) -> Result<Cbor> {
        self.depth += 1;
        if self.depth > 16 {
            bail!("CBOR nested too deeply");
        }
        let first = self.byte()?;
        let (major, info) = (first >> 5, first & 0x1f);
        let v = match major {
            0 => Cbor::Int(i64::try_from(self.arg(info)?)?),
            1 => Cbor::Int(-1 - i64::try_from(self.arg(info)?)?),
            2 => {
                let n = self.arg(info)? as usize;
                Cbor::Bytes(self.take(n)?.to_vec())
            }
            3 => {
                let n = self.arg(info)? as usize;
                Cbor::Text(String::from_utf8(self.take(n)?.to_vec())?)
            }
            4 => {
                let n = self.arg(info)?;
                if n > 64 {
                    bail!("CBOR array too long");
                }
                Cbor::Array((0..n).map(|_| self.value()).collect::<Result<_>>()?)
            }
            5 => {
                let n = self.arg(info)?;
                if n > 64 {
                    bail!("CBOR map too long");
                }
                Cbor::Map((0..n).map(|_| Ok((self.value()?, self.value()?))).collect::<Result<_>>()?)
            }
            7 if info < 24 => Cbor::Simple(info),
            _ => bail!("unsupported CBOR item"),
        };
        self.depth -= 1;
        Ok(v)
    }
}

fn parse(b: &[u8]) -> Result<(Cbor, usize)> {
    let mut r = Reader { b, i: 0, depth: 0 };
    let v = r.value()?;
    Ok((v, r.i))
}

fn get<'a>(m: &'a Cbor, key: &Cbor) -> Option<&'a Cbor> {
    match m {
        Cbor::Map(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
        _ => None,
    }
}

const UP: u8 = 0x01;
const UV: u8 = 0x04;
const AT: u8 = 0x40;

/// Check a registration. `credential_id` is the browser's `rawId`; `spki` is its
/// `getPublicKey()`. Returns the uncompressed P-256 point of the key.
pub fn check(attestation_object: &[u8], rp_id: &str, credential_id: &[u8], spki: &[u8]) -> Result<[u8; 65]> {
    if !(16..=1023).contains(&credential_id.len()) {
        bail!("the credential id is not a real passkey's");
    }
    let (att, used) = parse(attestation_object)?;
    if used != attestation_object.len() {
        bail!("the registration has bytes after its attestation object");
    }
    let auth = match get(&att, &Cbor::Text("authData".into())) {
        Some(Cbor::Bytes(b)) => b.clone(),
        _ => bail!("the registration has no authenticator data"),
    };
    if auth.len() < 37 + 16 + 2 {
        bail!("the authenticator data is too short");
    }
    if auth[..32] != Sha256::digest(rp_id.as_bytes())[..] {
        bail!("the passkey was made for a different site");
    }
    let flags = auth[32];
    if flags & UP == 0 || flags & UV == 0 {
        bail!("the passkey did not confirm you were present and verified");
    }
    if flags & AT == 0 {
        bail!("the authenticator data carries no new credential");
    }
    let n = u16::from_be_bytes([auth[53], auth[54]]) as usize;
    let id = auth.get(55..55 + n).ok_or_else(|| anyhow!("the credential id runs past the end"))?;
    if id != credential_id {
        bail!("the credential id doesn't match the authenticator's");
    }
    let (key, _) = parse(&auth[55 + n..])?;
    let int = |k: i64| get(&key, &Cbor::Int(k));
    if int(1) != Some(&Cbor::Int(2)) || int(3) != Some(&Cbor::Int(-7)) || int(-1) != Some(&Cbor::Int(1)) {
        bail!("only ES256 (P-256) passkeys are accepted");
    }
    let (Some(Cbor::Bytes(x)), Some(Cbor::Bytes(y))) = (int(-2), int(-3)) else { bail!("the key has no coordinates") };
    if x.len() != 32 || y.len() != 32 {
        bail!("the key's coordinates are the wrong size");
    }
    let mut point = [0u8; 65];
    point[0] = 4;
    point[1..33].copy_from_slice(x);
    point[33..].copy_from_slice(y);
    // The browser's SPKI copy must be the same key: the fixed P-256 SPKI prefix, then the point.
    if spki.len() != 91 || spki[..26] != gshank_receive::passkey::SPKI_P256_PREFIX || spki[26..] != point[..] {
        bail!("the browser's copy of the key doesn't match the authenticator's");
    }
    Ok(point)
}

pub use gshank_receive::passkey::fingerprint;

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// One draw from a xorshift state (the same recipe as gshank-receive's t81 test).
    fn draw(x: &mut u64, n: usize) -> usize {
        *x ^= *x << 13;
        *x ^= *x >> 7;
        *x ^= *x << 17;
        (*x % n as u64) as usize
    }

    fn cbor_bytes(b: &[u8]) -> Vec<u8> {
        let mut o = vec![];
        match b.len() {
            n if n < 24 => o.push(0x40 | n as u8),
            n if n < 256 => o.extend([0x58, n as u8]),
            n => {
                o.push(0x59);
                o.extend((n as u16).to_be_bytes());
            }
        }
        o.extend_from_slice(b);
        o
    }

    /// An attestation object as an authenticator makes one ("none" format).
    pub fn attestation(rp: &str, flags: u8, cred: &[u8], alg: i8, x: &[u8], y: &[u8]) -> Vec<u8> {
        let mut key = vec![0xa5, 0x01, 0x02, 0x03];
        key.push(if alg == -7 { 0x26 } else { 0x38 });
        if alg != -7 {
            key.push((-1 - alg as i16) as u8);
        }
        key.extend([0x20, 0x01, 0x21]);
        key.extend(cbor_bytes(x));
        key.push(0x22);
        key.extend(cbor_bytes(y));
        let mut auth = Sha256::digest(rp.as_bytes()).to_vec();
        auth.push(flags);
        auth.extend([0, 0, 0, 0]);
        auth.extend([0u8; 16]);
        auth.extend((cred.len() as u16).to_be_bytes());
        auth.extend_from_slice(cred);
        auth.extend(key);
        let mut o = vec![0xa3];
        o.extend([0x63, b'f', b'm', b't', 0x64, b'n', b'o', b'n', b'e']);
        o.extend([0x67, b'a', b't', b't', b'S', b't', b'm', b't', 0xa0]);
        o.extend([0x68, b'a', b'u', b't', b'h', b'D', b'a', b't', b'a']);
        o.extend(cbor_bytes(&auth));
        o
    }

    pub fn spki(x: &[u8], y: &[u8]) -> Vec<u8> {
        let mut s =
            vec![0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04];
        s.extend_from_slice(x);
        s.extend_from_slice(y);
        s
    }

    #[test]
    fn a_real_shaped_registration_passes_and_tampering_fails() {
        let (x, y, cred) = ([1u8; 32], [2u8; 32], [9u8; 16]);
        let rp = "greenshank.example.com";
        let good = attestation(rp, UP | UV | AT, &cred, -7, &x, &y);
        assert!(check(&good, rp, &cred, &spki(&x, &y)).is_ok());
        assert!(check(&attestation("evil.example", UP | UV | AT, &cred, -7, &x, &y), rp, &cred, &spki(&x, &y)).is_err(), "other site");
        assert!(check(&attestation(rp, UP | AT, &cred, -7, &x, &y), rp, &cred, &spki(&x, &y)).is_err(), "not verified");
        assert!(check(&attestation(rp, UP | UV | AT, &cred, -8, &x, &y), rp, &cred, &spki(&x, &y)).is_err(), "not ES256");
        assert!(check(&good, rp, &[8u8; 16], &spki(&x, &y)).is_err(), "other credential id");
        assert!(check(&good, rp, &cred, &spki(&y, &x)).is_err(), "browser reports a different key");
        assert!(check(&good, rp, &[], &spki(&x, &y)).is_err(), "empty credential id");
        assert!(check(&good[..good.len() - 5], rp, &cred, &spki(&x, &y)).is_err(), "truncated");
        assert!(check(&[0x9f, 0xff], rp, &cred, &spki(&x, &y)).is_err(), "indefinite CBOR");
        assert_eq!(fingerprint("es256:x").len(), 14);
    }

    #[test]
    fn a_missing_up_or_at_flag_is_refused() {
        let (x, y, cred) = ([1u8; 32], [2u8; 32], [9u8; 16]);
        let rp = "greenshank.example.com";
        let s = spki(&x, &y);
        let e = check(&attestation(rp, UV | AT, &cred, -7, &x, &y), rp, &cred, &s).unwrap_err().to_string();
        assert!(e.contains("present and verified"), "user presence missing: {e}");
        let e = check(&attestation(rp, UP | UV, &cred, -7, &x, &y), rp, &cred, &s).unwrap_err().to_string();
        assert!(e.contains("no new credential"), "AT missing: {e}");
    }

    #[test]
    fn a_credential_id_must_be_16_to_1023_bytes() {
        let (x, y) = ([1u8; 32], [2u8; 32]);
        let rp = "greenshank.example.com";
        let s = spki(&x, &y);
        for len in [15, 1024] {
            let cred = vec![9u8; len];
            let e = check(&attestation(rp, UP | UV | AT, &cred, -7, &x, &y), rp, &cred, &s).unwrap_err().to_string();
            assert!(e.contains("credential id"), "a {len}-byte id was accepted: {e}");
        }
        for len in [16, 1023] {
            let cred = vec![9u8; len];
            assert!(check(&attestation(rp, UP | UV | AT, &cred, -7, &x, &y), rp, &cred, &s).is_ok(), "a {len}-byte id is allowed");
        }
    }

    #[test]
    fn the_cbor_reader_refuses_hostile_input_without_panicking() {
        let ok = |b: &[u8]| parse(b).is_ok();
        let err = |b: &[u8]| parse(b).is_err();
        // Fill `head` out with NUL bytes to total length `head.len() + n`.
        let with = |head: &[u8], n: usize| {
            let mut v = head.to_vec();
            v.extend(std::iter::repeat_n(0u8, n));
            v
        };
        // Positive integers at every length-encoding limit.
        let pos: Vec<Vec<u8>> = vec![vec![0x00], vec![0x17], vec![0x18, 0x18], vec![0x18, 0xff], vec![0x19, 0x01, 0x00], vec![0x19, 0xff, 0xff], vec![0x1a, 0, 0, 1, 0, 0]];
        for b in &pos {
            assert!(ok(b), "{b:02x?}");
        }
        assert_eq!(parse(&[0x1b, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]).unwrap().0, Cbor::Int(i64::MAX));
        assert!(err(&[0x1b, 0x80, 0, 0, 0, 0, 0, 0, 0]), "past i64::MAX");
        for b in [0x1c, 0x1d, 0x1e, 0x1f] {
            assert!(err(&[b]), "reserved length info {b:02x}");
        }
        // Negative integers at the same limits, down to i64::MIN.
        assert_eq!(parse(&[0x20]).unwrap().0, Cbor::Int(-1));
        assert_eq!(parse(&[0x37]).unwrap().0, Cbor::Int(-24));
        assert_eq!(parse(&[0x38, 0x18]).unwrap().0, Cbor::Int(-25));
        assert_eq!(parse(&[0x3b, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]).unwrap().0, Cbor::Int(i64::MIN));
        assert!(err(&[0x3b, 0x80, 0, 0, 0, 0, 0, 0, 0]), "past i64::MIN");
        // Bytes and text at their length limits (NUL bytes are valid UTF-8).
        assert!(ok(&[0x40]), "empty bytes");
        assert!(ok(&with(&[0x57], 23)), "a 23-byte string via an inline length");
        assert!(ok(&with(&[0x58, 0xff], 255)));
        assert!(ok(&with(&[0x59, 0x01, 0x00], 256)));
        assert!(err(&with(&[0x58, 0xff], 254)), "one byte short");
        assert!(ok(&[0x60]), "empty text");
        assert!(ok(&[0x62, b'a', b'b']), "two-letter text");
        assert!(ok(&with(&[0x78, 0xff], 255)), "255 NUL characters are valid UTF-8");
        assert!(err(&[0x62, 0xff, 0xfe]), "text that is not UTF-8");
        assert!(err(&[0x61, 0xff]), "a one-byte text missing its byte");
        // Arrays and maps at the 64-item limit.
        let arr = |n: u8| with(&[0x98, n], n as usize);
        let map = |n: u8| with(&[0xb8, n], 2 * n as usize);
        assert!(ok(&arr(0)), "an empty array");
        assert!(ok(&arr(64)), "64 items");
        assert!(err(&arr(65)), "65 items");
        assert!(ok(&map(64)), "64 pairs");
        assert!(err(&map(65)), "65 pairs");
        // Nesting at the limit: sixteen values deep including the innermost one.
        let nest = |n: usize| {
            let mut v = vec![0x81; n];
            v.push(0x00);
            v
        };
        assert!(ok(&nest(15)), "15 arrays around a value");
        assert!(err(&nest(16)), "16 arrays around a value");
        // Simple values are read; floats, tags, simples with an argument and indefinite
        // lengths are not accepted.
        for b in [0xf4, 0xf5, 0xf6, 0xf7] {
            assert!(ok(&[b]), "{b:02x}");
        }
        for b in [0xf8, 0xf9, 0xfa, 0xfb, 0xc0, 0x5f, 0x7f] {
            assert!(err(&[b]), "{b:02x}");
        }
        // A valid object, cut after every one of its bytes: refused, never a panic.
        let good = attestation("greenshank.example.com", UP | UV | AT, &[9u8; 16], -7, &[1u8; 32], &[2u8; 32]);
        assert!(ok(&good), "the whole object");
        for k in 1..good.len() {
            assert!(err(&good[..k]), "cut after byte {k} of {}", good.len());
        }
    }

    #[test]
    fn a_truncated_authenticator_data_is_refused() {
        let (x, y, cred) = ([1u8; 32], [2u8; 32], [9u8; 16]);
        let rp = "greenshank.example.com";
        // A valid site hash and flags, then the counter, AAGUID and id length, one byte short.
        let mut auth = Sha256::digest(rp.as_bytes()).to_vec();
        auth.push(UP | UV | AT);
        auth.extend([0u8; 4 + 16 + 2]);
        auth.truncate(54);
        let mut o = vec![0xa1, 0x68, b'a', b'u', b't', b'h', b'D', b'a', b't', b'a'];
        o.extend(cbor_bytes(&auth));
        let e = check(&o, rp, &cred, &spki(&x, &y)).unwrap_err().to_string();
        assert!(e.contains("too short"), "{e}");
    }

    #[test]
    fn a_browser_key_with_another_spki_prefix_is_refused() {
        let (x, y, cred) = ([1u8; 32], [2u8; 32], [9u8; 16]);
        let rp = "greenshank.example.com";
        let mut s = spki(&x, &y);
        s[5] ^= 1;
        let e = check(&attestation(rp, UP | UV | AT, &cred, -7, &x, &y), rp, &cred, &s).unwrap_err().to_string();
        assert!(e.contains("copy of the key"), "{e}");
    }

    #[test]
    fn the_key_must_be_p256_with_two_32_byte_coordinates_and_the_data_must_be_there() {
        let (x, y, cred) = ([1u8; 32], [2u8; 32], [9u8; 16]);
        let rp = "greenshank.example.com";
        // An attestation object whose authData carries this raw COSE key.
        let with_key = |key: &[u8]| {
            let mut auth = Sha256::digest(rp.as_bytes()).to_vec();
            auth.push(UP | UV | AT);
            auth.extend([0u8; 4 + 16]);
            auth.extend((cred.len() as u16).to_be_bytes());
            auth.extend_from_slice(&cred);
            auth.extend_from_slice(key);
            let mut o = vec![0xa1, 0x68, b'a', b'u', b't', b'h', b'D', b'a', b't', b'a'];
            o.extend(cbor_bytes(&auth));
            o
        };
        // {1:2, 3:-7, -1:crv, -2:x, -3:y}
        let key = |crv: u8, x: &[u8], y: &[u8]| {
            let mut k = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, crv, 0x21];
            k.extend(cbor_bytes(x));
            k.push(0x22);
            k.extend(cbor_bytes(y));
            k
        };

        // A P-384 key (crv 2) is not ES256, even with an ES256 algorithm.
        let e = check(&with_key(&key(2, &x, &y)), rp, &cred, &spki(&x, &y)).unwrap_err().to_string();
        assert!(e.contains("only ES256"), "{e}");
        // No coordinates at all.
        let e = check(&with_key(&[0xa3, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01]), rp, &cred, &spki(&x, &y)).unwrap_err().to_string();
        assert!(e.contains("no coordinates"), "{e}");
        // A coordinate of the wrong size, in either position.
        for (kx, ky) in [(vec![3u8; 31], y.to_vec()), (x.to_vec(), vec![3u8; 31]), (vec![3u8; 33], y.to_vec())] {
            let e = check(&with_key(&key(1, &kx, &ky)), rp, &cred, &spki(&x, &y)).unwrap_err().to_string();
            assert!(e.contains("wrong size"), "{e}");
        }
        // No authenticator data at all.
        let o: Vec<u8> = vec![0xa2, 0x63, b'f', b'm', b't', 0x64, b'n', b'o', b'n', b'e', 0x67, b'a', b't', b't', b'S', b't', b'm', b't', 0xa0];
        let e = check(&o, rp, &cred, &spki(&x, &y)).unwrap_err().to_string();
        assert!(e.contains("no authenticator data"), "{e}");
    }

    #[test]
    fn damaged_attestations_are_refused_or_return_the_same_key() {
        let (x, y, cred) = ([1u8; 32], [2u8; 32], [9u8; 16]);
        let rp = "greenshank.example.com";
        let s = spki(&x, &y);
        let good = attestation(rp, UP | UV | AT, &cred, -7, &x, &y);
        let recorded = check(&good, rp, &cred, &s).unwrap();

        let mut xs: u64 = 0x9e3779b97f4a7c15;
        for _ in 0..3000 {
            let mut v = good.clone();
            for _ in 0..1 + draw(&mut xs, 6) {
                let i = draw(&mut xs, v.len());
                let d = (1 + draw(&mut xs, 255)) as u8;
                v[i] ^= d;
            }
            if v == good {
                continue; // the damage left the input identical
            }
            if let Ok(k) = check(&v, rp, &cred, &s) {
                assert_eq!(k, recorded, "a damaged attestation returned a different key");
            }
        }
        for _ in 0..300 {
            let n = 1 + draw(&mut xs, good.len() - 1);
            if let Ok(k) = check(&good[..n], rp, &cred, &s) {
                assert_eq!(k, recorded, "a cut-short attestation returned a different key");
            }
        }
    }

    #[test]
    fn trailing_bytes_after_the_attestation_object_are_refused() {
        let (x, y, cred) = ([1u8; 32], [2u8; 32], [9u8; 16]);
        let rp = "greenshank.example.com";
        let good = attestation(rp, UP | UV | AT, &cred, -7, &x, &y);
        let mut t = good;
        t.push(0x00);
        let e = check(&t, rp, &cred, &spki(&x, &y)).unwrap_err().to_string();
        assert!(e.contains("bytes after"), "{e}");
    }
}
