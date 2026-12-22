//! A statement: `hirgoes-table/1\nseq <n>\nprev <sha256 of table n-1>\ntable <sha256 of table n>\n`.
//! Only that exact spelling parses, so a statement's bytes and its meaning are one-to-one.

use sha2::{Digest, Sha256};

use crate::Refused;

/// Statement 1's `prev`.
pub const ZERO: [u8; 32] = [0; 32];

const HEADER: &str = "hirgoes-table/1";

pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Statement {
    pub seq: u64,
    pub prev: [u8; 32],
    pub table: [u8; 32],
}

impl Statement {
    pub fn parse(bytes: &[u8]) -> Result<Statement, Refused> {
        let bad = || Refused("statement is not in the canonical hirgoes-table/1 form".into());
        let text = std::str::from_utf8(bytes).map_err(|_| bad())?;
        let mut lines = text.strip_suffix('\n').ok_or_else(bad)?.split('\n');
        let mut field = |name: &str| lines.next().and_then(|l| l.strip_prefix(name)).ok_or_else(bad);
        if !field(HEADER)?.is_empty() {
            return Err(bad());
        }
        let seq = field("seq ")?;
        // u64's parser takes a leading `+` and leading zeros; the canonical form has neither.
        if seq.is_empty() || seq.starts_with('0') || !seq.bytes().all(|b| b.is_ascii_digit()) {
            return Err(bad());
        }
        let seq = seq.parse().map_err(|_| bad())?;
        let prev = unhex(field("prev ")?).ok_or_else(bad)?;
        let table = unhex(field("table ")?).ok_or_else(bad)?;
        if lines.next().is_some() {
            return Err(bad());
        }
        Ok(Statement { seq, prev, table })
    }

    pub fn emit(&self) -> String {
        format!("{HEADER}\nseq {}\nprev {}\ntable {}\n", self.seq, hex(&self.prev), hex(&self.table))
    }
}

pub fn hex(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// 64 lowercase hex digits.
pub fn unhex(s: &str) -> Option<[u8; 32]> {
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    if s.len() != 64 {
        return None;
    }
    let mut out = [0; 32];
    for (o, pair) in out.iter_mut().zip(s.as_bytes().chunks(2)) {
        *o = digit(pair[0])? << 4 | digit(pair[1])?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const S1: &str =
        "hirgoes-table/1\nseq 1\nprev 0000000000000000000000000000000000000000000000000000000000000000\ntable 0101010101010101010101010101010101010101010101010101010101010101\n";

    #[test]
    fn parses_and_emits_the_canonical_form() {
        let s = Statement::parse(S1.as_bytes()).unwrap();
        assert_eq!(s, Statement { seq: 1, prev: ZERO, table: [1; 32] });
        assert_eq!(s.emit(), S1);
        let big = Statement { seq: u64::MAX, prev: [0xab; 32], table: [0x09; 32] };
        assert_eq!(Statement::parse(big.emit().as_bytes()).unwrap(), big);
    }

    #[test]
    fn refuses_every_other_spelling() {
        let z = "0".repeat(64);
        let one = "01".repeat(32);
        let bad = [
            S1.trim_end().to_string(),
            format!("{S1}\n"),
            format!("{S1}extra\n"),
            S1.replace('\n', "\r\n"),
            S1.replace(HEADER, &HEADER.replace("/1", "/2")),
            S1.replace(HEADER, &format!("{HEADER} ")),
            S1.replace("seq 1", "seq 0"),
            S1.replace("seq 1", "seq 01"),
            S1.replace("seq 1", "seq +1"),
            S1.replace("seq 1", "seq -1"),
            S1.replace("seq 1", "seq "),
            S1.replace("seq 1", "seq  1"),
            S1.replace("seq 1", "seq 1 "),
            S1.replace("seq 1", "seq 18446744073709551616"),
            S1.replace("seq 1", "Seq 1"),
            S1.replace(&one, &one.to_uppercase().replace("01", "0A")),
            S1.replace(&one, &one[..62]),
            S1.replace(&one, &format!("{one}00")),
            S1.replace(&one, &format!("{}0g", &one[..62])),
            S1.replace(&z, &format!("0x{}", &z[..62])),
            format!("{HEADER}\nprev {z}\nseq 1\ntable {one}\n"),
            format!("{HEADER}\nseq 1\nprev {z}\n"),
            String::new(),
        ];
        for b in bad {
            assert!(Statement::parse(b.as_bytes()).is_err(), "parsed {b:?}");
        }
        assert!(Statement::parse(b"\xff").is_err());
    }
}
