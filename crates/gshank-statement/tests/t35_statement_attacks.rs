//! t35: attack tests for the signed-statement parser.
//!
//! Every statement here is text the approver's passkey signs; a target acts on what it re-parses.
//! Each test tries to make the parser accept bytes it should not, or accept two readings of
//! the same thing. A failing test is a real bug: keep it, don't weaken it.

use gshank_statement::{Statement, format_time, parse_time};

const COMMIT: &str = "a91e3c24e3257fb6677e111ac1c179b028581415";
const HASH: &str = "blake3:9f2c41d70b88e81abcf815325242c586636d56a7d60a45e2490f2ce83279a3de";
const NONCE: &str = "33e80f836e5904ba28c5676d6f48d894";

fn deploy() -> String {
    format!(
        "greenshank-deploy/1\ntarget_seq=17\ndeployment=1042\nproject=shop\nenv=web1\nhost=web1\napp=shop\nrelease=v39\ncommit={COMMIT}\nartifact={HASH}\nfrom=none\nnot_before=2026-11-12T10:02:00Z\nnot_after=2026-11-12T11:02:00Z\nlock_override=none\nnonce={NONCE}\n"
    )
}

fn lock() -> String {
    "greenshank-lock/1\ntarget_seq=18\nenv=web1\nhost=web1\nreason=clean-run period\nuntil=2026-11-10T00:00:00Z\nnot_before=2026-11-10T08:00:00Z\nnot_after=2026-11-10T08:30:00Z\nnonce=0123456789abcdef0123456789abcdef\n".to_string()
}

fn unlock() -> String {
    "greenshank-unlock/1\ntarget_seq=19\nenv=web1\nhost=web1\nlock_seq=18\nnot_before=2026-11-10T08:00:00Z\nnot_after=2026-11-10T08:30:00Z\nnonce=0123456789abcdef0123456789abcdef\n".to_string()
}

/// The (key=value) lines of a statement after its header, in order.
fn lines_of(text: &str) -> Vec<String> {
    text.lines().skip(1).map(|l| l.to_string()).collect()
}

fn rebuild(header: &str, lines: &[String]) -> String {
    let mut s = format!("{header}\n");
    for l in lines {
        s.push_str(l);
        s.push('\n');
    }
    s
}

fn reject(text: &str, what: &str) {
    if let Ok(e) = Statement::parse(text) {
        panic!("accepted where it should have refused ({what}):\n{text}\ngot: {e:?}");
    }
}

// ---------- 1. field structure ----------

#[test]
fn missing_field_each_is_refused() {
    // Attacker gain: a statement with a nonce (or window) line quietly dropped that a
    // target still acts on, enabling replay of an old signature.
    for (base, header) in [(deploy(), "greenshank-deploy/1"), (lock(), "greenshank-lock/1"), (unlock(), "greenshank-unlock/1")] {
        for (i, line) in lines_of(&base).iter().enumerate() {
            let mut ls = lines_of(&base);
            ls.remove(i);
            reject(&rebuild(header, &ls), &format!("{header} missing {line:?}"));
        }
    }
}

#[test]
fn repeated_field_each_is_refused() {
    // Attacker gain: a duplicated line with a changed value (e.g. env=build1) that a
    // lenient reader takes over the one the approver approved.
    for (base, header) in [(deploy(), "greenshank-deploy/1"), (lock(), "greenshank-lock/1"), (unlock(), "greenshank-unlock/1")] {
        let ls = lines_of(&base);
        for i in 0..ls.len() {
            let mut dup = ls.clone();
            dup.insert(i, ls[i].clone());
            let line = &ls[i];
            reject(&rebuild(header, &dup), &format!("{header} duplicate {line:?}"));
        }
    }
}

#[test]
fn reordered_fields_are_refused() {
    // Attacker gain: a reader that looks fields up by name instead of position would act
    // on shifted values (e.g. the nonce read as the commit).
    for (base, header) in [(deploy(), "greenshank-deploy/1"), (lock(), "greenshank-lock/1"), (unlock(), "greenshank-unlock/1")] {
        let ls = lines_of(&base);
        for i in 0..ls.len() - 1 {
            let mut r = ls.clone();
            r.swap(i, i + 1);
            reject(&rebuild(header, &r), &format!("{header} swap {i}"));
        }
    }
}

#[test]
fn empty_value_each_is_refused() {
    // Attacker gain: an empty host or project line that a defaulting reader fills with a
    // value of its own choosing.
    for (base, _header) in [(deploy(), "greenshank-deploy/1"), (lock(), "greenshank-lock/1"), (unlock(), "greenshank-unlock/1")] {
        for line in lines_of(&base) {
            let key = line.split_once('=').unwrap().0;
            reject(&base.replace(&line, &format!("{key}=")), &format!("empty {key}"));
        }
    }
}

#[test]
fn leading_trailing_spaces_and_tabs_are_refused() {
    // Attacker gain: trailing spaces a signing UI would trim, so the approver sees one string
    // and the target parses another.
    let t = deploy();
    reject(&t.replace("env=web1\n", " env=web1\n"), "leading space on a line");
    reject(&t.replace("env=web1\n", "env=web1 \n"), "trailing space on a line");
    reject(&t.replace("env=web1\n", "\tenv=web1\n"), "leading tab on a line");
    reject(&t.replace("env=web1\n", "env=web1\t\n"), "trailing tab on a line");
    reject(&t.replace("env=web1\n", "env =web1\n"), "space after the key");
    reject(&t.replace("env=web1\n", "env= web1\n"), "space after the equals");
    reject(&t.replace("env=web1\n", "e nv=web1\n"), "space inside the key");
    reject(&t.replace("env=web1\n", "env=ap ollo\n"), "space inside a name value");
    // The reason field allows inner spaces but not edge ones.
    let l = lock();
    reject(&l.replace("reason=clean-run period\n", "reason= clean-run period\n"), "reason leading space");
    reject(&l.replace("reason=clean-run period\n", "reason=clean-run period \n"), "reason trailing space");
    assert!(Statement::parse(&l.replace("reason=clean-run period\n", "reason=double  inner  spaces ok\n")).is_ok());
}

// ---------- 2. line endings and raw bytes ----------

#[test]
fn line_ending_attacks_are_refused() {
    // Attacker gain: CRLF or bare-CR text that renders in the signing UI without the CR,
    // so the bytes the approver approved are not the bytes the target parses.
    let t = deploy();
    reject(&t.replace('\n', "\r\n"), "CRLF everywhere");
    reject(&t.replace("env=web1\n", "env=web1\r\n"), "one CRLF line");
    reject(&t.replace("env=web1\n", "env=web1\r"), "lone CR in place of a newline");
    reject(t.strip_suffix('\n').unwrap(), "no final newline");
    reject(&format!("{t}extra=1\n"), "extra line after the statement");
    reject("greenshank-deploy/1\n\ntarget_seq=17\n", "blank line after the header");
    reject(&t.replace("env=web1\n", "env=web1\n\n"), "extra blank line mid-statement");
    reject(&format!("\u{feff}{t}"), "BOM before the header");
    reject(&t.replace("env=web1", "env=ap\u{0}ollo"), "NUL inside a value");
    reject(&t.replace("env=web1\n", "env=web1\u{0}\n"), "NUL after a value");
    assert!(Statement::parse(&t).is_ok());
}

// ---------- 3. unicode ----------

#[test]
fn unicode_lookalikes_are_refused() {
    // Attacker gain: a Cyrillic 'а' in the env, or full-width digits in the sequence,
    // that a human reads as the Latin letter/digit, so the parse disagrees with the sign.
    let t = deploy();
    reject(&t.replace("env=web1", "env=арроlо"), "Cyrillic a and o in env");
    reject(&t.replace("target_seq=17", "target_seq=\u{ff11}\u{ff17}"), "full-width digits in target_seq");
    reject(&t.replace("env=web1", "env=ap\u{200b}ollo"), "zero-width space in env");
    reject(&t.replace("env=web1", "env=web1\u{202e}"), "right-to-left override after env");
    reject(&t.replace("greenshank-deploy/1", "gre\u{430}enshank-deploy/1"), "Cyrillic a in the header");
    reject(&t.replace("not_before=", "not\u{200c}_before="), "zero-width non-joiner in a key");
    reject(&t.replace("env=web1\n", "env=web1\u{a0}\n"), "no-break space after a value");
    assert!(Statement::parse(&t).is_ok());
}

#[test]
fn non_utf8_bytes_are_outside_the_api() {
    // Attacker gain: a lone 0x80/0xFF byte that a tolerant renderer shows as a look-alike
    // character. parse() takes &str, so a target must reject non-UTF-8 input *before*
    // calling it; this pins down that no such byte sequence is even representable here.
    let mut bad = deploy().into_bytes();
    let k = bad.windows(8).position(|w| w == b"env=web1").unwrap() + 4;
    bad[k] = 0x80; // lone continuation byte inside "env=web1"
    assert!(std::str::from_utf8(&bad).is_err(), "expected invalid UTF-8, so parse() can never see it");
    let mut tail = deploy().into_bytes();
    tail.extend_from_slice(&[b'n', b'o', b'n', b'c', b'e', 0xff, b'\n']);
    assert!(std::str::from_utf8(&tail).is_err());
}

// ---------- 4. numbers ----------

#[test]
fn number_attacks_are_refused() {
    // Attacker gain: a sequence like +1, 1e3 or 0x11 that a lax number reader folds into
    // the number the approver saw, steering which sequence a signature applies to.
    let t = deploy();
    for v in [
        "+1",
        "-1",
        "1e1",
        "0x11",
        "17.0",
        " 17",
        "17 ",
        "\t17",
        "1_042",
        "1,042",
        "99999999999999999999", // 20 digits: over u64
        "18446744073709551616", // u64::MAX + 1
        "007",
        "0",
        "",
    ] {
        reject(&t.replace("target_seq=17", &format!("target_seq={v}")), &format!("target_seq={v:?}"));
        reject(&t.replace("deployment=1042", &format!("deployment={v}")), &format!("deployment={v:?}"));
    }
    // The boundary: 19 digits always fit u64 (u64::MAX has 20 digits), so the length
    // check alone prevents overflow. Pin both sides of it.
    assert!(Statement::parse(&t.replace("target_seq=17", "target_seq=9999999999999999999")).is_ok());
    reject(&t.replace("target_seq=17", "target_seq=99999999999999999999"), "20 digits (any 20-digit value is over u64, but this one is not even tried)");
    reject(&t.replace("target_seq=17", "target_seq=18446744073709551616"), "u64::MAX + 1");
}

// ---------- 5. times ----------

#[test]
fn parse_time_edges() {
    // Attacker gain: a '60th second' or Feb 30 that a library normalises into a different
    // instant than the one the approver signed.
    let ok = ["1970-01-01T00:00:00Z", "2024-02-29T23:59:59Z", "2000-02-29T00:00:00Z", "9999-12-31T23:59:59Z", "2100-02-28T23:59:59Z"];
    for s in ok {
        assert!(parse_time(s).is_some(), "{s} should parse");
    }
    let bad = [
        "2026-06-30T23:59:60Z",   // leap second
        "2026-06-30T23:60:00Z",   // 60th minute
        "2026-06-30T24:00:00Z",   // 24th hour
        "2026-00-10T00:00:00Z",   // month 0
        "2026-13-10T00:00:00Z",   // month 13
        "2026-06-00T00:00:00Z",   // day 0
        "2026-06-31T00:00:00Z",   // no 31st of June
        "2026-02-30T00:00:00Z",   // no Feb 30
        "2026-02-29T00:00:00Z",   // 2026 is not a leap year
        "2100-02-29T00:00:00Z",   // 2100 is not a leap year
        "0000-01-01T00:00:00Z",   // year 0
        "1969-12-31T23:59:59Z",   // just before the allowed range
        "2026-11-12T10:00:00+00", // offset suffix instead of Z
        "2026-11-12T10:00:00+00:00",
        "2026-11-12T10:00:00-05:00",
        "2026-11-12T10:00:00z",   // lowercase z
        "2026-11-12 10:00:00Z",   // space instead of T
        "2026-11-12T10:00:00",    // no zone
        "2026-11-12T10:00Z",      // missing seconds
        "2026-1-12T10:00:00Z",    // short month
        "26-11-12T10:00:00Z",     // short year
        "2026-11-12T10:00:00Z\n", // embedded newline
        "",
        "2026-11-12T10:00:00ZZ",
    ];
    for s in bad {
        assert!(parse_time(s).is_none(), "{s:?} should not parse");
    }
}

#[test]
fn time_format_round_trips_for_every_accepted_second() {
    // Attacker gain: two spellings of one instant, so the signed text differs from the
    // canonical text a target recomputes (or vice versa).
    // Every second of the first day, then a spread of instants across the range.
    for t in 0..86_400u64 {
        let s = format_time(t);
        assert_eq!(parse_time(&s).unwrap(), t, "round trip at {s}");
        assert_eq!(format_time(parse_time(&s).unwrap()), s);
    }
    let spread = [0u64, 86_399, 86_400, 1_000_000_000, 1_791_584_130, 2_208_988_800, 2_534_022_959, 2_534_023_055, 4_102_444_799];
    for t in spread {
        let s = format_time(t);
        assert_eq!(parse_time(&s), Some(t), "round trip at {s}");
        assert_eq!(format_time(parse_time(&s).unwrap()), s);
    }
}

// ---------- 6. fingerprints and ids ----------

#[test]
fn fingerprint_attacks_are_refused() {
    // Attacker gain: a commit or artifact with a valid prefix plus junk that a reader
    // which "takes the first 40 hex chars" would silently truncate to the honest value.
    let t = deploy();
    let h64 = HASH.strip_prefix("blake3:").unwrap();
    reject(&t.replace(COMMIT, &COMMIT[..39]), "commit 39 chars");
    reject(&t.replace(COMMIT, &format!("{COMMIT}f")), "commit 41 chars (valid prefix + junk)");
    reject(&t.replace(COMMIT, &COMMIT.to_uppercase()), "uppercase commit");
    let c64 = format!("{COMMIT}{}", &h64[..24]); // 64 lowercase hex
    assert!(Statement::parse(&t.replace(COMMIT, &c64)).is_ok(), "a 64-hex commit is allowed");
    reject(&t.replace(COMMIT, &format!("{c64}f")), "commit 65 chars (valid prefix + junk)");
    reject(&t.replace("artifact=blake3:", "artifact=sha256:"), "wrong hash prefix");
    reject(&t.replace("artifact=blake3:", "artifact=BLAKE3:"), "upper-case hash prefix");
    reject(&t.replace(h64, &h64[..63]), "artifact hash one char short");
    reject(&t.replace(h64, &format!("{h64}g")), "artifact valid hash + junk");
    reject(&t.replace(NONCE, &NONCE[..16]), "nonce 16 hex");
    reject(&t.replace(NONCE, &format!("{NONCE}{NONCE}")), "nonce 64 hex (valid prefix + junk)");
    reject(&t.replace(NONCE, &NONCE.to_uppercase()), "uppercase nonce");
    reject(&t.replace("nonce=3", "nonce=g"), "non-hex letter in nonce");
    // from=none is the one special value; near-misses must be refused.
    reject(&t.replace("from=none", "from=None"), "from=None");
    reject(&t.replace("from=none", "from= none"), "from with a space");
}

// ---------- 7. round trip and single mutations ----------

#[test]
fn every_parsing_statement_round_trips_to_its_own_bytes() {
    // Attacker gain: a second spelling of the same value that the signature on the first
    // one would cover.
    for (name, t) in [("deploy", deploy()), ("lock", lock()), ("unlock", unlock())] {
        let s = Statement::parse(&t).expect("baseline should parse");
        assert_eq!(s.to_text(), t, "{name} does not round trip");
        assert_eq!(Statement::parse(&s.to_text()).unwrap(), s, "{name} re-parse differs");
    }
}

#[test]
fn no_single_byte_change_preserves_the_value() {
    // Attacker gain: flipping one byte of a signed statement still yields the same parsed
    // statement, so the signature on the original covers the forgery.
    for (name, base) in [("deploy", deploy()), ("lock", lock()), ("unlock", unlock())] {
        let expected = Statement::parse(&base).unwrap();
        // Delete each byte once.
        for i in 0..base.len() {
            let mut v = base.clone();
            v.remove(i);
            if let Ok(got) = Statement::parse(&v) {
                assert_ne!(got, expected, "{name}: deleting byte {i} kept the value");
            }
        }
        // Replace each byte with a few look-alikes.
        let alphabet: &[u8] = b"aAbB0O189 .-=z";
        for i in 0..base.len() {
            for &c in alphabet {
                if c == base.as_bytes()[i] {
                    continue;
                }
                let mut b = base.clone().into_bytes();
                b[i] = c;
                let v = String::from_utf8(b).unwrap();
                if let Ok(got) = Statement::parse(&v) {
                    assert_ne!(got, expected, "{name}: byte {i} -> {c:?} kept the value");
                }
            }
        }
    }
}

#[test]
fn unlock_naming_a_different_lock_is_a_different_statement() {
    // Attacker gain: an unlock whose lock_seq differs by one digit (one character in the
    // signed text) from the lock it names; the parser must map it to a *different* value,
    // and the target can then reject it by signature, not by fuzzy comparison.
    let base = unlock();
    let st = Statement::parse(&base).unwrap();
    for s in ["lock_seq=19", "lock_seq=12", "lock_seq=180", "lock_seq=1"] {
        let v = Statement::parse(&base.replace("lock_seq=18", s)).expect("{s} is well-formed and parses");
        assert_ne!(v, st, "{s} parsed to the same value as the signed unlock");
        assert_eq!(v.to_text(), base.replace("lock_seq=18", s));
        let Statement::Unlock(u) = &v else { panic!() };
        assert_ne!(u.lock_seq, 18);
    }
}

#[test]
fn window_and_freshness_boundaries() {
    // Attacker gain: a window one second over the documented hour that a sloppy target
    // honours, stretching one signature across a stretch of its own choosing.
    let l = lock().replace("not_after=2026-11-10T08:30:00Z", "not_after=2026-11-10T09:00:00Z");
    let s = Statement::parse(&l).expect("exactly one hour parses");
    let now = parse_time("2026-11-10T08:59:59Z").unwrap();
    assert!(s.check_fresh(now, 17).is_ok(), "a 3600 s window is allowed");
    let long = lock().replace("not_after=2026-11-10T08:30:00Z", "not_after=2026-11-10T09:00:01Z");
    let s = Statement::parse(&long).expect("the parser leaves the window size to freshness");
    assert!(s.check_fresh(now, 17).is_err(), "a 3601 s window must be refused");
    // Lead edges: a window starting 300 s or 301 s ahead of the target's clock.
    let ahead = |secs: u64| {
        let nb = 1_791_584_130u64 + secs;
        let l = lock().replace("2026-11-10T08:00:00Z", &format_time(nb)).replace("2026-11-10T08:30:00Z", &format_time(nb + 1800));
        Statement::parse(&l).unwrap()
    };
    assert!(ahead(300).check_fresh(1_791_584_130, 17).is_err());
    assert!(ahead(301).check_fresh(1_791_584_130, 17).is_err());
    // Sequence edges: last_seq + 1000 allowed, + 1001 not; the same seq replays.
    let d = deploy();
    let now = parse_time("2026-11-12T10:03:00Z").unwrap();
    assert!(Statement::parse(&d.replace("target_seq=17", "target_seq=1017")).unwrap().check_fresh(now, 17).is_ok());
    assert!(Statement::parse(&d.replace("target_seq=17", "target_seq=1018")).unwrap().check_fresh(now, 17).is_err());
    assert!(Statement::parse(&d).unwrap().check_fresh(now, 17).is_err(), "replay of the same seq");
}

#[test]
fn a_statement_of_one_kind_is_not_accepted_as_another() {
    // Attacker gain: a signed lock text served where a deploy is expected; a target that
    // only checks fields, not the header, would act on the wrong kind of statement.
    let d = deploy();
    let l = lock();
    let u = unlock();
    for (name, text) in [("deploy", d.as_str()), ("lock", l.as_str()), ("unlock", u.as_str())] {
        let s = Statement::parse(text).unwrap();
        match (name, &s) {
            ("deploy", Statement::Deploy(_)) | ("lock", Statement::Lock(_)) | ("unlock", Statement::Unlock(_)) => {}
            (a, b) => panic!("{a} text parsed as the wrong variant: {b:?}"),
        }
    }
    // A header of one kind with the body of another must be refused outright.
    reject(&format!("greenshank-lock/1\n{}", d.lines().skip(1).collect::<Vec<_>>().join("\n")), "lock header, deploy body");
    reject(&format!("greenshank-deploy/1\n{}", l.lines().skip(1).collect::<Vec<_>>().join("\n")), "deploy header, lock body");
    reject(&format!("greenshank-unlock/1\n{}", d.lines().skip(1).collect::<Vec<_>>().join("\n")), "unlock header, deploy body");
    reject(&format!("GREENSHANK-DEPLOY/1\n{}", d.lines().skip(1).collect::<Vec<_>>().join("\n")), "upper-case header");
}

#[test]
fn the_length_limit_is_enforced_and_unreachable_by_valid_statements() {
    // Attacker gain: none directly (every valid statement is far shorter), but without
    // the check a target could be handed a multi-megabyte line to chew on.
    let big = format!("greenshank-deploy/1\n{}", "a".repeat(5000));
    let e = Statement::parse(&big).unwrap_err();
    assert!(e.0.contains("longer"), "size limit must fire first: {e}");
    // The longest statement the field patterns allow stays well under MAX_LEN.
    let a64 = "a".repeat(64);
    let max = format!(
        "greenshank-deploy/1\ntarget_seq=9999999999999999999\ndeployment=9999999999999999999\nproject={a64}\nenv={a64}\nhost={a64}\napp={a64}\nrelease={a64}\ncommit={}\nartifact={HASH}\nfrom=none\nnot_before=1970-01-01T00:00:00Z\nnot_after=9999-12-31T23:59:59Z\nlock_override=hotfix\nnonce={NONCE}\n",
        &COMMIT.repeat(2)[..64]
    );
    assert!(max.len() < gshank_statement::MAX_LEN, "max valid deploy is {} bytes", max.len());
    let s = Statement::parse(&max).expect("the maximal statement should parse");
    assert_eq!(s.to_text(), max);
}
