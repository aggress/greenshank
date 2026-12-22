//! `ciaudit::judge` over random rounds (docs/push-checks.md §3): 20,000 rounds for one
//! project, `main` at a random commit, missing, or `ls-remote` failing, while the set of
//! passed commits only grows. Every round's state, line and metrics are checked against what
//! the module's doc comments promise.

use std::collections::{BTreeMap, BTreeSet};

use gshank_server::ciaudit::{self, AuditKind, State};

/// A small xorshift RNG.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        (x % n as u64) as usize
    }
}

/// One round's `ls-remote` answer.
enum Round {
    MainAt(usize),
    NoMain,
    Failed,
}

/// The round's commit, if any.
fn commit_of(r: &Round, pool: &[&'static str]) -> Option<&'static str> {
    match r {
        Round::MainAt(i) => Some(pool[*i]),
        _ => None,
    }
}

/// `state`'s gauges are well-formed Prometheus text: each line is a `#` comment or
/// `name{labels} value` with a non-negative numeric value.
fn well_formed(text: &str) -> Result<(), String> {
    for (n, line) in text.lines().enumerate() {
        if line.starts_with('#') {
            continue;
        }
        let Some((head, value)) = line.rsplit_once(' ') else {
            return Err(format!("line {}: no value: {line:?}", n + 1));
        };
        let Some(i) = head.find('{') else {
            return Err(format!("line {}: no labels: {head:?}", n + 1));
        };
        if i == 0 || !head.ends_with('}') {
            return Err(format!("line {}: labels not between braces: {head:?}", n + 1));
        }
        value.parse::<u64>().map_err(|_| format!("line {}: not a number: {value:?}", n + 1))?;
    }
    Ok(())
}

#[test]
fn twenty_thousand_random_rounds_keep_the_promised_invariants() {
    const POOL: &[&str] = &["0a1b2c", "3d4e5f", "6a7b8c", "9d0e1f", "2a3b4c"];
    let mut rng = Rng(0x5eed_1960_0000_0001);
    // The passed set grows at random; a commit stays passed once recorded.
    let mut passed = BTreeSet::new();
    let mut prev = State { tag: Some(ciaudit::tag_state("v1", POOL[0], |_| false)), ..State::fresh() };
    let map = |s: &State| {
        let mut m = BTreeMap::new();
        m.insert("hello".to_string(), s.clone());
        m
    };

    for i in 0..20_000 {
        if rng.below(6) == 0 && passed.len() < POOL.len() {
            passed.insert(POOL[rng.below(POOL.len())].to_string());
        }
        let r = match rng.below(4) {
            0..=2 => Round::MainAt(rng.below(POOL.len())),
            3 => {
                if rng.below(2) == 0 {
                    Round::NoMain
                } else {
                    Round::Failed
                }
            }
            _ => unreachable!(),
        };
        let now = 1_000 + i as u64 * 15_000;
        let ls = match &r {
            Round::MainAt(i) => Ok(Some(POOL[*i].to_string())),
            Round::NoMain => Ok(None),
            Round::Failed => Err("ls-remote timed out".to_string()),
        };
        let (next, line) = ciaudit::judge("hello", now, ls, |c| passed.contains(c), &prev);

        // A round that couldn't see `main` (an error, or `main` missing) keeps what the last
        // one found: an error never turns a firing alert on, and it turns one off only once
        // the recorded commit is checked (`State::main_commit`'s doc).
        if !matches!(r, Round::MainAt(_)) {
            let held = prev.unchecked && prev.main_commit.as_deref().is_some_and(|c| !passed.contains(c));
            assert_eq!(next.unchecked, held, "round {i}: an unseen-main round judged a new state");
        }
        // A round that saw `main` says unchecked exactly when that commit has no passing check.
        if let Some(c) = commit_of(&r, POOL) {
            assert_eq!(next.unchecked, !passed.contains(c), "round {i}: unchecked wrong for {c}");
        }

        // At most one line, and none when nothing changed: a line only when the noted
        // problem appeared or changed, or `main` moved to a new unchecked commit.
        if let Some(l) = &line {
            assert_eq!(next.noted, Some(l.kind), "round {i}: the line names the state's problem");
            let moved = l.kind == AuditKind::Unchecked && l.commit != prev.main_commit;
            assert!(Some(l.kind) != prev.noted || moved, "round {i}: a line with nothing changed: {l:?}");
            if l.kind == AuditKind::Unchecked {
                assert_eq!(l.commit.as_deref(), next.main_commit.as_deref(), "round {i}: the line names main's commit");
            }
        }

        well_formed(&ciaudit::metrics(&map(&next))).unwrap_or_else(|e| panic!("round {i}: {e}\n{}", ciaudit::metrics(&map(&next))));
        prev = next;
    }
}
