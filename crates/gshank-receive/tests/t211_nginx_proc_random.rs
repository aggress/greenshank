//! nginx's process files over random names: `parse_stat` reads back the pid, ppid and start
//! time of a randomly built stat text (any name bytes but NUL), never panics on damaged
//! text, and `reload_took` agrees with the module's three rules over random scenarios.

use std::collections::BTreeSet;

use gshank_receive::nginxproc::{Proc, Seen, parse_stat, reload_took};

/// One draw from a xorshift state (the same recipe as gshank-receive's t81 test).
fn draw(x: &mut u64, n: usize) -> usize {
    *x ^= *x << 13;
    *x ^= *x >> 7;
    *x ^= *x << 17;
    (*x % n as u64) as usize
}

/// Name bytes: anything but NUL, biased toward the tricky ones (spaces, `(`, `)`, newline,
/// non-UTF-8).
const NAME_POOL: &[u8] = &[b' ', b'(', b')', b'\n', b'a', b'/', b'n', 0x80, 0xc3, 0xff];

/// A full stat text: `<pid> (<name>)` then 20 space-separated decimal fields, field 1 the
/// ppid and field 19 the starttime.
fn build_stat(xs: &mut u64, pid: u32, ppid: u32, start: u64, name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(pid.to_string().as_bytes());
    out.push(b' ');
    out.push(b'(');
    out.extend_from_slice(name);
    out.push(b')');
    for i in 0..20u32 {
        let f = match i {
            1 => ppid.to_string(),
            19 => start.to_string(),
            _ => (1 + draw(xs, 999)).to_string(),
        };
        out.push(b' ');
        out.extend_from_slice(f.as_bytes());
    }
    out
}

fn random_name(xs: &mut u64, max_len: usize) -> Vec<u8> {
    (0..(1 + draw(xs, max_len))).map(|_| NAME_POOL[draw(xs, NAME_POOL.len())]).collect()
}

/// `parse_stat` reads back what the text was built with, over 5,000 random names and
/// numbers.
#[test]
fn parse_stat_reads_back_random_names_and_numbers() {
    let mut xs: u64 = 0x9e3779b97f4a7c15;
    for i in 0..5000u64 {
        let pid = 1 + draw(&mut xs, 100_000) as u32;
        let ppid = 1 + draw(&mut xs, 100_000) as u32;
        let start = 1 + draw(&mut xs, 1_000_000) as u64;
        let name = random_name(&mut xs, 30);
        let text = build_stat(&mut xs, pid, ppid, start, &name);
        match parse_stat(&text, pid) {
            Ok(p) => assert_eq!(p, Proc { pid, ppid, start }, "stat {i}"),
            Err(e) => panic!("stat {i} refused: {e}; text: {text:?}"),
        }
    }
}

/// Damage: cut short, a field byte made non-numeric, or a number too big. `parse_stat`
/// never panics.
#[test]
fn parse_stat_never_panics_on_damaged_text() {
    let mut xs: u64 = 0x517cc1b727220a95;
    for i in 0..3000u64 {
        let pid = 1 + draw(&mut xs, 100_000) as u32;
        let name = random_name(&mut xs, 12);
        let mut text = build_stat(&mut xs, pid, 42, 7, &name);
        match draw(&mut xs, 3) {
            0 => text.truncate(draw(&mut xs, text.len() + 1)), // cut short
            1 => {
                // One byte inside the fields made non-numeric.
                let close = text.iter().rposition(|b| *b == b')').unwrap() + 1;
                let at = close + draw(&mut xs, text.len() - close);
                text[at] = if draw(&mut xs, 2) == 0 { b'x' } else { b'\n' };
            }
            _ => text.extend_from_slice(format!(" {} \n", "9".repeat(40)).as_bytes()), // out of range
        }
        let _ = parse_stat(&text, pid); // any answer, but no panic
        let _ = i;
    }
}

fn seen(pid: u32, ppid: u32, start: u64, title: &str) -> Seen {
    Seen { proc: Proc { pid, ppid, start }, title: title.into() }
}

/// The module doc's three rules, read plainly.
fn reload_ref(master: Proc, children: &BTreeSet<Proc>, now: &[Seen]) -> Result<bool, String> {
    let masters: Vec<&Seen> = now.iter().filter(|s| s.proc.pid == master.pid).collect();
    if masters.len() != 1 || masters[0].proc.start != master.start {
        return Err("master gone, twice, or a different process".into());
    }
    for c in children {
        let serving = now.iter().any(|s| s.proc.pid == c.pid && s.proc.start == c.start && !s.title.ends_with("is shutting down"));
        if serving {
            return Ok(false);
        }
    }
    Ok(now.iter().any(|s| s.proc.ppid == master.pid && s.proc.pid != master.pid && !children.contains(&s.proc)))
}

/// Over 5,000 random before/after scenarios, `reload_took` agrees with the plain reading of
/// the rules.
#[test]
fn reload_took_matches_its_rules_on_random_scenarios() {
    let mut xs: u64 = 0xc2b2ae3527346c2e;
    for i in 0..5000u64 {
        let master = Proc { pid: 10000 + draw(&mut xs, 9999) as u32, ppid: 1, start: 4500 + draw(&mut xs, 1000) as u64 };
        let mut children = BTreeSet::new();
        let mut now = Vec::new();
        for _ in 0..draw(&mut xs, 5) {
            let w = Proc { pid: 20000 + draw(&mut xs, 9999) as u32, ppid: master.pid, start: 5000 + draw(&mut xs, 1000) as u64 };
            children.insert(w);
            match draw(&mut xs, 3) {
                0 => {} // gone
                1 => now.push(seen(w.pid, w.ppid, w.start, "nginx: worker process")),
                _ => now.push(seen(w.pid, w.ppid, w.start, "nginx: worker process is shutting down")),
            }
        }
        for _ in 0..draw(&mut xs, 4) {
            now.push(seen(30000 + draw(&mut xs, 9999) as u32, master.pid, 6000 + draw(&mut xs, 1000) as u64, "nginx: worker process"));
        }
        match draw(&mut xs, 4) {
            0 => {} // master gone
            1 => now.push(seen(master.pid, 1, master.start, "nginx: master process")),
            2 => now.push(seen(master.pid, 1, master.start, "nginx: master process")),
            _ => now.push(seen(master.pid, 1, master.start + 1, "nginx: master process")), // replaced
        }
        if draw(&mut xs, 2) == 0 {
            now.push(seen(40000 + draw(&mut xs, 9999) as u32, 1 + draw(&mut xs, 9999) as u32, 7000 + draw(&mut xs, 1000) as u64, "other"));
        }

        let got = reload_took(master, &children, &now).map_err(|_| ());
        assert_eq!(got, reload_ref(master, &children, &now).map_err(|_| ()), "scenario {i}; now {now:?}");
    }
}
