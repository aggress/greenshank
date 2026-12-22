//! t219 — the unit readers on damaged `systemctl show` text: for each
//! `tests/fixtures/show-*.txt`, cut it at every line end and make 1,000 copies with random
//! bytes changed or lines duplicated; feed each to `moduleenv::environment_files`,
//! `modulecheck::unit_pass_keys_set` and `modulecheck::unit_env_keys_set`, and random text
//! to `moduleenv::last_pass`, `moduleenv::health_port`, `moduleenv::in_unit_cgroup` and
//! `moduleenv::is_work_dir_of`. Nothing panics, and a cut-short fixture never yields an
//! entry the whole fixture does not (a reader never invents one). Byte-damaged copies that
//! stop being UTF-8 are skipped: every reader takes `&str`.

use gshank_receive::modulecheck::{unit_env_keys_set, unit_pass_keys_set};
use gshank_receive::moduleenv::{environment_files, health_port, in_unit_cgroup, is_work_dir_of, last_pass};

/// The example program's env-only keys (a module env's `env_only`).
fn keys() -> Vec<String> {
    ["MON_METRICS_URL", "MON_BIND", "MON_DATA_DIR", "MON_PUBLIC_URL", "MON_METRICS_AUTH_FILE"].map(String::from).to_vec()
}

fn draw(x: &mut u64, n: usize) -> usize {
    *x ^= *x << 13;
    *x ^= *x >> 7;
    *x ^= *x << 17;
    (*x % n.max(1) as u64) as usize
}

fn word(x: &mut u64, pool: &str, len: usize) -> String {
    (0..len).map(|_| pool.as_bytes()[draw(x, pool.len())] as char).collect()
}

fn fixtures() -> Vec<(String, String)> {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let mut out = vec![];
    for e in std::fs::read_dir(&dir).expect("the fixtures folder is in the repo") {
        let e = e.expect("a fixture entry");
        let name = e.file_name().to_string_lossy().into_owned();
        if name.starts_with("show-") && name.ends_with(".txt") {
            out.push((name, std::fs::read_to_string(e.path()).expect("the fixture is plain text")));
        }
    }
    out
}

#[test]
fn damaged_show_text_never_panics_and_cuts_give_subsets() {
    let mut x: u64 = 0x51ed270b59d81a85;
    for (name, text) in fixtures() {
        assert!(!text.is_empty(), "{name} is empty");
        let whole_ef = environment_files(&text);
        let whole_pk = unit_pass_keys_set(&text, &keys());
        let whole_evk = unit_env_keys_set(&text, &keys());

        // 1. Cut at every line end: whatever survives must already be in the whole.
        let mut cuts = vec![0usize];
        for chunk in text.split_inclusive('\n') {
            cuts.push(*cuts.last().unwrap() + chunk.len());
        }
        for (i, c) in cuts.iter().enumerate() {
            let sub = &text[..*c];
            for p in environment_files(sub) {
                assert!(whole_ef.iter().any(|w| w == &p), "{name} cut {i}: invented {p:?}");
            }
            for k in unit_pass_keys_set(sub, &keys()) {
                assert!(whole_pk.iter().any(|w| w == &k), "{name} cut {i}: invented {k:?}");
            }
            for k in unit_env_keys_set(sub, &keys()) {
                assert!(whole_evk.iter().any(|w| w == &k), "{name} cut {i}: invented {k:?}");
            }
        }

        // 2. 1,000 damaged copies: random bytes changed or lines duplicated.
        let lines: Vec<String> = text.lines().map(str::to_string).collect();
        for _ in 0..1000 {
            let damaged: String = if draw(&mut x, 2) == 0 {
                let mut b = text.as_bytes().to_vec();
                for _ in 0..1 + draw(&mut x, 4) {
                    let pos = draw(&mut x, b.len().max(1));
                    if !b.is_empty() {
                        b[pos] = draw(&mut x, 256) as u8;
                    }
                }
                match String::from_utf8(b) {
                    Ok(s) => s,
                    Err(_) => continue, // not UTF-8: the readers take &str
                }
            } else {
                let mut l = lines.clone();
                for _ in 0..1 + draw(&mut x, 3) {
                    let pos = draw(&mut x, l.len());
                    l.insert(pos + 1, l[pos].clone());
                }
                let mut s = l.join("\n");
                s.push('\n');
                s
            };
            // Must not panic.
            let _ = environment_files(&damaged);
            let _ = unit_pass_keys_set(&damaged, &keys());
            let _ = unit_env_keys_set(&damaged, &keys());
        }
    }
}

/// The plain reading of `last_pass`: the first `mon_last_pass_timestamp_seconds ` line
/// (the first one, even if a later line is better), its value a finite number, in whole
/// seconds; a first line whose value is not a finite number gives `None`.
fn ref_last_pass(metrics: &str) -> Option<i64> {
    metrics.lines().find_map(|l| l.strip_prefix("mon_last_pass_timestamp_seconds ")).and_then(|v| v.trim().parse::<f64>().ok()).filter(|v| v.is_finite()).map(|v| v as i64)
}

/// The plain reading of `health_port`.
fn ref_health_port(url: &str) -> Option<u16> {
    url.strip_prefix("http://127.0.0.1:")
        .and_then(|r| r.strip_suffix("/healthz"))
        .filter(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|p| p.parse::<u16>().ok())
        .filter(|p| *p > 0)
}

/// The plain reading of `in_unit_cgroup`: the unit cgroup must be under `/system.slice/`,
/// and a `0::<path>` line must match it to the end.
fn ref_in_cgroup(cgroup_text: &str, unit_cgroup: &str) -> bool {
    unit_cgroup.starts_with("/system.slice/") && cgroup_text.lines().any(|l| l.strip_prefix("0::").is_some_and(|p| p.trim_end() == unit_cgroup))
}

/// The plain reading of `is_work_dir_of`: `module-<env>-<digits>` exactly.
fn ref_is_work_dir(name: &str, env: &str) -> bool {
    name.strip_prefix("module-").and_then(|r| r.strip_prefix(env)).and_then(|r| r.strip_prefix('-')).is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
}

#[test]
fn random_text_matches_the_plain_reading() {
    let mut x: u64 = 0x7d4a8e1c3b6f2e90;

    // last_pass over 2,000 metrics texts.
    const VALUES: [&str; 9] = ["1731000000", "1731000000.75", "-3.5", "1e300", "nan", "inf", "abc", "", " 12 "];
    const OTHER: [&str; 4] = ["mon_other_metric 1", "# a comment", "", "x y z"];
    for _ in 0..2000 {
        let mut t = String::new();
        for _ in 0..draw(&mut x, 9) {
            if draw(&mut x, 3) == 0 {
                t.push_str(&format!("mon_last_pass_timestamp_seconds {}\n", VALUES[draw(&mut x, VALUES.len())]));
            } else {
                t.push_str(&format!("{}\n", OTHER[draw(&mut x, OTHER.len())]));
            }
        }
        assert_eq!(last_pass(&t, "mon_last_pass_timestamp_seconds"), ref_last_pass(&t), "last_pass: {t:?}");
    }

    // health_port over 5,000 urls.
    const PORTS: [&str; 8] = ["8080", "0", "65536", "08080", "", "1a", " 1", "1 "];
    const HOSTS: [&str; 6] = ["http://127.0.0.1:", "http://127.0.0.2:", "https://127.0.0.1:", "http://[::1]:", "ftp://127.0.0.1:", "http://127.0.0.1:80"];
    const TAILS: [&str; 6] = ["/healthz", "/health", "/healthz/x", "/healthz?x=1", "/HEALTHZ", "healthz"];
    for _ in 0..5000 {
        let url = if draw(&mut x, 5) == 0 {
            let len = 5 + draw(&mut x, 25);
            word(&mut x, "abcdefgijklmnp:/.0123456789", len)
        } else {
            format!("{}{}{}", HOSTS[draw(&mut x, HOSTS.len())], PORTS[draw(&mut x, PORTS.len())], TAILS[draw(&mut x, TAILS.len())])
        };
        let got = health_port(&url);
        let want = ref_health_port(&url);
        assert_eq!(got.ok(), want, "health_port: {url:?}");
    }

    // in_unit_cgroup over 5,000 pairs.
    const CGROUPS: [&str; 6] =
        ["0::/system.slice/mon.service", "0::/system.slice/mon.service   ", "0::/user.slice/user-1000.slice/app.slice/mon.service", "12:cpu:/system.slice/mon.service", "0::", ""];
    const UNITS: [&str; 5] =
        ["/system.slice/mon.service", "/system.slice/gshank-apply@x.service", "/user.slice/user-1000.slice/mon.service", "/system.slice/", "system.slice/mon.service"];
    for _ in 0..5000 {
        let mut t = String::new();
        for _ in 0..draw(&mut x, 6) {
            t.push_str(&format!("{}\n", CGROUPS[draw(&mut x, CGROUPS.len())]));
        }
        let uc = UNITS[draw(&mut x, UNITS.len())];
        assert_eq!(in_unit_cgroup(&t, uc), ref_in_cgroup(&t, uc), "in_unit_cgroup: {t:?} {uc:?}");
    }

    // is_work_dir_of over 5,000 pairs.
    const NAMES: [&str; 10] = ["module-x-123", "module-x-123extra", "module-x-", "module-x-01", "module-x--1", "x-1", "module-app-2-7", "module-x-12a", "module-", "module-x-"];
    const ENVS: [&str; 5] = ["x", "app", "app-2", "x-2", ""];
    for _ in 0..5000 {
        let name = if draw(&mut x, 4) == 0 {
            let len = 3 + draw(&mut x, 12);
            word(&mut x, "abcxyz-0123", len)
        } else {
            String::from(NAMES[draw(&mut x, NAMES.len())])
        };
        let env = ENVS[draw(&mut x, ENVS.len())];
        assert_eq!(is_work_dir_of(&name, env), ref_is_work_dir(&name, env), "is_work_dir_of: {name:?} {env:?}");
    }

    // The key readers over 2,000 texts of the five env-only key names in any shape:
    // they never invent a name outside the set, and each name appears at most once.
    let ks = keys();
    let pool: Vec<&str> = ks.iter().map(String::as_str).collect();
    for _ in 0..2000 {
        let mut t = String::new();
        for _ in 0..draw(&mut x, 8) {
            let k = pool[draw(&mut x, pool.len())];
            t.push_str(&format!("PassEnvironment={k} {k}\nEnvironment=\"{k}=v {k}\" x=1\n"));
        }
        let pk = unit_pass_keys_set(&t, &keys());
        let evk = unit_env_keys_set(&t, &keys());
        for k in pk.iter().chain(evk.iter()) {
            assert!(keys().contains(k), "invented {k:?}: {t:?}");
        }
        let mut seen = std::collections::HashSet::new();
        assert!(pk.iter().all(|k| seen.insert(k.clone())), "a name twice in unit_pass_keys_set: {t:?}");
        let mut seen = std::collections::HashSet::new();
        assert!(evk.iter().all(|k| seen.insert(k.clone())), "a name twice in unit_env_keys_set: {t:?}");
    }
}
