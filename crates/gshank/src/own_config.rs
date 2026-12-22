//! gshank's own config, `config.toml` in its config folder (hidden from every sandbox): the
//! sandbox's toolchain and how a check gets the machine (the own lock, or a memory
//! lease from a lease program), and how big the check caches may grow. One parser for the whole file, refusing unknown keys at
//! every level; a missing file means no sandbox toolchain and the own lock.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Today's heavy-lock file, used when `[machine] heavy_lock` is unset.
const DEFAULT_HEAVY_LOCK: &str = "/var/lib/machine-lock/heavy";
/// The check unit's memory cap with the own lock; a lease may not ask for more.
pub const UNIT_CAP: u64 = 20 << 30;
/// The check store's cap and idle time when `[cache]` doesn't set them (40G and
/// 3 days let 11 projects' caches reach ~440G of a 937G build host).
const DEFAULT_CACHE_MAX: &str = "15G";
const DEFAULT_IDLE_DAYS: u64 = 1;

#[derive(Debug, Clone, PartialEq)]
pub struct OwnConfig {
    pub toolchain: Option<String>,
    pub machine: Machine,
    pub heavy_lock: PathBuf,
    pub cache: Cache,
}

/// How big the check store's project folders may grow (`cache.rs`).
#[derive(Debug, Clone, PartialEq)]
pub struct Cache {
    pub max_bytes: u64,
    pub idle_days: u64,
}

/// How a check gets the machine.
#[derive(Debug, Clone, PartialEq)]
pub enum Machine {
    /// Greenshank's own lock file, one check at a time.
    Own,
    /// A memory lease for each build and test step, from a lease program.
    Lease(Lease),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Lease {
    pub program: PathBuf,
    /// The program's file name: it prints `<name>: admitted` and runs steps in `<name>-….scope`.
    pub name: String,
    pub class: String,
    /// The default size, as written (the lease program's syntax) and in bytes.
    pub mem: (String, u64),
    pub max_wait: String,
    /// Sizes by repo key, as `sandbox.toml` keys its entries.
    pub repo_mem: BTreeMap<String, (String, u64)>,
}

impl Lease {
    /// The size a repo's checks ask for: its `repo_mem` entry, else the default.
    pub fn mem_for(&self, key: Option<&Path>) -> &(String, u64) {
        key.and_then(|k| k.to_str()).and_then(|k| self.repo_mem.get(k)).unwrap_or(&self.mem)
    }
}

impl Machine {
    /// What the run record says (`"own"`, or `"lease <class> <size>"`).
    pub fn label(&self, key: Option<&Path>) -> String {
        match self {
            Machine::Own => "own".into(),
            Machine::Lease(l) => format!("lease {} {}", l.class, l.mem_for(key).0),
        }
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    toolchain: Option<String>,
    machine: Option<RawMachine>,
    lease: Option<RawLease>,
    cache: Option<RawCache>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCache {
    max_size: Option<String>,
    idle_days: Option<u64>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMachine {
    lock: Option<String>,
    heavy_lock: Option<PathBuf>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLease {
    program: Option<PathBuf>,
    class: Option<String>,
    mem: Option<String>,
    max_wait: Option<String>,
    #[serde(default)]
    repo_mem: BTreeMap<String, String>,
}

/// Parse the file's text (`None`: there is none). `path` names it in refusals.
pub fn parse(text: Option<&str>, path: &Path) -> Result<OwnConfig, String> {
    let shown = |e: &str| e.chars().map(|c| if gshank_core::text::is_invisible(c) { '?' } else { c }).collect::<String>();
    let raw: Raw = match text {
        Some(t) => toml::from_str(t).map_err(|e| format!("{} is not valid: {}", path.display(), shown(&e.to_string())))?,
        None => Raw { toolchain: None, machine: None, lease: None, cache: None },
    };
    let (lock, heavy) = match raw.machine {
        Some(m) => (m.lock, m.heavy_lock),
        None => (None, None),
    };
    let heavy_lock = heavy.unwrap_or_else(|| PathBuf::from(DEFAULT_HEAVY_LOCK));
    if !heavy_lock.is_absolute() {
        return Err(format!("{}: [machine] heavy_lock must be an absolute path", path.display()));
    }
    let section = raw.lease;
    let machine = match lock.as_deref() {
        None | Some("own") => {
            if section.is_some() {
                return Err(format!("{}: [lease] is set but [machine] lock isn't \"lease\"", path.display()));
            }
            Machine::Own
        }
        Some("lease") => {
            let s = section.unwrap_or(RawLease { program: None, class: None, mem: None, max_wait: None, repo_mem: BTreeMap::new() });
            let size = |what: &str, v: &str| -> Result<(String, u64), String> {
                let b = parse_size(v).ok_or_else(|| format!("{}: {what} {} is not a size like 6G", path.display(), shown(v)))?;
                if b > UNIT_CAP {
                    return Err(format!("{}: {what} {} is over the check unit's 20G cap", path.display(), shown(v)));
                }
                Ok((v.to_string(), b))
            };
            // 4G unless the file says more (measured peaks 0.2-2.6G; two
            // 12G asks never fit the 21G pool). A project user's `build` lease is up to 12G.
            let mem = size("mem", s.mem.as_deref().unwrap_or("4G"))?;
            let max_wait = s.max_wait.unwrap_or_else(|| "1800s".into());
            if !is_duration(&max_wait) {
                return Err(format!("{}: max_wait {} is not a duration like 1800s", path.display(), shown(&max_wait)));
            }
            let name_ok = |v: &str| !v.is_empty() && v.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-@".contains(&b));
            let class = s.class.unwrap_or_else(|| "build".into());
            if !name_ok(&class) {
                return Err(format!("{}: class {} is not a class name", path.display(), shown(&class)));
            }
            let mut repo_mem = BTreeMap::new();
            for (k, v) in &s.repo_mem {
                repo_mem.insert(k.clone(), size(&format!("repo_mem for {}", shown(k)), v)?);
            }
            let program = match s.program {
                Some(p) => p,
                None => return Err(format!("{}: lock = \"lease\" needs program = \"<the lease program's full path>\" in [lease]", path.display())),
            };
            if !program.is_absolute() {
                return Err(format!("{}: [lease] program must be a full path", path.display()));
            }
            let name = program.file_name().and_then(|n| n.to_str()).filter(|n| name_ok(n)).map(str::to_string);
            let name = name.ok_or_else(|| format!("{}: [lease] program {} has no usable file name", path.display(), shown(&program.display().to_string())))?;
            Machine::Lease(Lease { program, name, class, mem, max_wait, repo_mem })
        }
        Some(other) => return Err(format!("{}: [machine] lock {} is neither \"own\" nor \"lease\"", path.display(), shown(other))),
    };
    let (max_size, idle_days) = raw.cache.map(|c| (c.max_size, c.idle_days)).unwrap_or((None, None));
    let max_size = max_size.unwrap_or_else(|| DEFAULT_CACHE_MAX.into());
    let max_bytes =
        parse_size(&max_size).filter(|b| *b >= 1 << 30).ok_or_else(|| format!("{}: [cache] max_size {} is not a size of 1G or more", path.display(), shown(&max_size)))?;
    let idle_days = idle_days.unwrap_or(DEFAULT_IDLE_DAYS);
    if idle_days == 0 {
        return Err(format!("{}: [cache] idle_days must be 1 or more", path.display()));
    }
    Ok(OwnConfig { toolchain: raw.toolchain, machine, heavy_lock, cache: Cache { max_bytes, idle_days } })
}

/// A binary size as the lease program writes it: digits, then an optional K, M, G or T.
fn parse_size(v: &str) -> Option<u64> {
    let (n, unit) = match v.char_indices().find(|(_, c)| !c.is_ascii_digit()) {
        Some((i, _)) => (&v[..i], &v[i..]),
        None => (v, ""),
    };
    let n: u64 = n.parse().ok()?;
    let shift = match unit {
        "" => 0,
        "K" => 10,
        "M" => 20,
        "G" => 30,
        "T" => 40,
        _ => return None,
    };
    n.checked_mul(1u64 << shift).filter(|b| *b > 0)
}

/// Whole seconds or milliseconds, as the lease program takes them.
fn is_duration(v: &str) -> bool {
    let digits = v.strip_suffix("ms").or_else(|| v.strip_suffix('s'));
    digits.is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const P: &str = "/home/agent/.config/gshank/config.toml";

    fn p() -> &'static Path {
        Path::new(P)
    }

    #[test]
    fn no_file_means_no_toolchain_and_the_own_lock_at_todays_heavy_path() {
        let c = parse(None, p()).unwrap();
        assert_eq!(c, OwnConfig { toolchain: None, machine: Machine::Own, heavy_lock: DEFAULT_HEAVY_LOCK.into(), cache: Cache { max_bytes: 15 << 30, idle_days: 1 } });
        let c = parse(Some("[cache]\nmax_size = \"1T\"\nidle_days = 7\n"), p()).unwrap();
        assert_eq!(c.cache, Cache { max_bytes: 1 << 40, idle_days: 7 });
        assert_eq!(parse(Some("toolchain = \"1.98.1-x86_64-unknown-linux-gnu\"\n"), p()).unwrap().toolchain.as_deref(), Some("1.98.1-x86_64-unknown-linux-gnu"));
    }

    #[test]
    fn the_lease_setting_has_defaults_and_sizes_by_repo() {
        let c = parse(Some("[machine]\nlock = \"lease\"\n\n[lease]\nprogram = \"/opt/pool/bin/memlease\"\n\n[lease.repo_mem]\n\"/home/agent/big/.git\" = \"16G\"\n"), p()).unwrap();
        let Machine::Lease(l) = &c.machine else { panic!("{c:?}") };
        assert_eq!((l.class.as_str(), l.max_wait.as_str()), ("build", "1800s"));
        assert_eq!(l.mem, ("4G".to_string(), 4 << 30));
        assert_eq!((l.program.as_path(), l.name.as_str()), (Path::new("/opt/pool/bin/memlease"), "memlease"));
        assert_eq!(l.mem_for(Some(Path::new("/home/agent/big/.git"))).1, 16 << 30);
        assert_eq!(l.mem_for(Some(Path::new("/home/agent/evil/.git"))).1, 4 << 30, "another repo gets the default");
        assert_eq!(l.mem_for(None).1, 4 << 30);
        assert_eq!(c.machine.label(Some(Path::new("/home/agent/big/.git"))), "lease build 16G");
        assert_eq!(Machine::Own.label(None), "own");
    }

    #[test]
    fn bad_settings_are_refused_naming_them() {
        for (text, want) in [
            ("other = 1\n", "unknown field"),
            ("[machine]\nlock = \"own\"\nspeed = 1\n", "unknown field"),
            ("[machine]\nlock = \"lease\"\n[lease]\nmemory = \"6G\"\n", "unknown field"),
            ("[machine]\nlock = \"theirs\"\n", "neither"),
            ("[lease]\nmem = \"6G\"\n", "lock isn't"),
            ("[machine]\nlock = \"lease\"\n", "needs program"),
            ("[machine]\nlock = \"lease\"\n[lease]\nmem = \"6G\"\n", "needs program"),
            ("[machine]\nlock = \"lease\"\n[lease]\nprogram = \"memlease\"\n", "full path"),
            ("[machine]\nlock = \"lease\"\n[lease]\nprogram = \"/\"\n", "no usable file name"),
            ("[machine]\nlock = \"lease\"\n[lease]\nprogram = \"/opt/a b\"\n", "no usable file name"),
            ("[machine]\nlock = \"lease\"\n[lease]\nprogram = \"/opt/pool/bin/memlease\"\nmem = \"6GB\"\n", "not a size"),
            ("[machine]\nlock = \"lease\"\n[lease]\nprogram = \"/opt/pool/bin/memlease\"\nmem = \"0G\"\n", "not a size"),
            ("[machine]\nlock = \"lease\"\n[lease]\nprogram = \"/opt/pool/bin/memlease\"\nmem = \"21G\"\n", "20G cap"),
            ("[machine]\nlock = \"lease\"\n[lease]\nprogram = \"/opt/pool/bin/memlease\"\n[lease.repo_mem]\n\"/r/.git\" = \"64G\"\n", "20G cap"),
            ("[machine]\nlock = \"lease\"\n[lease]\nprogram = \"/opt/pool/bin/memlease\"\nmax_wait = \"30m\"\n", "not a duration"),
            ("[machine]\nlock = \"lease\"\n[lease]\nprogram = \"/opt/pool/bin/memlease\"\nslice = \"work.slice\"\n", "unknown field"),
            ("[machine]\nlock = \"lease\"\n[lease]\nprogram = \"/opt/pool/bin/memlease\"\nclass = \"a b\"\n", "not a class"),
            ("[machine]\nheavy_lock = \"relative/heavy\"\n", "absolute"),
            ("[cache]\nmax_size = \"512M\"\n", "1G or more"),
            ("[cache]\nmax_size = \"lots\"\n", "1G or more"),
            ("[cache]\nidle_days = 0\n", "1 or more"),
            ("[cache]\nkeep = 1\n", "unknown field"),
        ] {
            let e = parse(Some(text), p()).unwrap_err();
            assert!(e.contains(want) && e.contains(P), "{text:?}: {e}");
        }
    }

    #[test]
    fn sizes_and_durations_take_the_lease_programs_syntax() {
        assert_eq!(parse_size("512M"), Some(512 << 20));
        assert_eq!(parse_size("1T"), Some(1 << 40));
        assert_eq!(parse_size("4096"), Some(4096));
        for bad in ["", "G", "6g", "6.5G", "-1G", "6 G", "99999999999999999999T"] {
            assert_eq!(parse_size(bad), None, "{bad:?}");
        }
        assert!(is_duration("1800s") && is_duration("500ms"));
        assert!(!is_duration("s") && !is_duration("30m") && !is_duration("1.5s"));
    }

    #[test]
    fn a_key_that_is_not_a_plain_path_uses_the_default_mem() {
        use std::os::unix::ffi::OsStrExt;
        let c = parse(Some("[machine]\nlock = \"lease\"\n\n[lease]\nprogram = \"/opt/pool/bin/memlease\"\n\n[lease.repo_mem]\n\"/home/agent/big/.git\" = \"16G\"\n"), p()).unwrap();
        let Machine::Lease(l) = &c.machine else { panic!("{c:?}") };
        // A key that is not valid UTF-8 cannot match any entry: the default.
        let odd = std::ffi::OsStr::from_bytes(b"/home/\xff/.git");
        assert_eq!(l.mem_for(Some(Path::new(odd))).1, 4 << 30, "a non-path key gets the default");
        // With no key at all, the label names the default size.
        assert_eq!(c.machine.label(Some(Path::new(odd))), "lease build 4G");
    }

    #[test]
    fn a_heavy_lock_may_be_moved_but_only_to_an_absolute_path() {
        let c = parse(Some("[machine]\nheavy_lock = \"/var/lock/gshank-heavy\"\n"), p()).unwrap();
        assert_eq!(c.heavy_lock, PathBuf::from("/var/lock/gshank-heavy"));
        // The machine stays the own lock when only the heavy lock moved.
        assert_eq!(c.machine, Machine::Own);
    }

    #[test]
    fn the_cache_edges_and_a_lone_key_keep_the_other_default() {
        let c = parse(Some("[cache]\nmax_size = \"1G\"\n"), p()).unwrap();
        assert_eq!(c.cache, Cache { max_bytes: 1 << 30, idle_days: 1 });
        let e = parse(Some("[cache]\nmax_size = \"1023M\"\n"), p()).unwrap_err();
        assert!(e.contains("1G or more") && e.contains(P), "{e}");
        assert_eq!(parse(Some("[cache]\nmax_size = \"2T\"\n"), p()).unwrap().cache.max_bytes, 2 << 40);
        let c = parse(Some("[cache]\nidle_days = 365\n"), p()).unwrap();
        assert_eq!(c.cache, Cache { max_bytes: 15 << 30, idle_days: 365 });
        // Only one key: the other keeps its default. (The `max_size`-only and `idle_days`-only
        // cases above are those two directions.)
        let c = parse(Some("[machine]\nlock = \"lease\"\n\n[lease]\nprogram = \"/opt/pool/bin/memlease\"\n\n[cache]\nmax_size = \"1T\"\nidle_days = 7\n"), p()).unwrap();
        assert!(matches!(c.machine, Machine::Lease(_)), "{c:?}");
        assert_eq!(c.cache, Cache { max_bytes: 1 << 40, idle_days: 7 });
    }

    #[test]
    fn a_repo_mem_size_that_cannot_be_right_is_refused_naming_the_repo() {
        for (size, want) in [("6GB", "not a size"), ("0", "not a size"), ("21G", "20G cap"), ("18446744073709551616G", "not a size")] {
            let text = format!("[machine]\nlock = \"lease\"\n\n[lease]\nprogram = \"/opt/pool/bin/memlease\"\n\n[lease.repo_mem]\n\"/r/.git\" = \"{size}\"\n");
            let e = parse(Some(&text), p()).unwrap_err();
            assert!(e.contains(want) && e.contains("repo_mem for") && e.contains(P), "{size:?}: {e}");
        }
    }

    #[test]
    fn the_old_lease_spelling_is_refused() {
        // The old spelling (the lease program's own name for the lock and the section) went in v0.3.34.
        for text in ["[machine]\nlock = \"pool\"\n", "[machine]\nlock = \"lease\"\n[lease]\nprogram = \"/x/m\"\n[pool]\nmem = \"4G\"\n"] {
            assert!(parse(Some(text), p()).is_err(), "{text:?} accepted");
        }
    }
}
