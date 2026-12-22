//! Which Cargo.lock changes fix a security advisory (the pure part).
//!
//! The approval page shows, next to each Cargo.lock change, the RUSTSEC advisories it
//! fixes. This module does the reading and the deciding, with no I/O: it compares two
//! Cargo.lock texts ([`lock_changes`]), reads RUSTSEC advisory files ([`parse_advisory`]),
//! matches versions against advisory requirement strings ([`version_matches`]) and says
//! which advisories one change fixes ([`fixes`]).
//!
//! Versions follow semver: `MAJOR.MINOR.PATCH`, an optional `-pre` part and an optional
//! `+build` part. The `+build` part is ignored everywhere. There is no `semver` crate here;
//! the rules below are the whole contract.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::collections::BTreeSet;

/// One package's change between two Cargo.lock files.
///
/// `old: None` means the package (at `new`) was added; `new: None` means it (at `old`) was
/// removed; both `Some` means its version changed from `old` to `new`. Never both `None`,
/// and never `old == new`. The version strings are copied exactly from the lock files
/// (including any `+build` part).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockChange {
    pub name: String,
    pub old: Option<String>,
    pub new: Option<String>,
}

/// The changes from the Cargo.lock text `old` to the Cargo.lock text `new`.
///
/// Each text is TOML whose top-level `package` key, if present, is an array of tables,
/// each with a string `name` and a string `version` (other keys such as `source`,
/// `checksum` and `dependencies` are ignored). A text without a `package` key has no
/// packages. `Err` when a text is not TOML, `package` is not an array of tables, an entry
/// lacks a string `name` or `version`, or a version is not a valid version (as
/// [`version_matches`] reads its `v`).
///
/// For each name, the versions are compared as sets of exact strings (an entry listed
/// twice, e.g. from two sources, counts once), and versions on both sides are dropped
/// (unchanged packages are omitted). Of what is left, `O` old and `N` new versions:
/// 1. If `O == 1` and `N == 1`, it is one change `old -> new`.
/// 2. Otherwise versions are paired within a compatibility group: the major number when
///    it is not 0, else `0.minor` when minor is not 0, else `0.0.patch`. A group with
///    exactly one old and one new version is one change `old -> new`.
/// 3. Every version still unpaired is a removal (old side) or an addition (new side).
///
/// The result is sorted by name, then by the change's version (`old`, or `new` for an
/// addition) in version order (not string order: `0.9.0` before `0.10.0`), ties broken by
/// the version string.
pub fn lock_changes(old: &str, new: &str) -> Result<Vec<LockChange>, String> {
    let old_pkgs = parse_lock(old, "old")?;
    let new_pkgs = parse_lock(new, "new")?;
    let empty: &BTreeSet<String> = &BTreeSet::new();
    let mut names: BTreeSet<&String> = BTreeSet::new();
    names.extend(old_pkgs.keys());
    names.extend(new_pkgs.keys());
    let mut out: Vec<LockChange> = Vec::new();
    for name in names {
        let old_vs = old_pkgs.get(name).unwrap_or(empty);
        let new_vs = new_pkgs.get(name).unwrap_or(empty);
        let dropped: BTreeSet<&String> = old_vs.intersection(new_vs).collect();
        let old_only: Vec<&String> = old_vs.iter().filter(|v| !dropped.contains(v)).collect();
        let new_only: Vec<&String> = new_vs.iter().filter(|v| !dropped.contains(v)).collect();
        let mut paired_old = vec![false; old_only.len()];
        let mut paired_new = vec![false; new_only.len()];
        if old_only.len() == 1 && new_only.len() == 1 {
            out.push(change(name, Some(old_only[0]), Some(new_only[0])));
        } else {
            let mut groups: BTreeMap<Vec<u64>, (Vec<usize>, Vec<usize>)> = BTreeMap::new();
            for (i, v) in old_only.iter().enumerate() {
                groups.entry(group_key(&parse_version(v).expect("parse_lock checked every version"))).or_default().0.push(i);
            }
            for (i, v) in new_only.iter().enumerate() {
                groups.entry(group_key(&parse_version(v).expect("parse_lock checked every version"))).or_default().1.push(i);
            }
            for (_, (os, ns)) in groups {
                if os.len() == 1 && ns.len() == 1 {
                    paired_old[os[0]] = true;
                    paired_new[ns[0]] = true;
                    out.push(change(name, Some(old_only[os[0]]), Some(new_only[ns[0]])));
                }
            }
            for (i, v) in old_only.iter().enumerate() {
                if !paired_old[i] {
                    out.push(change(name, Some(*v), None));
                }
            }
            for (i, v) in new_only.iter().enumerate() {
                if !paired_new[i] {
                    out.push(change(name, None, Some(*v)));
                }
            }
        }
    }
    out.sort_by(|a, b| {
        let (an, av, at) = change_key(a);
        let (bn, bv, bt) = change_key(b);
        an.cmp(&bn).then_with(|| ver_cmp(&av, &bv)).then(at.cmp(&bt))
    });
    Ok(out)
}

fn change(name: &str, old: Option<&String>, new: Option<&String>) -> LockChange {
    LockChange { name: name.to_string(), old: old.cloned(), new: new.cloned() }
}

/// The sort key for a change: its name, then the parsed version of `old` (or `new` for an
/// addition), then that version's text.
fn change_key(c: &LockChange) -> (String, Ver, String) {
    let text = c.old.as_deref().unwrap_or_else(|| c.new.as_deref().expect("a change always has a version on one side"));
    (c.name.clone(), parse_version(text).expect("parse_lock checked every version"), text.to_string())
}

/// The compatibility group key: the major when it is not 0, else `0.minor` when the minor
/// is not 0, else `0.0.patch`.
fn group_key(v: &Ver) -> Vec<u64> {
    if v.parts[0] != 0 {
        vec![v.parts[0]]
    } else if v.parts[1] != 0 {
        vec![0, v.parts[1]]
    } else {
        vec![0, 0, v.parts[2]]
    }
}

fn parse_lock(text: &str, side: &str) -> Result<BTreeMap<String, BTreeSet<String>>, String> {
    let table: toml::Table = text.parse().map_err(|e| format!("lock {side} is not TOML: {e}"))?;
    let Some(value) = table.get("package") else { return Ok(BTreeMap::new()) };
    let entries = value.as_array().ok_or_else(|| format!("lock {side}: `package` is not an array"))?;
    let mut map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (i, entry) in entries.iter().enumerate() {
        let t = entry.as_table().ok_or_else(|| format!("lock {side}: package[{i}] is not a table"))?;
        let name = t.get("name").and_then(toml::Value::as_str).ok_or_else(|| format!("lock {side}: package[{i}] lacks a string `name`"))?;
        let version = t.get("version").and_then(toml::Value::as_str).ok_or_else(|| format!("lock {side}: package[{i}] lacks a string `version`"))?;
        parse_version(version).map_err(|e| format!("lock {side}: package[{i}] (`{name}`): {e}"))?;
        map.entry(name.to_string()).or_default().insert(version.to_string());
    }
    Ok(map)
}

/// One RUSTSEC advisory, as read from its file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Advisory {
    /// `[advisory] id`, e.g. `RUSTSEC-2026-0391`.
    pub id: String,
    /// `[advisory] aliases` (CVE and GHSA ids), in file order; empty when absent.
    pub aliases: Vec<String>,
    /// `[advisory] package`: the crate name.
    pub package: String,
    /// `[versions] patched`: requirement strings; a version matching any one is fixed.
    pub patched: Vec<String>,
    /// `[versions] unaffected`: requirement strings; a version matching any one was never
    /// affected. Empty when absent.
    pub unaffected: Vec<String>,
    /// True when `[advisory] withdrawn` is present (the advisory was retracted).
    pub withdrawn: bool,
}

/// Reads a RUSTSEC advisory file (`crates/<name>/RUSTSEC-YYYY-NNNN.md` in advisory-db).
///
/// The file must begin, after any blank lines, with a line that is exactly ```` ```toml ````
/// (trailing spaces and `\r` allowed); the TOML runs up to the next line that is exactly
/// ```` ``` ```` (same allowance); the Markdown after it is ignored. In that TOML:
/// `[advisory]` needs string `id` and `package`, and may have `aliases` (array of strings)
/// and `withdrawn` (any value); `[versions]` needs `patched` (array of strings, may be empty)
/// and may have `unaffected` (array of strings). Other keys and tables are ignored.
///
/// `Err` when the fences are missing, the TOML is malformed, a required key is missing or
/// has the wrong type, or any `patched`/`unaffected` string is not a valid requirement (as
/// [`version_matches`] reads its `req`).
pub fn parse_advisory(text: &str) -> Result<Advisory, String> {
    let lines: Vec<&str> = text.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l)).collect();
    let mut i = 0;
    while i < lines.len() && lines[i].trim().is_empty() {
        i += 1;
    }
    if i >= lines.len() || lines[i].trim_end() != "```toml" {
        return Err("advisory: missing or not-first opening ```toml fence".into());
    }
    let close = lines[i + 1..].iter().position(|l| l.trim_end() == "```").ok_or_else(|| "advisory: closing ``` fence is missing".to_string())?;
    let toml_text = lines[i + 1..i + 1 + close].join("\n");
    let table: toml::Table = toml_text.parse().map_err(|e| format!("advisory: the fenced TOML is malformed: {e}"))?;

    let adv = table.get("advisory").and_then(toml::Value::as_table).ok_or_else(|| "advisory: [advisory] table is missing".to_string())?;
    let id = string_key(adv, "id")?;
    let package = string_key(adv, "package")?;
    let aliases = match adv.get("aliases") {
        None => Vec::new(),
        Some(v) => string_array(v, "[advisory] aliases")?,
    };
    let withdrawn = adv.contains_key("withdrawn");

    let versions = table.get("versions").and_then(toml::Value::as_table).ok_or_else(|| "advisory: [versions] table is missing".to_string())?;
    let patched = req_array(versions.get("patched").ok_or_else(|| "advisory: [versions] patched is missing".to_string())?, "[versions] patched")?;
    let unaffected = match versions.get("unaffected") {
        None => Vec::new(),
        Some(v) => req_array(v, "[versions] unaffected")?,
    };

    Ok(Advisory { id, aliases, package, patched, unaffected, withdrawn })
}

fn string_key(t: &toml::Table, key: &str) -> Result<String, String> {
    t.get(key).and_then(toml::Value::as_str).map(str::to_string).ok_or_else(|| format!("advisory: [{key}] is missing or not a string"))
}

fn string_array(v: &toml::Value, where_: &str) -> Result<Vec<String>, String> {
    let arr = v.as_array().ok_or_else(|| format!("advisory: {where_} is not an array"))?;
    arr.iter().map(|e| e.as_str().map(str::to_string).ok_or_else(|| format!("advisory: {where_} has a non-string entry"))).collect()
}

fn req_array(v: &toml::Value, where_: &str) -> Result<Vec<String>, String> {
    let arr = string_array(v, where_)?;
    for r in &arr {
        parse_req(r).map_err(|e| format!("advisory: {where_}: {e}"))?;
    }
    Ok(arr)
}

/// Whether version `v` meets requirement `req` (the advisory-db syntax).
///
/// `v` is a full version: three numeric parts `MAJOR.MINOR.PATCH`, then optionally `-pre`
/// and `+build`. Numeric parts are ASCII digits that fit in a `u64`, with no leading zero
/// (`0` itself is fine). `pre` is one or more dot-separated identifiers, each non-empty and
/// made of `[0-9A-Za-z-]`. `build` is ignored (`2.1.2+zstd.1.5.7` is `2.1.2`).
///
/// `req` is one or more comparators joined by `,`; all must hold. Each comparator is an
/// operator (`>=`, `<=`, `>`, `<`, `=`, `^`, or none, which means `^`), optional spaces, and
/// a version that may be partial: `MAJOR`, `MAJOR.MINOR`, or a full version as above (a
/// `-pre` only on a full version). Spaces around comparators are ignored.
///
/// Order is semver precedence: numeric parts in turn; a version with a `-pre` is below the
/// same version without one (`1.0.0-alpha < 1.0.0`); pre-releases compare identifier by
/// identifier, all-digit identifiers numerically and below any other identifier, which
/// compare as ASCII; when one list is a prefix of the other, the shorter is lower
/// (`alpha < alpha.1 < alpha.beta < beta < beta.2 < beta.11 < rc.1`). Unlike cargo,
/// pre-releases are not otherwise special: `1.0.0-rc.1` meets `>= 0.9`.
///
/// Comparators on a full version `X` use that order: `>= X`, `> X`, `< X`, `<= X`, and `= X`
/// (equal precedence). On a partial version only the given parts of `v` are compared, as a
/// tuple: `>= 1.2` means (major, minor) >= (1, 2), so `< 1.2` is false for `1.2.0-alpha` and
/// `> 1.2` is false for `1.2.9`, and `= 1.2` means 1.2.anything.
///
/// Caret (`^X` or bare `X`) is cargo's: `>= X` (in the sense above) and `v` keeps X's left-most non-zero part
/// and everything before it, of the parts given: `^1.2.3` is >= 1.2.3 with major 1;
/// `^0.2.3` is >= 0.2.3 with 0.2; `^0.0.3` is >= 0.0.3 with 0.0.3; `^1.2` is >= 1.2 with
/// major 1; `^1` is major 1; `^0.0` is 0.0.anything; `^0` is major 0. So `^1.2.3` does not
/// match `2.0.0-alpha`, and `^0.2.3` does not match `0.3.0`.
///
/// `Err` on any malformed `v` or `req` (empty, an empty comparator such as `1.0,`, an
/// unknown operator such as `~` or `*`, a bad version).
pub fn version_matches(req: &str, v: &str) -> Result<bool, String> {
    let ver = parse_version(v)?;
    for c in parse_req(req)? {
        if !comparator_holds(&c, &ver) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The ids of the advisories that `change` fixes, sorted and without duplicates.
///
/// An advisory counts only when its `package` equals `change.name` and it is not
/// `withdrawn`. A version is *affected* when it matches none of `patched` and none of
/// `unaffected` (so an advisory with both empty affects every version). Then:
/// - a version change fixes the advisory when `old` is affected and `new` is not;
/// - a removal fixes it when `old` is affected;
/// - an addition never fixes anything.
///
/// The ids reported are `id`, never `aliases`. An advisory with a version or requirement
/// that does not parse is left out (never claim a fix that cannot be shown). Never panics.
pub fn fixes(change: &LockChange, advisories: &[Advisory]) -> Vec<String> {
    let Some(old) = &change.old else { return Vec::new() };
    let mut out = Vec::new();
    for a in advisories {
        if a.package != change.name || a.withdrawn {
            continue;
        }
        if a.patched.iter().any(|r| parse_req(r).is_err()) || a.unaffected.iter().any(|r| parse_req(r).is_err()) {
            continue;
        }
        let old_v = match parse_version(old) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let was_affected = !any_req_holds(&a.patched, &old_v) && !any_req_holds(&a.unaffected, &old_v);
        if !was_affected {
            continue;
        }
        match &change.new {
            None => out.push(a.id.clone()),
            Some(new) => match parse_version(new) {
                Ok(v) if any_req_holds(&a.patched, &v) || any_req_holds(&a.unaffected, &v) => {
                    out.push(a.id.clone());
                }
                _ => {}
            },
        }
    }
    out.sort();
    out.dedup();
    out
}

fn any_req_holds(reqs: &[String], v: &Ver) -> bool {
    reqs.iter().any(|r| parse_req(r).is_ok_and(|cs| cs.iter().all(|c| comparator_holds(c, v))))
}

// ---- version and requirement machinery --------------------------------------------------

/// A full version: three numeric parts plus an optional pre-release. Build metadata is
/// checked but discarded.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Ver {
    parts: [u64; 3],
    pre: Option<Vec<PreId>>,
}

/// One pre-release identifier: all-digit (numeric) or alphanumeric. Numeric identifiers
/// sort below alphanumeric ones; numeric ones compare by digit count then bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
enum PreId {
    Num { len: usize, s: String },
    Alpha(String),
}

/// Semver precedence: numeric parts in turn; a pre-release is below the same version
/// without one; pre-release identifiers compare identifier by identifier, the shorter of
/// two lists being lower when one is a prefix of the other.
fn ver_cmp(a: &Ver, b: &Ver) -> Ordering {
    a.parts.cmp(&b.parts).then_with(|| match (&a.pre, &b.pre) {
        (None, None) => Ordering::Equal,
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (Some(x), Some(y)) => {
            for (x, y) in x.iter().zip(y.iter()) {
                let o = pre_id_cmp(x, y);
                if o != Ordering::Equal {
                    return o;
                }
            }
            x.len().cmp(&y.len())
        }
    })
}

fn pre_id_cmp(a: &PreId, b: &PreId) -> Ordering {
    match (a, b) {
        (PreId::Num { len: la, s: sa }, PreId::Num { len: lb, s: sb }) => (la, sa).cmp(&(lb, sb)),
        (PreId::Num { .. }, PreId::Alpha(_)) => Ordering::Less,
        (PreId::Alpha(_), PreId::Num { .. }) => Ordering::Greater,
        (PreId::Alpha(sa), PreId::Alpha(sb)) => sa.cmp(sb),
    }
}

/// Parse a full version: `MAJOR.MINOR.PATCH`, optional `-pre`, optional `+build`.
fn parse_version(v: &str) -> Result<Ver, String> {
    let (num_pre, build) = match v.split_once('+') {
        Some((a, b)) => (a, Some(b)),
        None => (v, None),
    };
    let (num, pre) = match num_pre.split_once('-') {
        Some((a, b)) => (a, Some(b)),
        None => (num_pre, None),
    };
    let parts = parse_num_triplet(num)?;
    let pre = pre.map(|p| parse_id_list(p, "pre-release")).transpose()?;
    if let Some(b) = build {
        parse_id_list(b, "build metadata")?;
    }
    Ok(Ver { parts, pre })
}

/// Parse the three numeric parts `A.B.C` (ASCII digits, no leading zero, fit in a `u64`).
fn parse_num_triplet(s: &str) -> Result<[u64; 3], String> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 3 {
        return Err(format!("version `{s}` is not MAJOR.MINOR.PATCH"));
    }
    Ok([parse_num_part(parts[0])?, parse_num_part(parts[1])?, parse_num_part(parts[2])?])
}

fn parse_num_part(s: &str) -> Result<u64, String> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("version part `{s}` is not numeric"));
    }
    if s.len() > 1 && s.starts_with('0') {
        return Err(format!("version part `{s}` has a leading zero"));
    }
    s.parse::<u64>().map_err(|_| format!("version part `{s}` does not fit in a u64"))
}

/// Parse one or more dot-separated identifiers of `[0-9A-Za-z-]`; empty pieces are an error.
fn parse_id_list(s: &str, what: &str) -> Result<Vec<PreId>, String> {
    s.split('.')
        .map(|p| {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                return Err(format!("{what} `{s}` has a bad identifier"));
            }
            if p.bytes().all(|b| b.is_ascii_digit()) { Ok(PreId::Num { len: p.len(), s: p.to_string() }) } else { Ok(PreId::Alpha(p.to_string())) }
        })
        .collect()
}

/// One comparator of a requirement: operator plus a (possibly partial) version.
#[derive(Debug)]
struct Comparator {
    op: Op,
    version: ReqVersion,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Ge,
    Gt,
    Le,
    Lt,
    Eq,
    Caret,
}

/// A version inside a requirement: full, or partial (1 or 2 numeric parts, no pre).
#[derive(Debug, Clone)]
enum ReqVersion {
    Full(Ver),
    Partial { parts: [u64; 2], n: u8 },
}

/// Parse a requirement: one or more comparators joined by `,`.
fn parse_req(req: &str) -> Result<Vec<Comparator>, String> {
    let mut comps = Vec::new();
    for piece in req.split(',') {
        let piece = piece.trim();
        if piece.is_empty() {
            return Err(format!("requirement `{req}` has an empty comparator"));
        }
        let (op, rest) = if let Some(r) = piece.strip_prefix(">=") {
            (Op::Ge, r)
        } else if let Some(r) = piece.strip_prefix("<=") {
            (Op::Le, r)
        } else if let Some(r) = piece.strip_prefix('>') {
            (Op::Gt, r)
        } else if let Some(r) = piece.strip_prefix('<') {
            (Op::Lt, r)
        } else if let Some(r) = piece.strip_prefix('=') {
            (Op::Eq, r)
        } else if let Some(r) = piece.strip_prefix('^') {
            (Op::Caret, r)
        } else {
            (Op::Caret, piece)
        };
        let rest = rest.trim();
        if rest.is_empty() {
            return Err(format!("requirement `{req}` has no version after the operator"));
        }
        let version = parse_req_version(rest)?;
        comps.push(Comparator { op, version });
    }
    Ok(comps)
}

/// Parse a requirement version: `MAJOR`, `MAJOR.MINOR` (no pre) or a full version.
fn parse_req_version(s: &str) -> Result<ReqVersion, String> {
    let (num_pre, build) = match s.split_once('+') {
        Some((a, b)) => (a, Some(b)),
        None => (s, None),
    };
    let (num, pre) = match num_pre.split_once('-') {
        Some((a, b)) => (a, Some(b)),
        None => (num_pre, None),
    };
    let n: Vec<&str> = num.split('.').collect();
    if n.len() > 3 {
        return Err(format!("version `{s}` has too many numeric parts"));
    }
    if n.iter().any(|p| p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit())) {
        return Err(format!("version `{s}` has a non-numeric part"));
    }
    if n.iter().any(|p| p.len() > 1 && p.starts_with('0')) {
        return Err(format!("version `{s}` has a leading zero"));
    }
    if n.len() == 3 {
        let ver = Ver {
            parts: [
                n[0].parse().map_err(|_| format!("version `{s}` does not fit in a u64"))?,
                n[1].parse().map_err(|_| format!("version `{s}` does not fit in a u64"))?,
                n[2].parse().map_err(|_| format!("version `{s}` does not fit in a u64"))?,
            ],
            pre: pre.map(|p| parse_id_list(p, "pre-release")).transpose()?,
        };
        if let Some(b) = build {
            parse_id_list(b, "build metadata")?;
        }
        Ok(ReqVersion::Full(ver))
    } else {
        if pre.is_some() {
            return Err(format!("version `{s}`: a pre-release is only allowed on a full version"));
        }
        let mut parts = [0; 2];
        for (i, p) in n.iter().enumerate() {
            parts[i] = p.parse().map_err(|_| format!("version `{s}` does not fit in a u64"))?;
        }
        Ok(ReqVersion::Partial { parts, n: n.len() as u8 })
    }
}

/// Whether one comparator holds for a parsed full version.
fn comparator_holds(c: &Comparator, v: &Ver) -> bool {
    match &c.version {
        ReqVersion::Full(x) => match c.op {
            Op::Ge => ver_cmp(v, x) != Ordering::Less,
            Op::Gt => ver_cmp(v, x) == Ordering::Greater,
            Op::Le => ver_cmp(v, x) != Ordering::Greater,
            Op::Lt => ver_cmp(v, x) == Ordering::Less,
            Op::Eq => ver_cmp(v, x) == Ordering::Equal,
            Op::Caret => keep_part_holds(x, v) && ver_cmp(v, x) != Ordering::Less,
        },
        ReqVersion::Partial { parts: x, n } => {
            let vp = &v.parts[..*n as usize];
            let xp = &x[..*n as usize];
            let cmp = vp.cmp(xp);
            match c.op {
                Op::Ge => cmp != Ordering::Less,
                Op::Gt => cmp == Ordering::Greater,
                Op::Le => cmp != Ordering::Greater,
                Op::Lt => cmp == Ordering::Less,
                Op::Eq => cmp == Ordering::Equal,
                Op::Caret => cmp != Ordering::Less && caret_keeps(v, xp, *n),
            }
        }
    }
}

/// For a full caret version `x`: `v` keeps `x`'s left-most non-zero part (or all parts when
/// they are all zero) and everything before it.
fn keep_part_holds(x: &Ver, v: &Ver) -> bool {
    let given: [u64; 3] = x.parts;
    let n: u8 = 3;
    caret_keeps(v, &given, n)
}

/// The keep-part check over `n` given parts `given` (the caret rule, full or partial).
fn caret_keeps(v: &Ver, given: &[u64], n: u8) -> bool {
    let vparts = &v.parts[..n as usize];
    let nz = given.iter().position(|&p| p != 0);
    let bound = match nz {
        Some(i) => i + 1,
        None => n as usize,
    };
    vparts[..bound] == given[..bound]
}
