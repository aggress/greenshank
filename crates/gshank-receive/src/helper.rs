//! The root helper's verbs for the detached deploy (docs/receiver-wiring.md v3). The
//! `gshank-recv-helper` binary parses its arguments and calls these; everything that
//! doesn't need root is here and tested.
//!
//! Each verb re-reads `envs.toml`, takes only an env name and a release folder name from
//! its caller, and reads everything else from root-owned files or the machine itself.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use serde::Deserialize;

use crate::Refused;
use crate::hookcmd::{HookName, RunAs};
use crate::privileged::{self, Accounts};
use crate::settings::{EnvSettings, Settings, UnitAction};

/// The file every release folder holds: what the release is (written at unpack from the
/// approved statement, or by hand for a hand-placed release).
pub const MANIFEST: &str = ".gshank-release.json";

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub release: String,
    pub commit: String,
    #[serde(default)]
    pub migrates: bool,
    #[serde(default)]
    pub hand_placed: bool,
    /// The approved statement overrode the machine's own lock: a healthy deploy clears it.
    #[serde(default)]
    pub hotfix: bool,
}

/// A release folder name: one plain name, as unpack makes them.
pub fn plain_folder(name: &str) -> bool {
    (1..=160).contains(&name.len()) && name.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric()) && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-+".contains(&b))
}

/// `<app_dir>/releases/<name>`, after checking `name`.
pub fn release_dir(e: &EnvSettings, name: &str) -> Result<PathBuf, Refused> {
    if !plain_folder(name) {
        return Err(Refused(format!("{name:?} is not a release folder name")));
    }
    Ok(e.app_dir.join("releases").join(name))
}

/// Read a release folder's manifest, without following links, at most 4 KB.
pub fn read_manifest(dir: &Path) -> Result<Manifest, Refused> {
    use std::io::Read;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::fs::OpenOptionsExt;
    let p = dir.join(MANIFEST);
    // The release folder itself is opened without following a link, then the manifest is
    // opened inside it: a release folder that is a symlink (to another env's release) is refused.
    let d = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dir)
        .map_err(|e| Refused(format!("{}: {e} (a release folder must be a real folder)", dir.display())))?;
    let name = std::ffi::CString::new(MANIFEST).map_err(|_| Refused("bad manifest name".into()))?;
    let fd = unsafe { libc::openat(d.as_raw_fd(), name.as_ptr(), libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(Refused(format!("{}: {}", p.display(), std::io::Error::last_os_error())));
    }
    // SAFETY: openat just returned this descriptor, and nothing else owns it.
    let f = unsafe { std::fs::File::from_raw_fd(fd) };
    if !f.metadata().map(|m| m.is_file()).unwrap_or(false) {
        return Err(Refused(format!("{} is not a plain file", p.display())));
    }
    let mut text = String::new();
    f.take(4096).read_to_string(&mut text).map_err(|e| Refused(format!("{}: {e}", p.display())))?;
    let m: Manifest = serde_json::from_str(&text).map_err(|e| Refused(format!("{}: {e}", p.display())))?;
    if !plain_folder(&m.release) || !(m.commit.len() == 40 && m.commit.bytes().all(|b| b.is_ascii_hexdigit())) {
        return Err(Refused(format!("{}: release or commit is not plain", p.display())));
    }
    Ok(m)
}

/// Parse `systemctl --version`'s first line: `systemd 259 (…)`.
pub fn parse_systemd_version(text: &str) -> Option<u32> {
    text.lines().next()?.strip_prefix("systemd ")?.split_whitespace().next()?.parse().ok()
}

/// Parse `systemctl show` output for one or more units (blank-line separated) into one map
/// per unit. Repeated keys keep every value, joined by a newline.
pub fn parse_show(text: &str) -> Vec<HashMap<String, String>> {
    let mut out = vec![];
    let mut cur: HashMap<String, String> = HashMap::new();
    for line in text.lines() {
        if line.is_empty() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            cur.entry(k.to_string())
                .and_modify(|x| {
                    x.push('\n');
                    x.push_str(v)
                })
                .or_insert_with(|| v.to_string());
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Run a command (no shell), with a time limit, keeping 1 MB of output.
pub fn run(argv: &[&str], limit: Duration) -> Result<String, Refused> {
    let (prog, args) = argv.split_first().ok_or_else(|| Refused("empty command".into()))?;
    let secs = limit.as_secs().max(1).to_string();
    let mut c = Command::new("/usr/bin/timeout");
    c.args(["--kill-after=10", &secs, prog]).args(args).env_clear().env("PATH", "/usr/bin:/bin").env("LC_ALL", "C");
    let (st, out, err) = crate::run_capped(&mut c, 1 << 20).map_err(|e| Refused(format!("cannot run {prog}: {e}")))?;
    if !st.success() {
        // The program's own last word, not its (long) command line.
        let name = Path::new(prog).file_name().map_or(prog.to_string(), |n| n.to_string_lossy().into_owned());
        let what = if name == "systemd-run" {
            argv.iter().find_map(|a| a.strip_prefix("--unit=")).unwrap_or("a hook").to_string()
        } else {
            format!("{name} {}", args.first().unwrap_or(&""))
        };
        // The last line with text in it, control bytes dropped first. stderr's, or for a hook
        // that reports only on stdout (a module program's doctor, deployment 180) its stdout's: only for
        // systemd-run, since a cut-off `systemctl show` could carry another unit's Environment=.
        let last_of = |s: &str| {
            s.lines().rev().map(|l| l.chars().filter(|c| !c.is_control()).collect::<String>()).find(|l| !l.trim().is_empty()).map(|l| l.chars().take(300).collect::<String>())
        };
        let last = last_of(&err).or_else(|| (name == "systemd-run").then(|| last_of(&out)).flatten()).unwrap_or_default();
        return Err(Refused(format!("{what} failed ({st}): {}", if last.is_empty() { "no message" } else { &last })));
    }
    Ok(out)
}

fn systemctl(args: &[&str], limit: Duration) -> Result<String, Refused> {
    let mut v = vec!["/usr/bin/systemctl"];
    v.extend_from_slice(args);
    run(&v, limit)
}

/// `systemctl show` of one unit, in full, plus what it can't print. On systemd 259 the full show
/// leaves out `LoadCredential=` and `LoadCredentialEncrypted=` altogether (and `-p` prints only
/// `[unprintable]`, set or not), so the unit checks' refusal of them never fired. For a service
/// they are read over D-Bus instead, and added as one line per credential.
pub fn show(unit: &str) -> Result<String, Refused> {
    let mut text = systemctl(&["show", "--", unit], Duration::from_secs(30))?;
    if unit.ends_with(".service") {
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        let path = unit_bus_path(unit);
        // Every property in one busctl call (it was about 23 calls per unit): one JSON line per
        // property, in the order asked; an unknown property fails the whole call.
        let execs: Vec<String> = crate::privileged::COMMAND_KEYS.iter().map(|k| format!("{k}Ex")).collect();
        let mut props: Vec<&str> = vec!["LoadCredential", "LoadCredentialEncrypted"];
        props.extend(DIR_PROPS.iter().chain(LINK_PROPS.iter()).chain(MODE_PROPS.iter()).copied());
        props.extend(execs.iter().map(String::as_str));
        props.extend(IDENTITY_PROPS);
        let mut argv = vec!["/usr/bin/busctl", "--json=short", "get-property", "--", "org.freedesktop.systemd1", &path, "org.freedesktop.systemd1.Service"];
        argv.extend(&props);
        let out = run(&argv, Duration::from_secs(30))?;
        let answers = bus_answers(&props, &out).map_err(|why| Refused(format!("{unit}: {why}")))?;
        let answer = |p: &str| answers.get(p).copied().ok_or_else(|| Refused(format!("{unit}: busctl gave no answer for {p}")));
        for prop in ["LoadCredential", "LoadCredentialEncrypted"] {
            text.push_str(&credential_lines(prop, answer(prop)?)?);
        }
        // The *Directory names, their links and modes, read over D-Bus: the show text prints them
        // raw, so a name or link with a space or line break in it would be misread.
        for prop in DIR_PROPS.iter().chain(LINK_PROPS.iter()).chain(MODE_PROPS.iter()) {
            dir_prop_ok(prop, answer(prop)?).map_err(|why| Refused(format!("{unit}: {why}")))?;
        }
        // The commands, over D-Bus: show prints their arguments raw, so a line break in one could
        // forge a line, or cut `flags=privileged` off its own (challenger round 2, 1 Dec).
        for prop in &execs {
            exec_prop_ok(prop, answer(prop)?).map_err(|why| Refused(format!("{unit}: {why}")))?;
        }
        // LogExtraFields= takes C escapes and show prints it raw, so a `\n` in it forged a
        // `User=` line (challenger round 3, 1 Dec). And, against any raw printer not yet found:
        // who the unit runs as, over D-Bus, must match what the text says.
        let mut bus = std::collections::HashMap::new();
        for prop in IDENTITY_PROPS {
            bus.insert(prop, answer(prop)?.to_string());
        }
        let texts = parse_show(&text);
        let empty = std::collections::HashMap::new();
        let props = texts.first().unwrap_or(&empty);
        identity_ok(props, &bus).map_err(|why| Refused(format!("{unit}: {why}")))?;
    }
    show_lines_ok(&text).map_err(|why| Refused(format!("{unit}: {why}")))?;
    Ok(text)
}

/// busctl's answers to one multi-property `get-property`, by property: exactly one line per
/// property asked, in order, each a JSON object; anything else refuses.
fn bus_answers<'a>(props: &[&'a str], out: &'a str) -> Result<std::collections::HashMap<&'a str, &'a str>, String> {
    let lines: Vec<&str> = out.lines().collect();
    if lines.len() != props.len() {
        return Err(format!("busctl gave {} answers for {} properties", lines.len(), props.len()));
    }
    let mut m = std::collections::HashMap::new();
    for (p, l) in props.iter().zip(lines) {
        if !l.starts_with('{') || !l.ends_with('}') {
            return Err(format!("busctl's answer for {p} isn't one JSON object"));
        }
        if m.insert(*p, l).is_some() {
            return Err(format!("{p} was asked twice"));
        }
    }
    Ok(m)
}

const IDENTITY_PROPS: [&str; 6] = ["LogExtraFields", "User", "Group", "DynamicUser", "SupplementaryGroups", "AmbientCapabilities"];

/// Who the unit runs as, read over D-Bus (`busctl --json=short`), against the show text the
/// checks read: the same `User`, `Group`, `DynamicUser` and `SupplementaryGroups` (a missing line
/// is empty), no ambient capability, and no control byte in `LogExtraFields` (printed raw). Fail
/// closed.
fn identity_ok(props: &std::collections::HashMap<String, String>, bus: &std::collections::HashMap<&str, String>) -> Result<(), String> {
    let read = |prop: &str, ty: &str| -> Result<serde_json::Value, String> {
        let bad = || format!("cannot read {prop} over D-Bus");
        let v: serde_json::Value = serde_json::from_str(bus.get(prop).ok_or_else(bad)?.trim()).map_err(|_| bad())?;
        if v["type"] != ty {
            return Err(bad());
        }
        Ok(v["data"].clone())
    };
    let text = |k: &str| props.get(k).map(String::as_str).unwrap_or("");
    for f in read("LogExtraFields", "aay")?.as_array().ok_or("cannot read LogExtraFields over D-Bus")? {
        for b in f.as_array().ok_or("cannot read LogExtraFields over D-Bus")? {
            let b = b.as_u64().ok_or("cannot read LogExtraFields over D-Bus")?;
            if b < 0x20 || b == 0x7f {
                return Err("LogExtraFields has a line break or other control character".into());
            }
        }
    }
    for k in ["User", "Group"] {
        let v = read(k, "s")?;
        let v = v.as_str().ok_or(format!("cannot read {k} over D-Bus"))?;
        if v != text(k) {
            return Err(format!("{k} over D-Bus ({v:?}) differs from systemctl show ({:?})", text(k)));
        }
    }
    let dynamic = read("DynamicUser", "b")?.as_bool().ok_or("cannot read DynamicUser over D-Bus")?;
    if (if dynamic { "yes" } else { "no" }) != text("DynamicUser") {
        return Err(format!("DynamicUser over D-Bus ({dynamic}) differs from systemctl show ({:?})", text("DynamicUser")));
    }
    let groups = read("SupplementaryGroups", "as")?;
    let groups: Vec<&str> = groups
        .as_array()
        .ok_or("cannot read SupplementaryGroups over D-Bus")?
        .iter()
        .map(|g| g.as_str().ok_or("cannot read SupplementaryGroups over D-Bus"))
        .collect::<Result<_, _>>()?;
    if groups.join(" ") != text("SupplementaryGroups").split_whitespace().collect::<Vec<_>>().join(" ") {
        return Err(format!("SupplementaryGroups over D-Bus ({groups:?}) differs from systemctl show"));
    }
    if read("AmbientCapabilities", "t")?.as_u64() != Some(0) {
        return Err("sets AmbientCapabilities (over D-Bus)".into());
    }
    Ok(())
}

/// An extra layer: every line of one unit's show is `Key=value`, so a value with a line break
/// that leaves a line with no `=` is caught. It can't catch a forged `Key=value` line: the D-Bus
/// reads above check the values known to print raw, and who the unit runs as.
fn show_lines_ok(text: &str) -> Result<(), String> {
    if text.trim_end_matches('\n').lines().any(|l| !l.contains('=')) {
        return Err("systemctl show printed a line that isn't a property (a value with a line break in it?)".into());
    }
    Ok(())
}

/// One `Exec*Ex` property over D-Bus (`a(sasasttttuii)`: path, argv, flags, …): no control
/// character anywhere in a path, argument or flag. Fail closed.
fn exec_prop_ok(prop: &str, out: &str) -> Result<(), String> {
    let bad = || format!("cannot read {prop} over D-Bus");
    let v: serde_json::Value = serde_json::from_str(out.trim()).map_err(|_| bad())?;
    if v["type"] != "a(sasasttttuii)" {
        return Err(bad());
    }
    for cmd in v["data"].as_array().ok_or_else(bad)? {
        let path = cmd[0].as_str().ok_or_else(bad)?;
        let mut words = vec![path];
        for i in [1, 2] {
            for w in cmd[i].as_array().ok_or_else(bad)? {
                words.push(w.as_str().ok_or_else(bad)?);
            }
        }
        if words.iter().any(|w| w.chars().any(char::is_control)) {
            return Err(format!("{prop}: a command of {path:?} has a line break or other control character"));
        }
    }
    Ok(())
}

const DIR_PROPS: [&str; 5] = ["StateDirectory", "RuntimeDirectory", "CacheDirectory", "LogsDirectory", "ConfigurationDirectory"];
const LINK_PROPS: [&str; 4] = ["StateDirectorySymlink", "RuntimeDirectorySymlink", "CacheDirectorySymlink", "LogsDirectorySymlink"];
const MODE_PROPS: [&str; 5] = ["StateDirectoryMode", "RuntimeDirectoryMode", "CacheDirectoryMode", "LogsDirectoryMode", "ConfigurationDirectoryMode"];

/// Folder names as read over D-Bus: every part plain (no whitespace or control character, no
/// empty, `.` or `..` part). Which names a root-installed unit may use is `installed_unit_refusal`'s.
pub fn dir_names_ok(names: &[&str]) -> Result<(), String> {
    let part_ok = |p: &str| !p.is_empty() && p != "." && p != ".." && !p.chars().any(|c| c.is_whitespace() || c.is_control());
    for n in names {
        if !n.split('/').all(part_ok) {
            return Err(format!("{n:?}: not a plain folder name (no spaces, no empty, . or .. parts)"));
        }
    }
    Ok(())
}

/// One *Directory property over D-Bus (`busctl --json=short`), fail closed: plain names
/// (`dir_names_ok`), no link at all, and no mode that lets others (or, under /etc, the group) write.
fn dir_prop_ok(prop: &str, out: &str) -> Result<(), String> {
    let bad = || format!("cannot read {prop} over D-Bus");
    let v: serde_json::Value = serde_json::from_str(out.trim()).map_err(|_| bad())?;
    if DIR_PROPS.contains(&prop) {
        if v["type"] != "as" {
            return Err(bad());
        }
        let names: Vec<&str> = v["data"].as_array().ok_or_else(bad)?.iter().map(|n| n.as_str().ok_or_else(bad)).collect::<Result<_, _>>()?;
        dir_names_ok(&names).map_err(|why| format!("{prop}: {why}"))?;
    } else if LINK_PROPS.contains(&prop) {
        if v["type"] != "a(sst)" {
            return Err(bad());
        }
        for e in v["data"].as_array().ok_or_else(bad)? {
            let (Some(n), Some(link)) = (e[0].as_str(), e[1].as_str()) else { return Err(bad()) };
            if !link.is_empty() {
                return Err(format!("{prop}: {n:?} has a link ({link:?}), which systemd would make as root"));
            }
        }
    } else if MODE_PROPS.contains(&prop) {
        if v["type"] != "u" {
            return Err(bad());
        }
        let m = v["data"].as_u64().ok_or_else(bad)?;
        let no_write = if prop == "ConfigurationDirectoryMode" { 0o022 } else { 0o002 };
        if m & no_write != 0 {
            return Err(format!("{prop}={m:o}: lets others write"));
        }
    } else {
        return Err(bad());
    }
    Ok(())
}

/// A unit's D-Bus object path: each byte but `[A-Za-z0-9]` (and a leading digit) as `_xx`.
fn unit_bus_path(unit: &str) -> String {
    let mut p = String::from("/org/freedesktop/systemd1/unit/");
    for (i, b) in unit.bytes().enumerate() {
        if b.is_ascii_alphabetic() || (b.is_ascii_digit() && i > 0) {
            p.push(b as char);
        } else {
            p.push_str(&format!("_{b:02x}"));
        }
    }
    p
}

/// `busctl --json=short`'s answer for an `a(ss)` credential list, as `show`-style lines. Anything
/// else, or a control character that could forge another line, is refused: fail closed.
fn credential_lines(prop: &str, out: &str) -> Result<String, Refused> {
    let bad = || Refused(format!("cannot read {prop} over D-Bus"));
    let v: serde_json::Value = serde_json::from_str(out.trim()).map_err(|_| bad())?;
    if v["type"] != "a(ss)" {
        return Err(bad());
    }
    let mut lines = String::new();
    for pair in v["data"].as_array().ok_or_else(bad)? {
        let (Some(id), Some(path)) = (pair[0].as_str(), pair[1].as_str()) else { return Err(bad()) };
        if format!("{id}{path}").chars().any(char::is_control) {
            return Err(Refused(format!("{prop} holds a control character")));
        }
        // The check splits ID from path at the first `:`; systemd allows none in an ID.
        if id.contains(':') {
            return Err(Refused(format!("{prop} has an ID with a ':' in it")));
        }
        lines.push_str(&format!("{prop}={id}:{path}\n"));
    }
    Ok(lines)
}

/// The service a timer starts.
pub fn timer_service(timer: &str) -> Result<String, Refused> {
    let s = systemctl(&["show", "-p", "Unit", "--value", "--", timer], Duration::from_secs(30))?;
    let s = s.trim().to_string();
    if !s.ends_with(".service") || s.contains(['/', ' ']) {
        return Err(Refused(format!("{timer} starts {s:?}, not a service")));
    }
    Ok(s)
}

/// The units other than timers that start `service` (`TriggeredBy=`): its sockets and path
/// units. A deploy stops them before the service and starts them again before it, so a client
/// can't start a release mid-deploy: the old one before the switch (with the snapshot and the
/// install's migrations running), or the new one during a rollback's restore.
/// Disabled ones are left as they are: the operator keeps them off, and a deploy neither stops
/// nor starts them. Only for services listed with `action = "restart"`: start() starts no other.
pub fn non_timer_triggers(service: &str) -> Result<Vec<String>, Refused> {
    let s = systemctl(&["show", "-p", "TriggeredBy", "--value", "--", service], Duration::from_secs(30))?;
    let mut out = vec![];
    for t in trigger_names(service, &s)? {
        let state = systemctl(&["show", "-p", "UnitFileState", "--value", "--", &t], Duration::from_secs(30))?;
        if state.trim() != "disabled" {
            out.push(t);
        }
    }
    Ok(out)
}

/// `TriggeredBy=`'s value for `service`, less its timers (the deploy stops listed timers
/// already, and keeps unlisted ones off by the env's check).
pub fn trigger_names(service: &str, value: &str) -> Result<Vec<String>, Refused> {
    let mut out = vec![];
    for t in value.split_whitespace() {
        if t.ends_with(".timer") {
            continue;
        }
        if !(t.ends_with(".socket") || t.ends_with(".path")) || t.contains('/') || t.starts_with('-') {
            return Err(Refused(format!("{service} is started by {t:?}, which a deploy can't stop and start")));
        }
        out.push(t.to_string());
    }
    Ok(out)
}

/// The services an env's units are or start: services as listed, a timer's `Unit=`.
/// Whether `unit` is one of the env's root paths that isn't installed yet (a release adds
/// it, or a rollback took it away again): such a unit is skipped by stop, start, timers and
/// the checks, until it exists.
pub fn absent_root_unit(e: &EnvSettings, unit: &str) -> bool {
    let path = format!("/etc/systemd/system/{unit}");
    e.root_paths.iter().any(|rp| rp.path == path) && systemctl(&["show", "-p", "LoadState", "--value", "--", unit], Duration::from_secs(30)).is_ok_and(|s| s.trim() == "not-found")
}

pub fn env_services(e: &EnvSettings) -> Result<Vec<String>, Refused> {
    let mut out = vec![];
    for u in e.units.iter().filter(|u| !absent_root_unit(e, &u.name)) {
        let s = if u.name.ends_with(".timer") { timer_service(&u.name)? } else { u.name.clone() };
        if !out.contains(&s) {
            out.push(s);
        }
    }
    Ok(out)
}

/// From `systemctl show -p Id,User` over many units: the services whose `User=` resolves to
/// `uid`.
pub fn services_of_uid(acc: &dyn Accounts, shows: &[HashMap<String, String>], uid: u32) -> Vec<String> {
    shows
        .iter()
        .filter(|m| m.get("Id").is_some_and(|i| i.ends_with(".service")))
        .filter(|m| {
            let user = m.get("User").map(String::as_str).unwrap_or("");
            !user.is_empty()
                && match user.parse::<u32>() {
                    Ok(u) => u == uid,
                    Err(_) => acc.by_name(user).ok().flatten().is_some_and(|a| a.uid == uid),
                }
        })
        .filter_map(|m| m.get("Id").cloned())
        .collect()
}

/// Every loaded service on the machine, with its `User=`.
pub fn all_services() -> Result<Vec<HashMap<String, String>>, Refused> {
    let list = systemctl(&["list-units", "--type=service", "--all", "--plain", "--no-legend", "--no-pager"], Duration::from_secs(30))?;
    let names: Vec<&str> = list.lines().filter_map(|l| l.split_whitespace().next()).filter(|n| n.ends_with(".service") && !n.contains('/')).collect();
    let mut out = vec![];
    for chunk in names.chunks(100) {
        let mut args = vec!["show", "-p", "Id,User", "--"];
        args.extend_from_slice(chunk);
        out.extend(parse_show(&systemctl(&args, Duration::from_secs(60))?));
    }
    Ok(out)
}

/// The account a hook runs as, resolved and checked.
pub fn hook_run_as(acc: &dyn Accounts, e: &EnvSettings, hook: HookName) -> Result<RunAs, Refused> {
    let user = hook.settings(e).and_then(|h| h.user.clone()).unwrap_or_else(|| e.app_user.clone());
    if let Some(unit) = user.strip_prefix("unit:") {
        // The unit's own dynamic user: its User=, or the name systemd derives.
        let m = parse_show(&show(unit)?).into_iter().next().unwrap_or_default();
        if m.get("DynamicUser").map(String::as_str) != Some("yes") {
            return Err(Refused(format!("hook.{}: {unit} has no DynamicUser=yes; name its account instead", hook.as_str())));
        }
        let name = m.get("User").filter(|u| !u.is_empty()).cloned().unwrap_or_else(|| privileged::dynamic_user_name(unit).to_string());
        if acc.by_name(&name)?.is_some()
            && let Some(why) = privileged::user_refusal(acc, &name, &e.groups)
        {
            return Err(Refused(format!("hook.{}: {why}", hook.as_str())));
        }
        return Ok(RunAs::Dynamic(name));
    }
    if let Some(why) = privileged::user_refusal_journal(acc, &user, &e.groups, e.journal_reader.as_deref()) {
        return Err(Refused(format!("hook.{}: {why}", hook.as_str())));
    }
    Ok(RunAs::Account(user))
}

/// The root-only checks Accept needs (`check <env>`): every service the env's units are or
/// start, every loaded service running as the env's account, and every hook account.
pub fn check(acc: &dyn Accounts, settings: &Settings, env: &str, all: &[HashMap<String, String>]) -> Result<(), Refused> {
    check_skipping(acc, settings, env, all, &[])
}

/// [`check`], leaving out `skip`: units whose files a release changes, which are checked
/// after root-install instead (Accept only; `start` always checks every unit).
pub fn check_skipping(acc: &dyn Accounts, settings: &Settings, env: &str, all: &[HashMap<String, String>], skip: &[String]) -> Result<(), Refused> {
    let e = settings.env(env)?;
    let app = acc.by_name(&e.app_user)?.ok_or_else(|| Refused(format!("app_user {} does not exist", e.app_user)))?;
    let mut units = env_services(e)?;
    units.retain(|u| !skip.contains(u));
    for s in services_of_uid(acc, all, app.uid) {
        if !units.contains(&s) && !skip.contains(&s) {
            units.push(s);
        }
    }
    privileged::check_units_journal(acc, &units, &e.groups, &e.credentials, e.journal_reader.as_deref(), &|u: &str| show(u))?;
    for u in e.units.iter().filter(|u| u.action == UnitAction::Install && !absent_root_unit(e, &u.name)) {
        let out = systemctl(&["show", "-p", INSTALL_PROPS, "--", &u.name], Duration::from_secs(30))?;
        if let Some(why) = install_refusal(&parse_show(&out).into_iter().next().unwrap_or_default(), u.name.ends_with(".timer")) {
            return Err(Refused(format!("{}: {why}", u.name)));
        }
    }
    for h in [HookName::Preflight, HookName::Install, HookName::Health] {
        hook_run_as(acc, e, h)?;
    }
    Ok(())
}

/// Wait until `f` is true, checking every `step`, for at most `limit`.
pub fn wait_until(limit: Duration, step: Duration, mut f: impl FnMut() -> Result<bool, Refused>) -> Result<bool, Refused> {
    let until = Instant::now() + limit;
    loop {
        if f()? {
            return Ok(true);
        }
        if Instant::now() >= until {
            return Ok(false);
        }
        std::thread::sleep(step);
    }
}

/// The units a deploy stops, in stop order: listed restart and install services in reverse order, each
/// listed timer, and the service behind each listed timer.
pub fn stop_order(e: &EnvSettings, timer_service: &dyn Fn(&str) -> Result<String, Refused>) -> Result<Vec<String>, Refused> {
    let mut out = vec![];
    for u in e.units.iter().rev() {
        if u.name.ends_with(".timer") {
            out.push(u.name.clone());
            out.push(timer_service(&u.name)?);
        } else if u.action != UnitAction::Reload {
            out.push(u.name.clone());
        }
    }
    let mut seen = std::collections::HashSet::new();
    out.retain(|u| seen.insert(u.clone()));
    Ok(out)
}

/// One service's settle facts: (`ActiveState`, `MainPID`, `NRestarts`).
pub fn settle_facts(m: &HashMap<String, String>) -> (String, String, String) {
    let g = |k: &str| m.get(k).cloned().unwrap_or_default();
    (g("ActiveState"), g("MainPID"), g("NRestarts"))
}

/// Whether a service has settled: still active, with the same main process and restart
/// count as when it started.
pub fn settled(first: &(String, String, String), now: &(String, String, String)) -> Result<(), String> {
    if now.0 != "active" {
        return Err(format!("is {} after starting", now.0));
    }
    if now.2 != first.2 {
        return Err(format!("restarted (NRestarts {} → {})", first.2, now.2));
    }
    if now.1 != first.1 {
        return Err(format!("its main process changed ({} → {})", first.1, now.1));
    }
    Ok(())
}

/// The processes that have any of `files` (device, inode) open or mapped, scanning
/// `<proc>/*/fd` and `<proc>/*/maps`. Processes that vanish mid-scan are skipped.
pub fn holders(proc: &Path, files: &[(u64, u64)]) -> Vec<u32> {
    use std::os::unix::fs::MetadataExt;
    let mut out = vec![];
    let Ok(list) = std::fs::read_dir(proc) else { return out };
    for e in list.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else { continue };
        let mut hit = false;
        if let Ok(fds) = std::fs::read_dir(e.path().join("fd")) {
            for fd in fds.flatten() {
                // metadata() follows the fd's link to the open file itself.
                if let Ok(m) = std::fs::metadata(fd.path())
                    && files.contains(&(m.dev(), m.ino()))
                {
                    hit = true;
                    break;
                }
            }
        }
        if !hit && let Ok(maps) = std::fs::read_to_string(e.path().join("maps")) {
            hit = maps.lines().any(|l| {
                let f: Vec<&str> = l.split_whitespace().collect();
                let (Some(dev), Some(ino)) = (f.get(3), f.get(4).and_then(|i| i.parse::<u64>().ok())) else { return false };
                let Some((maj, min)) = dev.split_once(':') else { return false };
                let (Ok(maj), Ok(min)) = (u32::from_str_radix(maj, 16), u32::from_str_radix(min, 16)) else { return false };
                files.contains(&(libc::makedev(maj, min), ino))
            });
        }
        if hit {
            out.push(pid);
        }
    }
    out
}

/// (device, inode) of each state file and sidecar that exists, without following links.
pub fn state_ids(e: &EnvSettings) -> Vec<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let mut out = vec![];
    for p in &e.state {
        for suffix in crate::snapshot::SIDECARS {
            let f = PathBuf::from(format!("{}{suffix}", p.display()));
            if let Ok(m) = std::fs::symlink_metadata(&f)
                && m.is_file()
            {
                out.push((m.dev(), m.ino()));
            }
        }
    }
    out
}

/// `stop <env>`: stop the env's units in stop order (120 s each), then wait up to 90 s until
/// nothing holds a state file open or mapped.
pub fn stop(e: &EnvSettings) -> Result<(), Refused> {
    let mut present = e.clone();
    present.units.retain(|u| !absent_root_unit(e, &u.name));
    for u in stop_order(&present, &|t: &str| timer_service(t))? {
        if present.units.iter().any(|l| l.name == u && l.action == UnitAction::Restart) {
            for t in non_timer_triggers(&u)? {
                systemctl(&["stop", "--", &t], Duration::from_secs(120))?;
            }
        }
        systemctl(&["stop", "--", &u], Duration::from_secs(120))?;
    }
    let ids = state_ids(e);
    if ids.is_empty() {
        return Ok(());
    }
    let mut last = vec![];
    let free = wait_until(Duration::from_secs(90), Duration::from_secs(1), || {
        last = holders(Path::new("/proc"), &ids);
        Ok(last.is_empty())
    })?;
    if !free {
        return Err(Refused(format!("after 90 s, processes {last:?} still have a state file open")));
    }
    Ok(())
}

/// `start <env>`: check the units again, restart the restart services (stopped or not: see below)
/// and reload the reload ones in order, then watch each started service settle for
/// the env's settle time.
pub fn start(acc: &dyn Accounts, settings: &Settings, env: &str) -> Result<(), Refused> {
    let e = settings.env(env)?;
    // A module env's program is started even if its check fails (a timeout, say): it watches
    // the machine, and boot would start it too. The failure is still reported, after.
    let module_check = match &e.module {
        Some(m) => crate::moduleenv::check(acc, settings, e, m).map(|_| ()),
        None => {
            check(acc, settings, env, &all_services()?)?;
            Ok(())
        }
    };
    // Stop, then start: never a plain start, which is a no-op on a unit still running the old
    // release (a module env's stop may have failed or its module been put back, and something
    // outside the deploy may have started it). Its sockets and path units, stopped with it, start
    // in between: the service may need their file descriptors, and stopping it first frees a port
    // a socket would bind.
    let mut started = vec![];
    for u in e.units.iter().filter(|u| u.name.ends_with(".service") && !absent_root_unit(e, &u.name)) {
        match u.action {
            UnitAction::Restart => {
                systemctl(&["stop", "--", &u.name], Duration::from_secs(120))?;
                // All its sockets in one systemctl call, sockets before path units (a path whose
                // condition holds starts the service at once). Still one transaction per unit, but
                // queued back to back, so a client of the first is far less likely to start the
                // service before the last listens (which then refuses: "Socket service already
                // active, refusing"). Sockets that must come up together should Wants= each other,
                // which puts them in one transaction.
                let mut triggers = non_timer_triggers(&u.name)?;
                triggers.sort_by_key(|t| t.ends_with(".path"));
                if !triggers.is_empty() {
                    let mut args = vec!["start", "--"];
                    args.extend(triggers.iter().map(String::as_str));
                    systemctl(&args, Duration::from_secs(60))?;
                }
                systemctl(&["start", "--", &u.name], Duration::from_secs(300))?;
                started.push(u.name.clone());
            }
            UnitAction::Reload => {
                systemctl(&["reload-or-restart", "--", &u.name], Duration::from_secs(300))?;
            }
            UnitAction::Install => {}
        }
    }
    let facts = |u: &str| -> Result<(String, String, String), Refused> {
        let out = systemctl(&["show", "-p", "ActiveState,MainPID,NRestarts", "--", u], Duration::from_secs(30))?;
        Ok(settle_facts(&parse_show(&out).into_iter().next().unwrap_or_default()))
    };
    let first: Vec<(String, (String, String, String))> = started.iter().map(|u| facts(u).map(|f| (u.clone(), f))).collect::<Result<_, _>>()?;
    let until = Instant::now() + Duration::from_secs(e.settle_secs());
    loop {
        for (u, f) in &first {
            settled(f, &facts(u)?).map_err(|why| Refused(format!("{u} {why}")))?;
        }
        if Instant::now() >= until {
            return module_check;
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

const INSTALL_PROPS: &str = "UnitFileState,WantedBy,RequiredBy,BoundBy,UpheldBy,OnFailureOf,OnSuccessOf,TriggeredBy";

/// Why a unit listed with `action = "install"` can't stay off: enabled (so boot starts it),
/// or pulled in by another unit (so starting that one starts it). A service's timer
/// (`TriggeredBy=`) is the one way it may start. None when it stays off.
pub fn install_refusal(m: &HashMap<String, String>, timer: bool) -> Option<String> {
    let state = m.get("UnitFileState").map(String::as_str).unwrap_or("");
    if ["enabled", "enabled-runtime", "linked", "linked-runtime", "alias"].contains(&state) {
        return Some(format!("is listed with action = \"install\" but its unit file is {state}: disable it first"));
    }
    for p in INSTALL_PROPS.split(',').skip(1).filter(|p| timer || *p != "TriggeredBy") {
        if let Some(v) = m.get(p).filter(|v| !v.trim().is_empty()) {
            return Some(format!("is listed with action = \"install\" but {p}={v} would start it"));
        }
    }
    None
}

/// `timers <env>`: start the listed timers, and enable those marked so.
pub fn timers(e: &EnvSettings) -> Result<(), Refused> {
    for u in e.units.iter().filter(|u| u.name.ends_with(".timer") && u.action != UnitAction::Install && !absent_root_unit(e, &u.name)) {
        systemctl(&["start", "--", &u.name], Duration::from_secs(60))?;
        if u.enable {
            systemctl(&["enable", "--", &u.name], Duration::from_secs(60))?;
        }
    }
    Ok(())
}

/// The apply unit for an env.
pub fn apply_unit(env: &str) -> String {
    format!("gshank-apply@{env}.service")
}

/// `preflight|install|health <env> <folder>`: run the release's hook in its sandbox, bound
/// to the env's running apply unit, and return what it printed (64 KB at most).
pub fn hook(acc: &dyn Accounts, settings: &Settings, env: &str, hook: HookName, folder: &str) -> Result<String, Refused> {
    let e = settings.env(env)?;
    let dir = release_dir(e, folder)?;
    let m = read_manifest(&dir)?;
    if !dir.join("deploy").join(format!("{}.sh", hook.as_str())).is_file() {
        // No script: nothing to run. For health, the services' settle watch (in `start`) is
        // the check, and the release is the one its manifest names, so say so: a rollback
        // onto a hand-placed release without a health script still passes.
        return Ok(if hook == HookName::Health { format!("release={} (no health script; its services settled)\n", m.release) } else { String::new() });
    }
    let unit = apply_unit(env);
    if systemctl(&["is-active", "--quiet", "--", &unit], Duration::from_secs(10)).is_err() {
        return Err(Refused(format!("{unit} is not running: hooks run only inside a deploy")));
    }
    let run_as = hook_run_as(acc, e, hook)?;
    let systemd = parse_systemd_version(&systemctl(&["--version"], Duration::from_secs(10))?).unwrap_or(0);
    let r = crate::hookcmd::Run { env_name: env, release_dir: &dir, release: &m.release, commit: &m.commit, apps_root: settings.apps_root(), systemd };
    let mut argv = crate::hookcmd::hook_argv(e, hook, &run_as, &r)?;
    // Bound to the apply unit: stopping the deploy stops the hook.
    let at = argv.iter().position(|a| a == "--").unwrap_or(argv.len());
    argv.insert(at, format!("--property=BindsTo={unit}"));
    argv.insert(at, format!("--property=After={unit}"));
    let hook_unit = format!("gshank-hook-{env}-{}.service", hook.as_str());
    let _ = systemctl(&["stop", "--", &hook_unit], Duration::from_secs(30));
    let _ = systemctl(&["reset-failed", "--", &hook_unit], Duration::from_secs(10));
    let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
    let limit = hook.settings(e).map_or(300, |h| h.timeout_secs()) + 60;
    let out = run(&refs, Duration::from_secs(limit));
    let _ = systemctl(&["stop", "--", &hook_unit], Duration::from_secs(30));
    out.map(|o| o.chars().take(64 * 1024).collect())
}

/// `apply <env> <folder> <seq>`: write the request file from the release's own manifest, and
/// start the apply unit. Refuses if any apply unit is already running.
pub fn apply(settings: &Settings, env: &str, folder: &str, seq: u64, run_dir: &Path) -> Result<(), Refused> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
    let e = settings.env(env)?;
    let dir = release_dir(e, folder)?;
    let m = read_manifest(&dir)?;
    let busy = systemctl(&["list-units", "--plain", "--no-legend", "--state=activating,active,deactivating", "--", "gshank-apply@*"], Duration::from_secs(10))?;
    if !busy.trim().is_empty() {
        return Err(Refused(format!("another deploy is applying on this machine: {}", busy.trim())));
    }
    match std::fs::symlink_metadata(run_dir) {
        Ok(md) if md.is_dir() && md.uid() == 0 && md.mode() & 0o022 == 0 => {}
        Ok(_) => return Err(Refused(format!("{} is not root's own folder", run_dir.display()))),
        Err(_) => std::fs::DirBuilder::new().mode(0o755).create(run_dir).map_err(|err| Refused(format!("{}: {err}", run_dir.display())))?,
    }
    let req = serde_json::json!({ "env": env, "folder": folder, "seq": seq, "release": m.release, "commit": m.commit, "migrates": m.migrates, "hotfix": m.hotfix });
    let path = run_dir.join(format!("{env}.json"));
    let tmp = run_dir.join(format!(".{env}.json.tmp"));
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)
        .map_err(|err| Refused(format!("{}: {err}", tmp.display())))?;
    std::io::Write::write_all(&mut f, req.to_string().as_bytes()).and_then(|()| f.sync_all()).map_err(|err| Refused(format!("{}: {err}", tmp.display())))?;
    std::fs::rename(&tmp, &path).map_err(|err| Refused(format!("{}: {err}", path.display())))?;
    systemctl(&["start", "--", &apply_unit(env)], Duration::from_secs(60))?;
    Ok(())
}

/// Where `gshank-apply-root` stages a confirmed deploy's root files (root's, 0700).
pub const APPLY_ROOT_DIR: &str = "/var/lib/gshank-apply-root";

/// The checks before `root-install`/`root-restore` touch anything (docs/apply-root.md §7):
/// the env's apply unit is running; root's request for it (in `run_dir`, root-written) names
/// this seq as `root_seq`; and the staging folder is root's alone, reached without links.
/// Returns that folder.
pub fn root_gate(env: &str, seq: u64, run_dir: &Path) -> Result<PathBuf, Refused> {
    use std::os::unix::fs::MetadataExt;
    if !plain_folder(env) {
        return Err(Refused(format!("{env:?} is not a plain env name")));
    }
    let unit = apply_unit(env);
    if systemctl(&["is-active", "--quiet", "--", &unit], Duration::from_secs(10)).is_err() {
        return Err(Refused(format!("{unit} isn't running; root files are only installed from inside a deploy")));
    }
    let req = run_dir.join(format!("{env}.json"));
    let md = std::fs::symlink_metadata(&req).map_err(|e| Refused(format!("{}: {e}", req.display())))?;
    if !md.is_file() || md.uid() != 0 {
        return Err(Refused(format!("{} is not a plain file written by root", req.display())));
    }
    let v: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&req).map_err(|e| Refused(format!("{}: {e}", req.display())))?).map_err(|e| Refused(format!("{}: {e}", req.display())))?;
    if v["env"].as_str() != Some(env) || v["seq"].as_u64() != Some(seq) || v["root_seq"].as_u64() != Some(seq) {
        return Err(Refused(format!("root's request for {env} doesn't confirm root files for seq {seq}")));
    }
    let mut dir = PathBuf::from(APPLY_ROOT_DIR);
    for part in ["", env, &seq.to_string()] {
        if !part.is_empty() {
            dir.push(part);
        }
        let md = std::fs::symlink_metadata(&dir).map_err(|e| Refused(format!("{}: {e}", dir.display())))?;
        if !md.is_dir() || md.uid() != 0 || md.mode() & 0o077 != 0 {
            return Err(Refused(format!("{} must be a folder of root's alone (0700)", dir.display())));
        }
    }
    Ok(dir)
}

/// Ignore the signals a caller could send to stop a root verb half way.
pub fn ignore_signals() {
    for sig in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP, libc::SIGQUIT, libc::SIGTSTP, libc::SIGUSR1, libc::SIGUSR2, libc::SIGPIPE] {
        // SAFETY: setting a signal to SIG_IGN is always sound.
        unsafe { libc::signal(sig, libc::SIG_IGN) };
    }
}

/// The child a hang-up or TERM is passed on to (0: none).
static FORWARD_TO: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

extern "C" fn pass_on(sig: libc::c_int) {
    // Ctrl-C and Ctrl-\ reach the child from the terminal itself. A hang-up or TERM may come to
    // this process alone (sudo-rs passes them on to its child only), so it goes on to the child.
    if sig == libc::SIGHUP || sig == libc::SIGTERM {
        let pid = FORWARD_TO.load(std::sync::atomic::Ordering::SeqCst);
        if pid > 0 {
            // SAFETY: kill is async-signal-safe.
            unsafe { libc::kill(pid, sig) };
        }
    }
}

/// While `pid` runs, pass a hang-up or TERM on to it; 0 when it has ended.
pub fn forward_to(pid: u32) {
    FORWARD_TO.store(i32::try_from(pid).unwrap_or(0), std::sync::atomic::Ordering::SeqCst);
}

/// Outlive the terminal's Ctrl-C, Ctrl-\, hang-up and a TERM while a child runs, and wait for it:
/// a handler, unlike SIG_IGN, goes back to the default in the child at exec, so the child still
/// gets them and ends in its own way; a hang-up or TERM is passed on to the child named by
/// [`forward_to`]. SA_RESTART resumes an interrupted wait.
pub fn outlive_signals() {
    for sig in [libc::SIGINT, libc::SIGHUP, libc::SIGTERM, libc::SIGQUIT] {
        // SAFETY: a zeroed sigaction is a valid start; the handler is async-signal-safe (an atomic
        // load and kill), and sigemptyset and sigaction have no other preconditions.
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = pass_on as extern "C" fn(libc::c_int) as libc::sighandler_t;
            sa.sa_flags = libc::SA_RESTART;
            libc::sigemptyset(&mut sa.sa_mask);
            libc::sigaction(sig, &sa, std::ptr::null_mut());
        }
    }
}

/// The env's lock (`<run_dir>/<env>.lock`, root's), held by stop, start and the root verbs
/// so none of them run at once. Waits up to 10 minutes for it.
pub fn env_lock(env: &str, run_dir: &Path) -> Result<std::fs::File, Refused> {
    if !plain_folder(env) {
        return Err(Refused(format!("{env:?} is not a plain env name")));
    }
    lock_in(run_dir, &format!("{env}.lock"), env)
}

/// The machine's own lock (`<run_dir>/.machine.lock`: no env name starts with a dot), held
/// by `apply` around its check that no deploy is running and the start of a new one.
pub fn machine_lock(run_dir: &Path) -> Result<std::fs::File, Refused> {
    lock_in(run_dir, ".machine.lock", "the machine")
}

fn lock_in(run_dir: &Path, file: &str, what: &str) -> Result<std::fs::File, Refused> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    if !run_dir.exists() {
        std::fs::DirBuilder::new().mode(0o755).create(run_dir).map_err(|e| Refused(format!("{}: {e}", run_dir.display())))?;
    }
    {
        use std::os::unix::fs::MetadataExt;
        let md = std::fs::symlink_metadata(run_dir).map_err(|e| Refused(format!("{}: {e}", run_dir.display())))?;
        if !md.is_dir() || md.uid() != 0 || md.mode() & 0o022 != 0 {
            return Err(Refused(format!("{} must be root's folder, not writable by others", run_dir.display())));
        }
    }
    let p = run_dir.join(file);
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&p)
        .map_err(|e| Refused(format!("{}: {e}", p.display())))?;
    let ok = wait_until(Duration::from_secs(600), Duration::from_millis(200), || {
        use std::os::fd::AsRawFd;
        // SAFETY: a valid fd.
        Ok(unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0)
    })?;
    if !ok {
        return Err(Refused(format!("{what}'s lock is still held after 10 minutes")));
    }
    Ok(f)
}

/// The machine, for [`crate::rootinstall`]: systemctl, the receiver's unit checks, and root's
/// own file operations.
pub struct RootMachine<'a> {
    pub acc: &'a dyn Accounts,
}

impl crate::rootinstall::Machine for RootMachine<'_> {
    fn running(&self, unit: &str) -> Result<bool, Refused> {
        // Read systemd's answer, with a limit; only a plain "inactive" or "failed" counts as
        // stopped, and anything unclear is an error.
        let mut cmd = std::process::Command::new("/usr/bin/systemctl");
        cmd.args(["show", "-p", "ActiveState", "--value", "--", unit]).env_clear().env("LC_ALL", "C");
        let (status, out, _) = crate::run_capped(&mut cmd, 4096).map_err(|e| Refused(format!("systemctl: {e}")))?;
        match out.trim() {
            "inactive" | "failed" if status.success() => Ok(false),
            "active" | "activating" | "deactivating" | "reloading" | "refreshing" => Ok(true),
            other => Err(Refused(format!("{unit}: systemd gave no clear state ({other:?})"))),
        }
    }
    fn daemon_reload(&self) -> Result<(), Refused> {
        systemctl(&["daemon-reload"], Duration::from_secs(120)).map(|_| ())
    }
    fn timer_service(&self, timer: &str) -> Result<String, Refused> {
        timer_service(timer)
    }
    fn check_units(&self, e: &EnvSettings, units: &[String]) -> Result<(), Refused> {
        privileged::check_units(self.acc, units, &e.groups, &e.credentials, &|u: &str| show(u))?;
        let app = self.acc.by_name(&e.app_user)?.ok_or_else(|| Refused(format!("app_user {} does not exist", e.app_user)))?;
        // The extra checks, on these units and every service they pull in (the same walk
        // check_units makes).
        let mut todo: Vec<String> = units.to_vec();
        let mut seen = std::collections::BTreeSet::new();
        while let Some(u) = todo.pop() {
            if !seen.insert(u.clone()) {
                continue;
            }
            for props in parse_show(&show(&u)?) {
                if let Some(why) = crate::rootinstall::installed_unit_refusal(&u, &props, &e.app_user, &e.own_dirs, app.uid, Path::new("/")) {
                    return Err(Refused(format!("{u}: {why}")));
                }
                for k in ["Requires", "Requisite", "Wants", "BindsTo", "Upholds", "PartOf", "OnFailure", "OnSuccess", "PropagatesReloadTo", "Triggers"] {
                    for r in props.get(k).map(String::as_str).unwrap_or("").split_whitespace() {
                        if r.ends_with(".service") {
                            todo.push(r.to_string());
                        }
                    }
                }
            }
        }
        Ok(())
    }
    fn gid(&self, group: &str) -> Result<u32, Refused> {
        self.acc.group_by_name(group)?.ok_or_else(|| Refused(format!("group {group} does not exist")))
    }
    fn root_controlled(&self, path: &str) -> Result<bool, Refused> {
        self.acc.root_controlled(path)
    }
    fn chown(&self, f: &std::fs::File, uid: u32, gid: u32) -> Result<(), Refused> {
        std::os::unix::fs::fchown(f, Some(uid), Some(gid)).map_err(|e| Refused(format!("chown: {e}")))
    }
    fn base(&self) -> &Path {
        Path::new("/")
    }
    fn path_dirs(&self) -> Vec<String> {
        ["/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin", "/snap/bin"].map(String::from).to_vec()
    }
    fn user_id(&self, name: &str) -> Result<Option<u32>, Refused> {
        Ok(self.acc.by_name(name)?.map(|a| a.uid))
    }
    fn group_id(&self, name: &str) -> Result<Option<u32>, Refused> {
        self.acc.group_by_name(name)
    }
    fn useradd_defaults(&self) -> Result<(), Refused> {
        for f in ["/etc/default/useradd", "/etc/login.defs"] {
            let text = match std::fs::read_to_string(f) {
                Ok(t) => t,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(Refused(format!("{f}: {e}"))),
            };
            if text.lines().any(mail_spool_yes) {
                return Err(Refused(format!("{f} sets CREATE_MAIL_SPOOL=yes, so a new account would get a mail spool")));
            }
        }
        Ok(())
    }
    fn make_account(&self, line: &crate::rootkinds::AccountLine) -> Result<u32, Refused> {
        use crate::rootkinds::AccountLine;
        let (prog, args): (&str, Vec<String>) = match line {
            AccountLine::User { name, comment, home } => (
                "/usr/sbin/useradd",
                ["--system", "--no-create-home", "--user-group", "--shell", "/usr/sbin/nologin", "--home-dir"]
                    .map(String::from)
                    .into_iter()
                    .chain([home.display().to_string(), "--comment".into(), comment.clone(), "--".into(), name.clone()])
                    .collect(),
            ),
            AccountLine::Group { name } => ("/usr/sbin/groupadd", vec!["--system".into(), "--".into(), name.clone()]),
        };
        let mut cmd = std::process::Command::new(prog);
        cmd.args(&args).env_clear().env("LC_ALL", "C").stdin(std::process::Stdio::null());
        let (status, _, err) = crate::run_capped(&mut cmd, 4096).map_err(|e| Refused(format!("{prog}: {e}")))?;
        if !status.success() {
            return Err(Refused(format!("{prog} failed: {}", gshank_core::rootfile::escape_line(err.trim().as_bytes()))));
        }
        let made = match line {
            AccountLine::User { name, .. } => self.user_id(name)?,
            AccountLine::Group { name } => self.group_id(name)?,
        };
        made.ok_or_else(|| Refused(format!("{prog} said it made the account, but it isn't there")))
    }
    fn remove_account(&self, line: &crate::rootkinds::AccountLine) -> Result<(), Refused> {
        use crate::rootkinds::AccountLine;
        let (prog, name) = match line {
            AccountLine::User { name, .. } => ("/usr/sbin/userdel", name),
            AccountLine::Group { name } => ("/usr/sbin/groupdel", name),
        };
        let mut cmd = std::process::Command::new(prog);
        cmd.args(["--", name]).env_clear().env("LC_ALL", "C").stdin(std::process::Stdio::null());
        let (status, _, err) = crate::run_capped(&mut cmd, 4096).map_err(|e| Refused(format!("{prog}: {e}")))?;
        if status.success() { Ok(()) } else { Err(Refused(format!("{prog} failed: {}", gshank_core::rootfile::escape_line(err.trim().as_bytes())))) }
    }
    fn tmpfiles_create(&self, dest: &str) -> Result<(), Refused> {
        let mut cmd = std::process::Command::new("/usr/bin/systemd-tmpfiles");
        cmd.args(["--create", "--", dest]).env_clear().env("LC_ALL", "C").stdin(std::process::Stdio::null());
        let (status, _, err) = crate::run_capped(&mut cmd, 4096).map_err(|e| Refused(format!("systemd-tmpfiles: {e}")))?;
        if status.success() { Ok(()) } else { Err(Refused(format!("systemd-tmpfiles --create {dest} failed: {}", gshank_core::rootfile::escape_line(err.trim().as_bytes())))) }
    }
    fn link_protection(&self) -> Result<(), Refused> {
        for k in ["protected_hardlinks", "protected_symlinks"] {
            let p = format!("/proc/sys/fs/{k}");
            let v = std::fs::read_to_string(&p).map_err(|e| Refused(format!("{p}: {e}")))?;
            if v.trim() == "0" {
                return Err(Refused(format!("fs.{k} is off, so a tmpfiles run could be led through a link")));
            }
        }
        Ok(())
    }
    fn nginx_ready(&self) -> Result<(), Refused> {
        let state = systemctl(&["show", "-p", "ActiveState", "--value", "--", "nginx.service"], Duration::from_secs(30))?;
        if state.trim() != "active" {
            return Err(Refused(format!("nginx.service is {}, not active", state.trim())));
        }
        self.nginx_test().map_err(|e| Refused(format!("the live nginx config already fails its test, so nothing is changed: {}", e.0)))?;
        // nginx's master (root) opens its logs; a worker that could write the folder could
        // swap a log for a link to any file.
        use std::os::unix::fs::MetadataExt;
        let md = std::fs::symlink_metadata("/var/log/nginx").map_err(|e| Refused(format!("/var/log/nginx: {e}")))?;
        if !md.is_dir() || md.uid() != 0 || md.mode() & 0o022 != 0 {
            return Err(Refused("/var/log/nginx must be a folder of root's that no one else can write (chown root /var/log/nginx; chmod 0755 /var/log/nginx)".into()));
        }
        // Its parent: root's, never writable by others; Ubuntu makes it writable by the
        // `syslog` group (root:syslog 0775), which is allowed and nothing wider (VM rig, 17 Oct).
        let log = std::fs::symlink_metadata("/var/log").map_err(|e| Refused(format!("/var/log: {e}")))?;
        let group_ok = log.mode() & 0o020 == 0 || self.acc.group_name(log.gid())?.as_deref() == Some("syslog");
        if !log.is_dir() || log.uid() != 0 || log.mode() & 0o002 != 0 || !group_ok || !self.acc.root_controlled("/var")? {
            return Err(Refused("/var/log must be root's, writable by no one else but the syslog group".into()));
        }
        // Everything a confirmed reload reads must be readable now, before any file is
        // written (review round 1).
        nginx_master()?;
        Ok(())
    }
    fn nginx_test(&self) -> Result<(), Refused> {
        let mut cmd = std::process::Command::new("/usr/sbin/nginx");
        cmd.args(["-t", "-q"]).env_clear().env("LC_ALL", "C").stdin(std::process::Stdio::null());
        let (status, _, err) = crate::run_capped(&mut cmd, 8192).map_err(|e| Refused(format!("nginx -t: {e}")))?;
        if status.success() { Ok(()) } else { Err(Refused(format!("nginx -t failed: {}", gshank_core::rootfile::escape_line(err.trim().as_bytes())))) }
    }
    fn nginx_reload(&self) -> Result<(), Refused> {
        use crate::nginxproc;
        let (master, children) = nginx_master()?;
        systemctl(&["reload", "--", "nginx.service"], Duration::from_secs(60))?;
        let until = Instant::now() + Duration::from_secs(15);
        loop {
            if nginxproc::reload_took(master, &children, &nginx_seen()?)? {
                return Ok(());
            }
            if Instant::now() > until {
                return Err(Refused("nginx was reloaded but no new workers took over within 15 seconds".into()));
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }
    fn account_check(&self, e: &EnvSettings, line: &crate::rootkinds::AccountLine) -> Result<(), Refused> {
        use crate::rootkinds::AccountLine;
        match line {
            AccountLine::User { name, .. } => {
                if let Some(why) = privileged::user_refusal(self.acc, name, &e.groups) {
                    return Err(Refused(why));
                }
                let uid = self.user_id(name)?.unwrap_or(u32::MAX).to_string();
                for f in ["/etc/subuid", "/etc/subgid"] {
                    let text = match std::fs::read_to_string(f) {
                        Ok(t) => t,
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                        Err(err) => return Err(Refused(format!("{f}: {err}"))),
                    };
                    if text.lines().any(|l| l.split(':').next().is_some_and(|who| who == name || who == uid)) {
                        return Err(Refused(format!("{f} gives {name} a range of ids")));
                    }
                }
                Ok(())
            }
            AccountLine::Group { name } => {
                let gid = self.group_id(name)?.ok_or_else(|| Refused(format!("group {name} isn't there")))?;
                if gid == 0 {
                    return Err(Refused(format!("group {name} has gid 0")));
                }
                if let Some(file) = self.acc.polkit_names(&[name.clone(), gid.to_string()])? {
                    return Err(Refused(format!("the polkit rules in {file} name group {name}")));
                }
                if let Some(file) = self.acc.sudoers_group(name, gid)? {
                    return Err(Refused(format!("{file} names group {name}")));
                }
                Ok(())
            }
        }
    }
}

/// nginx's processes, from its unit's cgroup.
fn nginx_seen() -> Result<Vec<crate::nginxproc::Seen>, Refused> {
    let cgroup = Path::new("/sys/fs/cgroup/system.slice/nginx.service/cgroup.procs");
    let text = std::fs::read_to_string(cgroup).map_err(|e| Refused(format!("{}: {e} (a confirmed reload needs cgroup v2)", cgroup.display())))?;
    crate::nginxproc::read_procs(Path::new("/proc"), &crate::nginxproc::cgroup_pids(&text)?)
}

/// nginx's master and its children now: systemd's MainPID, which must be the pid file's.
fn nginx_master() -> Result<(crate::nginxproc::Proc, std::collections::BTreeSet<crate::nginxproc::Proc>), Refused> {
    let main = crate::nginxproc::master_pid(systemctl(&["show", "-p", "MainPID", "--value", "--", "nginx.service"], Duration::from_secs(30))?.trim())?;
    let pidfile = crate::nginxproc::master_pid(&std::fs::read_to_string("/run/nginx.pid").map_err(|e| Refused(format!("/run/nginx.pid: {e}")))?)?;
    if main != pidfile {
        return Err(Refused(format!("nginx's pid file says {pidfile}, systemd says {main}")));
    }
    crate::nginxproc::snapshot(&nginx_seen()?, main)
}

/// A `CREATE_MAIL_SPOOL` line that says yes (`/etc/default/useradd` uses `=`, login.defs a
/// space).
fn mail_spool_yes(line: &str) -> bool {
    let l = line.trim();
    let Some(rest) = l.strip_prefix("CREATE_MAIL_SPOOL") else { return false };
    rest.trim_start_matches([' ', '\t', '=']).trim().eq_ignore_ascii_case("yes")
}

/// The units whose files the release in `releases/<folder>` changes, from its declared root
/// list against the live files (for Accept's check only; a lie here only defers the check).
pub fn changed_units(e: &EnvSettings, folder: &str) -> Vec<String> {
    let Ok(dir) = release_dir(e, folder) else { return vec![] };
    let Ok(files) = crate::serve::declared_root(&dir) else { return vec![] };
    files
        .iter()
        .filter(|f| std::fs::read(&f.dest).map(|b| crate::applyroot::sha256_hex(&b) != f.sha256).unwrap_or(true))
        .filter_map(|f| crate::rootinstall::affected_unit(&f.dest))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_busctl_call_answers_each_property_in_order() {
        // Real busctl 259 output for `get-property … User LoadCredential DynamicUser`.
        let out = "{\"type\":\"s\",\"data\":\"shop\"}\n{\"type\":\"a(ss)\",\"data\":[]}\n{\"type\":\"b\",\"data\":false}\n";
        let m = bus_answers(&["User", "LoadCredential", "DynamicUser"], out).unwrap();
        assert_eq!(m["User"], "{\"type\":\"s\",\"data\":\"shop\"}");
        assert_eq!(m["DynamicUser"], "{\"type\":\"b\",\"data\":false}");
        // One answer short, one too many, a forged extra line, a property asked twice: refused.
        assert!(bus_answers(&["User", "LoadCredential", "DynamicUser", "Group"], out).unwrap_err().contains("3 answers for 4"));
        assert!(bus_answers(&["User", "LoadCredential"], out).unwrap_err().contains("3 answers for 2"));
        assert!(bus_answers(&["User", "LoadCredential", "DynamicUser"], "{\"type\":\"s\",\"data\":\"shop\"}\nUser=root\n{}\n").unwrap_err().contains("LoadCredential"));
        assert!(bus_answers(&["User", "User"], "{}\n{}\n").unwrap_err().contains("twice"));
    }

    #[test]
    fn credentials_systemctl_show_leaves_out_are_read_from_d_bus() {
        assert_eq!(unit_bus_path("mon-watch.service"), "/org/freedesktop/systemd1/unit/mon_2dwatch_2eservice");
        assert_eq!(unit_bus_path("9x@a.service"), "/org/freedesktop/systemd1/unit/_39x_40a_2eservice");
        // Real busctl 259 output.
        let one = r#"{"type":"a(ss)","data":[["pushover","/etc/mon-watch/pushover"]]}"#;
        assert_eq!(credential_lines("LoadCredential", one).unwrap(), "LoadCredential=pushover:/etc/mon-watch/pushover\n");
        assert_eq!(credential_lines("LoadCredential", r#"{"type":"a(ss)","data":[]}"#).unwrap(), "");
        for bad in
            ["", "Failed to get property", r#"{"type":"s","data":"x"}"#, r#"{"type":"a(ss)","data":[["a"]]}"#, r#"{"type":"a(ss)","data":[["a","/x\nNoNewPrivileges=yes"]]}"#]
        {
            assert!(credential_lines("LoadCredential", bad).is_err(), "{bad}");
        }
        // And the unit check refuses what it adds.
        let all = format!("Id=a.service\n{}", credential_lines("LoadCredential", one).unwrap());
        assert!(all.lines().any(|l| l == "LoadCredential=pushover:/etc/mon-watch/pushover"), "{all}");
    }

    #[test]
    fn sudoers_rules_naming_a_group_are_found() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir(d.path().join("sudoers.d")).unwrap();
        std::fs::write(d.path().join("sudoers"), "root ALL=(ALL) ALL\n%wiki-dbx ALL=(ALL) ALL\n").unwrap();
        assert_eq!(crate::privileged::sudoers_naming_group(d.path(), "wiki-db", 950).unwrap(), None, "a longer name isn't it");
        for rule in [
            "%wiki-db ALL=(ALL) ALL",
            "%:wiki-db ALL=(ALL) ALL",
            "%#950 ALL=(ALL) ALL",
            "User_Alias X = %wiki-db,bob",
            "%WIKI-DB ALL=(ALL) ALL",
            "%wiki\\x2ddb ALL=(ALL) ALL",
            "\"%wiki-db\" ALL=(ALL) ALL",
            "%wiki\\-db ALL=(ALL) ALL",
        ] {
            std::fs::write(d.path().join("sudoers.d/x"), format!("{rule}\n")).unwrap();
            assert!(crate::privileged::sudoers_naming_group(d.path(), "wiki-db", 950).unwrap().is_some(), "{rule}");
        }
        // Includes: only sudoers.d's own (round 2).
        let g = |d: &Path| crate::privileged::sudoers_naming_group(d, "wiki-db", 950);
        std::fs::write(d.path().join("sudoers.d/x"), "@includedir /etc/sudoers.d\n").unwrap();
        std::fs::write(d.path().join("sudoers"), format!("@includedir {}\n", d.path().join("sudoers.d").display())).unwrap();
        assert!(g(d.path()).unwrap_err().0.contains("isn't checked"), "an include of another folder");
        std::fs::write(d.path().join("sudoers.d/x"), "").unwrap();
        assert_eq!(g(d.path()).unwrap(), None, "its own sudoers.d");
        std::fs::write(d.path().join("sudoers"), format!("#includedir {}/\n", d.path().join("sudoers.d").display())).unwrap();
        assert_eq!(g(d.path()).unwrap(), None, "Debian's spelling, with a trailing /");
        // Round 3: links, a continued include, leading zeros, sudo-rs's own file.
        std::fs::write(d.path().join("sudoers"), "").unwrap();
        std::fs::write(d.path().join("elsewhere"), "%wiki-db ALL=(ALL) ALL\n").unwrap();
        std::os::unix::fs::symlink(d.path().join("elsewhere"), d.path().join("sudoers.d/link")).unwrap();
        assert!(g(d.path()).unwrap().is_some(), "a link in sudoers.d");
        std::fs::remove_file(d.path().join("sudoers.d/link")).unwrap();
        for text in ["@include\\\n /etc/other\n", "@includedir\\\n   /etc/other\n", "#include\t/etc/x\n", "#include /etc/other\n"] {
            std::fs::write(d.path().join("sudoers"), text).unwrap();
            assert!(g(d.path()).is_err(), "{text:?}");
        }
        std::fs::write(d.path().join("sudoers"), "# #includes are comments here\n").unwrap();
        assert_eq!(g(d.path()).unwrap(), None, "a comment word");
        for rule in ["%#0950 ALL=(ALL) ALL", "%:#950 ALL=(ALL) ALL"] {
            std::fs::write(d.path().join("sudoers"), format!("{rule}\n")).unwrap();
            assert!(g(d.path()).unwrap().is_some(), "{rule}");
        }
        std::fs::write(d.path().join("sudoers"), "%#9500 ALL=(ALL) ALL\n%#95 ALL=(ALL) ALL\n").unwrap();
        assert_eq!(g(d.path()).unwrap(), None, "other gids");
        std::fs::write(d.path().join("sudoers"), "").unwrap();
        std::fs::write(d.path().join("sudoers-rs"), "%wiki-db ALL=(ALL) ALL\n").unwrap();
        assert!(g(d.path()).unwrap().is_some(), "sudo-rs's file");
        assert!(
            mail_spool_yes("CREATE_MAIL_SPOOL=yes")
                && mail_spool_yes("CREATE_MAIL_SPOOL   YES")
                && !mail_spool_yes("CREATE_MAIL_SPOOL=no")
                && !mail_spool_yes("# CREATE_MAIL_SPOOL=yes")
        );
    }

    #[test]
    fn manifests_are_read_strictly() {
        let d = tempfile::tempdir().unwrap();
        let c = "0123456789abcdef0123456789abcdef01234567";
        std::fs::write(d.path().join(MANIFEST), format!("{{\"release\": \"v38\", \"commit\": \"{c}\", \"hand_placed\": true}}")).unwrap();
        let m = read_manifest(d.path()).unwrap();
        assert_eq!((m.release.as_str(), m.migrates, m.hand_placed), ("v38", false, true));
        for bad in [
            "{\"release\": \"v38\", \"commit\": \"abc\"}".to_string(),
            format!("{{\"release\": \"../x\", \"commit\": \"{c}\"}}"),
            format!("{{\"release\": \"v38\", \"commit\": \"{c}\", \"extra\": 1}}"),
            "x".repeat(5000),
        ] {
            std::fs::write(d.path().join(MANIFEST), &bad).unwrap();
            assert!(read_manifest(d.path()).is_err(), "{bad}");
        }
        std::fs::remove_file(d.path().join(MANIFEST)).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", d.path().join(MANIFEST)).unwrap();
        assert!(read_manifest(d.path()).is_err(), "a link is never followed");
    }

    #[test]
    fn folder_names() {
        for good in ["v38-12", "v38", "2026.10.11-3"] {
            assert!(plain_folder(good), "{good}");
        }
        for bad in ["", ".", "..", "a/b", "-x", "v38 x", ".hidden"] {
            assert!(!plain_folder(bad), "{bad:?}");
        }
    }

    #[test]
    fn real_systemctl_output_is_parsed() {
        assert_eq!(parse_systemd_version("systemd 259 (259.5-0ubuntu3.4)\n+PAM +AUDIT"), Some(259));
        assert_eq!(parse_systemd_version("nonsense"), None);
        let two = "Id=cron.service\nUser=\nDynamicUser=no\n\nId=shop-daemon.service\nUser=shop\nDynamicUser=no\n";
        let v = parse_show(two);
        assert_eq!(v.len(), 2);
        assert_eq!(v[1]["User"], "shop");
        let m = parse_show("ActiveState=active\nSubState=running\nMainPID=5732\nNRestarts=0\n").remove(0);
        assert_eq!(settle_facts(&m), ("active".into(), "5732".into(), "0".into()));
    }

    #[test]
    fn settling() {
        let f = |a: &str, p: &str, n: &str| (a.to_string(), p.to_string(), n.to_string());
        assert!(settled(&f("active", "10", "0"), &f("active", "10", "0")).is_ok());
        assert!(settled(&f("active", "10", "0"), &f("active", "11", "1")).unwrap_err().contains("restarted"));
        assert!(settled(&f("active", "10", "0"), &f("active", "11", "0")).unwrap_err().contains("main process"));
        assert!(settled(&f("active", "10", "0"), &f("failed", "0", "0")).unwrap_err().contains("failed"));
    }

    #[test]
    fn a_services_sockets_and_paths_are_its_triggers_and_timers_are_not() {
        assert_eq!(trigger_names("w.service", "w-a.socket w.timer w-b.socket w.path\n").unwrap(), ["w-a.socket", "w-b.socket", "w.path"]);
        assert!(trigger_names("w.service", "").unwrap().is_empty());
        for bad in ["w.target", "../x.socket", "-x.socket", "w.mount"] {
            let r = trigger_names("w.service", bad).unwrap_err().0;
            assert!(r.contains("can't stop and start"), "{bad}: {r}");
        }
    }

    #[test]
    fn stop_order_reverses_and_includes_timers_and_their_services() {
        let s = Settings::parse(
            "host = \"web1\"\n[env.e]\napp = \"shop\"\napp_dir = \"/services/shop\"\napp_user = \"shop\"\ngated = false\nunits = [\"a.service\", { name = \"b.service\", action = \"reload\" }, { name = \"c.timer\", enable = true }, \"d.service\"]\n",
        )
        .unwrap();
        let order = stop_order(s.env("e").unwrap(), &|t: &str| Ok(t.replace(".timer", ".service"))).unwrap();
        assert_eq!(order, ["d.service", "c.timer", "c.service", "a.service"], "reload units keep running");
    }

    #[test]
    fn install_units_are_stopped_but_install_timers_must_stay_off() {
        let s = Settings::parse(
            "host = \"web1\"\n[env.e]\napp = \"shop\"\napp_dir = \"/services/shop\"\napp_user = \"shop\"\ngated = false\nunits = [\"a.service\", { name = \"p.service\", action = \"install\" }, { name = \"p.timer\", action = \"install\" }]\n",
        )
        .unwrap();
        let order = stop_order(s.env("e").unwrap(), &|t: &str| Ok(t.replace(".timer", ".service"))).unwrap();
        assert_eq!(order, ["p.timer", "p.service", "a.service"], "a deploy stops install units like any other");
        let m = |kv: &[(&str, &str)]| kv.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect::<HashMap<_, _>>();
        for timer in [true, false] {
            assert_eq!(install_refusal(&m(&[("UnitFileState", "disabled"), ("WantedBy", ""), ("RequiredBy", "")]), timer), None);
            assert_eq!(install_refusal(&m(&[("UnitFileState", "static")]), timer), None);
            for st in ["enabled", "enabled-runtime", "linked", "alias"] {
                assert!(install_refusal(&m(&[("UnitFileState", st)]), timer).unwrap().contains(st));
            }
            for p in ["WantedBy", "RequiredBy", "BoundBy", "UpheldBy", "OnFailureOf", "OnSuccessOf"] {
                assert!(install_refusal(&m(&[("UnitFileState", "disabled"), (p, "x.service")]), timer).unwrap().contains(p));
            }
        }
        // A path unit may start a timer; a service's own timer is how it is meant to run.
        assert!(install_refusal(&m(&[("TriggeredBy", "x.path")]), true).unwrap().contains("TriggeredBy"));
        assert_eq!(install_refusal(&m(&[("TriggeredBy", "p.timer")]), false), None);
    }

    #[test]
    fn services_of_an_account() {
        struct A;
        impl Accounts for A {
            fn by_name(&self, n: &str) -> Result<Option<privileged::Account>, Refused> {
                Ok((n == "shop").then(|| privileged::Account { name: "shop".into(), uid: 1001, gid: 1001 }))
            }
            fn by_uid(&self, _: u32) -> Result<Option<privileged::Account>, Refused> {
                Ok(None)
            }
            fn group_ids(&self, _: &privileged::Account) -> Result<Vec<u32>, Refused> {
                Ok(vec![])
            }
            fn group_by_name(&self, _: &str) -> Result<Option<u32>, Refused> {
                Ok(None)
            }
            fn group_name(&self, _: u32) -> Result<Option<String>, Refused> {
                Ok(None)
            }
            fn has_sudo_rules(&self, _: &str) -> Result<bool, Refused> {
                Ok(false)
            }
            fn sudoers_group(&self, _: &str, _: u32) -> Result<Option<String>, Refused> {
                Ok(None)
            }
            fn polkit_names(&self, _: &[String]) -> Result<Option<String>, Refused> {
                Ok(None)
            }
            fn root_controlled(&self, _: &str) -> Result<bool, Refused> {
                Ok(true)
            }
        }
        let shows = parse_show("Id=shop-daemon.service\nUser=shop\n\nId=shop-backup.service\nUser=1001\n\nId=cron.service\nUser=\n\nId=x.socket\nUser=shop\n");
        assert_eq!(services_of_uid(&A, &shows, 1001), ["shop-daemon.service", "shop-backup.service"]);
    }

    #[test]
    fn dir_props_over_dbus_fail_closed() {
        // Real answers from systemd 259, then hostile ones.
        assert!(dir_prop_ok("StateDirectory", r#"{"type":"as","data":["gsq1","gsq2"]}"#).is_ok());
        assert!(dir_prop_ok("StateDirectorySymlink", r#"{"type":"a(sst)","data":[["gsq1","",0]]}"#).is_ok());
        assert!(dir_prop_ok("StateDirectorySymlink", r#"{"type":"a(sst)","data":[["gsq1","",0],["gsq2","lnk",0]]}"#).is_err());
        assert!(dir_prop_ok("StateDirectorySymlink", r#"{"type":"a(sst)","data":[["gsrq22"," ",0]]}"#).is_err());
        assert!(
            dir_prop_ok(
                "StateDirectorySymlink",
                r#"{"type":"a(sst)","data":[["gsrq20","
x20",0]]}"#
            )
            .is_err()
        );
        assert!(dir_prop_ok("StateDirectoryMode", r#"{"type":"u","data":488}"#).is_ok());
        assert!(dir_prop_ok("StateDirectoryMode", r#"{"type":"u","data":511}"#).is_err());
        assert!(dir_prop_ok("ConfigurationDirectoryMode", r#"{"type":"u","data":493}"#).is_ok());
        assert!(dir_prop_ok("ConfigurationDirectoryMode", r#"{"type":"u","data":509}"#).is_err(), "0775 under /etc");
        assert!(dir_prop_ok("StateDirectory", r#"{"type":"as","data":["wiki-index","wiki-index/messages"]}"#).is_ok(), "wiki's, below its own");
        assert!(
            dir_prop_ok("RuntimeDirectory", r#"{"type":"as","data":["systemd/resolve"]}"#).is_ok(),
            "systemd-resolved's: which names may be installed is installed_unit_refusal's"
        );
        assert!(dir_prop_ok("StateDirectory", r#"{"type":"as","data":["a//b","a"]}"#).is_err());
        assert!(dir_prop_ok("StateDirectory", r#"{"type":"as","data":["foo bar"]}"#).is_err());
        assert!(
            dir_prop_ok(
                "StateDirectory",
                r#"{"type":"as","data":["a
b"]}"#
            )
            .is_err()
        );
        assert!(dir_prop_ok("StateDirectory", r#"{"type":"as","data":[".."]}"#).is_err());
        assert!(dir_prop_ok("StateDirectory", r#"{"type":"s","data":"x"}"#).is_err());
        assert!(dir_prop_ok("StateDirectory", "not json").is_err());
        assert!(dir_prop_ok("SomethingElse", r#"{"type":"as","data":[]}"#).is_err());
    }

    #[test]
    fn exec_commands_over_dbus_have_no_line_breaks() {
        let ok = r#"{"type":"a(sasasttttuii)","data":[["/bin/echo",["/bin/echo","a"],["privileged"],0,0,0,0,0,0,0]]}"#;
        assert!(exec_prop_ok("ExecStartPreEx", ok).is_ok(), "flags are unit_check's");
        let forged = r#"{"type":"a(sasasttttuii)","data":[["/bin/echo",["/bin/echo","a
XForged=1"],["privileged"],0,0,0,0,0,0,0]]}"#;
        assert!(exec_prop_ok("ExecStartPreEx", forged).is_err());
        assert!(exec_prop_ok("ExecStartEx", r#"{"type":"a(sasasttttuii)","data":[]}"#).is_ok());
        assert!(exec_prop_ok("ExecStartEx", r#"{"type":"a(sasbttttuii)","data":[]}"#).is_err());
        assert!(exec_prop_ok("ExecStartEx", "x").is_err());
    }

    #[test]
    fn identity_over_dbus_must_match_the_text() {
        let bus = |lef: &str, user: &str, dynamic: &str, groups: &str, amb: &str| {
            std::collections::HashMap::from([
                ("LogExtraFields", format!(r#"{{"type":"aay","data":{lef}}}"#)),
                ("User", format!(r#"{{"type":"s","data":"{user}"}}"#)),
                ("Group", r#"{"type":"s","data":""}"#.to_string()),
                ("DynamicUser", format!(r#"{{"type":"b","data":{dynamic}}}"#)),
                ("SupplementaryGroups", format!(r#"{{"type":"as","data":{groups}}}"#)),
                ("AmbientCapabilities", format!(r#"{{"type":"t","data":{amb}}}"#)),
            ])
        };
        let text = |s: &str| parse_show(s).into_iter().next().unwrap_or_default();
        let ok = text("User=wiki\nDynamicUser=no\nSupplementaryGroups=a b\n");
        assert!(identity_ok(&ok, &bus("[[65,61,120]]", "wiki", "false", r#"["a","b"]"#, "0")).is_ok());
        // The round-3 forgery: LogExtraFields="A=x\nUser=wiki" on a unit with no User= (root).
        let forged = text("LogExtraFields=A=x\nUser=wiki\nDynamicUser=no\n");
        assert!(identity_ok(&forged, &bus("[[65,61,120,10,85,115,101,114,61,112,104,108]]", "", "false", "[]", "0")).is_err());
        assert!(identity_ok(&forged, &bus("[]", "", "false", "[]", "0")).is_err(), "the User check alone catches it");
        assert!(identity_ok(&ok, &bus("[]", "wiki", "true", r#"["a","b"]"#, "0")).is_err());
        assert!(identity_ok(&ok, &bus("[]", "wiki", "false", r#"["a"]"#, "0")).is_err());
        assert!(identity_ok(&ok, &bus("[]", "wiki", "false", r#"["a","b"]"#, "1024")).is_err());
        let mut b = bus("[]", "wiki", "false", r#"["a","b"]"#, "0");
        b.insert("User", r#"{"type":"as","data":[]}"#.into());
        assert!(identity_ok(&ok, &b).is_err(), "wrong type");
        b.remove("User");
        assert!(identity_ok(&ok, &b).is_err(), "missing");
    }

    /// A VM rig's real-systemd check of the unit folder rules, as root in
    /// a throwaway VM: each unit there is checked as check_units does, and must pass or be refused.
    #[test]
    #[ignore = "VM rig only: as root, against units a rig installs"]
    fn vm_rig_unit_checks() {
        use crate::privileged::{self, Accounts};
        let acc = privileged::System;
        let app = acc.by_name("rigapp").unwrap().expect("the rig makes rigapp");
        let mut fails = 0;
        for line in std::fs::read_to_string("/root/r131-cases").unwrap().lines() {
            let (u, want) = line.split_once(' ').unwrap();
            let r = privileged::check_units(&acc, &[u.to_string()], &[], &[], &|x: &str| show(x)).and_then(|_| {
                for props in parse_show(&show(u)?) {
                    if let Some(why) = crate::rootinstall::installed_unit_refusal(u, &props, "rigapp", &["rigextra".to_string()], app.uid, Path::new("/")) {
                        return Err(Refused(why));
                    }
                }
                Ok(())
            });
            let got = if r.is_ok() { "ok" } else { "refused" };
            println!("{} {u}: {got} (want {want}){}", if got == want { "PASS" } else { "FAIL" }, r.err().map(|e| format!(": {}", e.0)).unwrap_or_default());
            fails += usize::from(got != want);
        }
        assert_eq!(fails, 0);
    }

    #[test]
    fn show_lines_must_all_be_properties() {
        assert!(show_lines_ok("Id=a.service\nUser=x\n").is_ok());
        assert!(show_lines_ok("StateDirectorySymlink=gsrq20:\nx20\n").is_err());
        assert!(show_lines_ok("A=1\n\nB=2\n").is_err());
    }

    #[test]
    fn parse_show_joins_repeated_keys_and_ignores_junk() {
        let m = parse_show("Id=a.service\nWants=b.service\nWants=c.service\nnot a key\n").remove(0);
        assert_eq!(m["Wants"], "b.service\nc.service");
        assert!(!m.contains_key("not a key"));
        assert!(parse_show("\n\n").is_empty(), "a trailing blank alone makes nothing");
    }

    #[test]
    fn wait_until_says_true_at_once_and_false_at_the_limit() {
        assert!(wait_until(Duration::from_millis(50), Duration::from_millis(10), || Ok(true)).unwrap());
        let mut n = 0;
        assert!(
            !wait_until(Duration::from_millis(40), Duration::from_millis(10), || {
                n += 1;
                Ok(false)
            })
            .unwrap()
        );
        assert!(n >= 2, "it rechecks before giving up");
        let e = wait_until(Duration::from_secs(1), Duration::from_millis(1), || Err(Refused("boom".into())));
        assert_eq!(e.unwrap_err().0, "boom", "an error from the probe ends the wait");
    }

    #[test]
    fn release_dir_refuses_bad_names_with_their_name() {
        let s = Settings::parse("host = \"web1\"\n[env.e]\napp = \"shop\"\napp_dir = \"/services/shop\"\napp_user = \"shop\"\ngated = false\n").unwrap();
        let e = s.env("e").unwrap();
        assert_eq!(release_dir(e, "v38").unwrap(), PathBuf::from("/services/shop/releases/v38"));
        assert_eq!(release_dir(e, "../x").unwrap_err().0, r#""../x" is not a release folder name"#);
    }

    #[test]
    fn state_ids_list_plain_state_files_and_never_links() {
        let d = tempfile::tempdir().unwrap();
        let st = d.path().join("app").join("state");
        std::fs::create_dir_all(&st).unwrap();
        let db = st.join("x.db");
        std::fs::write(&db, b"").unwrap();
        std::fs::write(db.with_file_name("x.db-wal"), b"").unwrap();
        std::fs::write(st.join("y.db"), b"").unwrap();
        std::os::unix::fs::symlink(&db, st.join("z.db")).unwrap();
        // Built directly, not through parse, so app_dir may be a tempdir (state must live inside it).
        let e = EnvSettings {
            own_dirs: vec![],
            app: "shop".into(),
            app_dir: d.path().join("app"),
            app_user: "shop".into(),
            units: vec![],
            gated: false,
            passkeys: vec![],
            origin: None,
            migrates: false,
            on_failed_migration: None,
            state: vec![db, st.join("y.db"), st.join("z.db")],
            snapshot_dir: None,
            quiet_hours: vec![],
            quiet: vec![],
            groups: vec![],
            secret_paths: vec![],
            credentials: vec![],
            hook: crate::settings::Hooks::default(),
            settle: None,
            root_paths: vec![],
            module: None,
            file_prefix: None,
            accounts: vec![],
            tmpfiles_dirs: vec![],
            hostnames: vec![],
            www_dirs: vec![],
            tls_files: vec![],
            nginx_prefix: None,
            nginx_ports: vec![],
            nginx_upstreams: vec![],
            nginx_includes: vec![],
            journal_reader: None,
        };
        let ids = state_ids(&e);
        // Two real files plus the wal; the link and the missing suffixes are not listed.
        assert_eq!(ids.len(), 3, "the db, its wal and the second db");
    }

    #[test]
    fn run_names_the_failing_program_and_its_last_word() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let t = d.path();
        let sh = |n: &str, body: &str| {
            let p = t.join(n);
            std::fs::write(&p, body).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            p.display().to_string()
        };
        let tool = sh("tool", "#!/bin/sh\nprintf 'noise\\nlast line\\n' >&2\nexit 2\n");
        let ctl = sh("ctl", "#!/bin/sh\nprintf 'ab\\001c' >&2\nexit 4\n");
        let silent = sh("silent", "#!/bin/sh\nexit 3\n");
        let stdout_only = sh("doctor", "#!/bin/sh\nprintf 'ok: config\\nFAIL: listen 443 in use\\n\\n'\nexit 1\n");
        let bel = sh("bel", "#!/bin/sh\nprintf 'real\\n\\a\\n' >&2\nexit 1\n");
        let fake = sh("systemd-run", "#!/bin/sh\nexit 1\n");
        let hd = tempfile::tempdir().unwrap();
        let hook_sh = |body: &str| {
            let p = hd.path().join("systemd-run");
            std::fs::write(&p, body).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            p.display().to_string()
        };
        assert_eq!(run(&[&tool, "--flag"], Duration::from_secs(10)).unwrap_err().0, "tool --flag failed (exit status: 2): last line", "the last non-empty stderr line");
        assert_eq!(run(&[&ctl, "x"], Duration::from_secs(10)).unwrap_err().0, "ctl x failed (exit status: 4): abc", "control bytes are dropped");
        assert_eq!(run(&[&silent, "x"], Duration::from_secs(10)).unwrap_err().0, "silent x failed (exit status: 3): no message");
        assert_eq!(run(&[&stdout_only, "x"], Duration::from_secs(10)).unwrap_err().0, "doctor x failed (exit status: 1): no message", "stdout only from a hook");
        assert_eq!(run(&[&bel, "x"], Duration::from_secs(10)).unwrap_err().0, "bel x failed (exit status: 1): real", "a line of only control bytes is skipped");
        // A systemd-run failure is named by the unit it was told to make.
        assert_eq!(run(&[&fake, "--unit=gshank-hook-a-x.service", "sh"], Duration::from_secs(10)).unwrap_err().0, "gshank-hook-a-x.service failed (exit status: 1): no message");
        // A hook (systemd-run) that reports only on stdout, or after a blank stderr, is heard.
        let hook = hook_sh("#!/bin/sh\nprintf '  \\n' >&2\nprintf 'ok: config\\nFAIL: x\\n'\nexit 1\n");
        assert_eq!(run(&[&hook, "--unit=gshank-hook-a-x.service", "sh"], Duration::from_secs(10)).unwrap_err().0, "gshank-hook-a-x.service failed (exit status: 1): FAIL: x");
        let hook = hook_sh("#!/bin/sh\necho out\necho err >&2\nexit 1\n");
        assert_eq!(
            run(&[&hook, "--unit=gshank-hook-a-x.service", "sh"], Duration::from_secs(10)).unwrap_err().0,
            "gshank-hook-a-x.service failed (exit status: 1): err",
            "stderr wins"
        );
        assert_eq!(run(&[], Duration::from_secs(10)).unwrap_err().0, "empty command");
        let ok = sh("ok", "#!/bin/sh\nprintf 'out\\n'");
        assert_eq!(run(&[&ok], Duration::from_secs(10)).unwrap(), "out\n");
    }

    #[test]
    fn hook_accounts_default_to_the_env_and_are_checked() {
        struct A;
        impl Accounts for A {
            fn by_name(&self, n: &str) -> Result<Option<privileged::Account>, Refused> {
                Ok(match n {
                    "shop" => Some(privileged::Account { name: "shop".into(), uid: 1001, gid: 1001 }),
                    "hooker" => Some(privileged::Account { name: "hooker".into(), uid: 1002, gid: 1002 }),
                    "admin" => Some(privileged::Account { name: "admin".into(), uid: 0, gid: 0 }),
                    _ => None,
                })
            }
            fn by_uid(&self, _: u32) -> Result<Option<privileged::Account>, Refused> {
                Ok(None)
            }
            fn group_ids(&self, _: &privileged::Account) -> Result<Vec<u32>, Refused> {
                Ok(vec![])
            }
            fn group_by_name(&self, _: &str) -> Result<Option<u32>, Refused> {
                Ok(None)
            }
            fn group_name(&self, _: u32) -> Result<Option<String>, Refused> {
                Ok(None)
            }
            fn has_sudo_rules(&self, _: &str) -> Result<bool, Refused> {
                Ok(false)
            }
            fn sudoers_group(&self, _: &str, _: u32) -> Result<Option<String>, Refused> {
                Ok(None)
            }
            fn polkit_names(&self, _: &[String]) -> Result<Option<String>, Refused> {
                Ok(None)
            }
            fn root_controlled(&self, _: &str) -> Result<bool, Refused> {
                Ok(true)
            }
        }
        let base = "host = \"web1\"\n[env.e]\napp = \"shop\"\napp_dir = \"/services/shop\"\napp_user = \"shop\"\ngated = false\n";
        let s = Settings::parse(base).unwrap();
        let e = s.env("e").unwrap();
        assert_eq!(hook_run_as(&A, e, HookName::Preflight).unwrap(), RunAs::Account("shop".into()), "no hook of its own: the env's account");
        let s = Settings::parse(&format!("{base}[env.e.hook.install]\nuser = \"hooker\"\n")).unwrap();
        let e = s.env("e").unwrap();
        assert_eq!(hook_run_as(&A, e, HookName::Install).unwrap(), RunAs::Account("hooker".into()), "the hook's own user");
        assert_eq!(hook_run_as(&A, e, HookName::Health).unwrap(), RunAs::Account("shop".into()), "only the hook with a user changes");
        // settings refuse to name root in the hook at all, so a uid-0 account is reached by a plain name.
        let s = Settings::parse(&format!("{base}[env.e.hook.preflight]\nuser = \"admin\"\n")).unwrap();
        let e = s.env("e").unwrap();
        assert_eq!(hook_run_as(&A, e, HookName::Preflight).unwrap_err().0, "hook.preflight: user \"admin\": it is uid 0");
        let s = Settings::parse(&format!("{base}[env.e.hook.preflight]\nuser = \"ghost\"\n")).unwrap();
        let e = s.env("e").unwrap();
        assert_eq!(hook_run_as(&A, e, HookName::Preflight).unwrap_err().0, "hook.preflight: user \"ghost\": it does not exist on this machine");
    }

    #[test]
    fn the_env_lock_refuses_bad_names_and_nonroot_folders() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(env_lock("../x", d.path()).unwrap_err().0, r#""../x" is not a plain env name"#);
        let e = env_lock("e", d.path()).unwrap_err();
        assert!(e.0.contains("must be root's folder"), "a folder no root owns is no one's lock: {e:?}");
        let gone = d.path().join("nope");
        let m = machine_lock(&gone).unwrap_err();
        assert!(m.0.contains("must be root's folder"), "created, then found not root's: {m:?}");
        assert_eq!(root_gate("../x", 1, d.path()).unwrap_err().0, r#""../x" is not a plain env name"#);
    }

    #[test]
    fn holders_find_this_process_holding_a_file() {
        use std::os::unix::fs::MetadataExt;
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("x.db");
        std::fs::write(&p, b"x").unwrap();
        let m = std::fs::metadata(&p).unwrap();
        let id = (m.dev(), m.ino());
        let me = std::process::id();
        assert!(!holders(Path::new("/proc"), &[id]).contains(&me), "not open yet");
        let f = std::fs::File::open(&p).unwrap();
        assert!(holders(Path::new("/proc"), &[id]).contains(&me), "open");
        drop(f);
        assert!(!holders(Path::new("/proc"), &[id]).contains(&me), "closed");
    }
}
