//! The checks that keep a routine deploy from reaching root, or another account's power,
//! through a unit it restarts or a script it runs (deploy-model §4).
//!
//! **Accounts.** A hook or unit user may hold only its own primary group plus the groups
//! the env lists in `envs.toml` (`groups`), and never gid 0 or one of [`POWERFUL_GROUPS`]
//! even if listed. It must not be uid 0 or Greenshank's own, sudo must grant it nothing,
//! and no polkit rule may name it or any of its groups. Every name a uid resolves to is
//! checked, since sudo and polkit look users up by uid.
//!
//! **Units.** A listed unit must be a `.service` that runs as such a user, with
//! `NoNewPrivileges=yes`, no ambient capabilities, no privileged Exec flags, and no file
//! that systemd opens for it as root (`StandardOutput=append:…`, `EnvironmentFile=`,
//! `LoadCredential=`) outside root-controlled folders. The units a restart also starts or
//! triggers (`Requires=`, `Wants=`, `OnFailure=`, …) are checked the same way.
//!
//! The answers come from the machine itself, never from parsing its account files:
//! accounts and groups through the C library (refused unless NSS is local files only), and
//! sudo rights from `sudo -l -U` asked of every sudo installed. That needs root, so the real
//! checks run in the root helper. Anything that can't be answered is refused.
//!
//! **What is in scope.** Unit files are root's, changed only through `apply-root`, whose
//! diff the approver approves. So these checks cover two things: the privileges a release's
//! code gets inside a unit (who it runs as, groups, capabilities, Exec flags), and paths
//! the app could redirect (a file systemd opens as root, found through an app-writable
//! folder). What a unit file itself asks systemd to do (where it writes its output, which
//! directories it is handed, which targets it pulls in) is the `apply-root` review's job,
//! and that approval page flags the risky properties.
//!
//! Also handled elsewhere: other units and timers that run as the same uid (Accept checks
//! every loaded unit of that uid too), and code the app can write and something else runs
//! (releases are sealed root-owned).

use std::collections::{BTreeSet, HashMap};
use std::ffi::{CStr, CString};
use std::path::Path;

use crate::Refused;

/// Groups that give power over the machine: never allowed, even if an env lists them.
pub const POWERFUL_GROUPS: &[&str] = &[
    "root",
    "sudo",
    "admin",
    "wheel",
    "adm",
    "lxd",
    "docker",
    "disk",
    "shadow",
    "libvirt",
    "incus",
    "incus-admin",
    "systemd-journal",
    "empower",
    "kmem",
    "input",
    "lpadmin",
    "ssl-cert",
    "staff",
    "microk8s",
    "podman",
];

/// The one exception to POWERFUL_GROUPS (docs/journal-exception.md): the one env with
/// `journal_reader = "<reader>"` (its own `app_user`) may have that account hold
/// `JOURNAL_GROUP` as a supplementary group, for its hooks and for `<reader>.service` only, and
/// that unit must keep its network to `JOURNAL_ALLOW`.
pub const JOURNAL_GROUP: &str = "systemd-journal";
/// `systemctl show`'s form of `IPAddressDeny=any` and `IPAddressAllow=127.0.0.1`: 127.0.0.1 only,
/// not all of localhost, which holds systemd-resolved's DNS stub (127.0.0.53), a way out.
pub const JOURNAL_DENY: &str = "0.0.0.0/0 ::/0";
pub const JOURNAL_ALLOW: &str = "127.0.0.1/32";
/// The sockets the reader's unit must not reach: the resolver's (DNS out) and D-Bus.
pub const JOURNAL_HIDDEN: &[&str] = &["/run/systemd/resolve", "/run/dbus"];
/// And no unix sockets at all (scripts challenger, 12 Dec): IPAddressDeny doesn't cover them, and
/// any world-connectable one (nscd, tailscaled, …) could be a way out.
pub const JOURNAL_FAMILIES: &str = "AF_INET AF_INET6";

/// The same entries, in any order: systemd prints these lists from a hash set.
fn same_set(got: Option<&str>, want: &str) -> bool {
    let mut a: Vec<&str> = got.unwrap_or("").split_whitespace().collect();
    let mut b: Vec<&str> = want.split_whitespace().collect();
    a.sort_unstable();
    b.sort_unstable();
    a == b
}

/// Greenshank's own accounts: never a hook or unit user.
pub const OWN_ACCOUNTS: &[&str] = &["gshank-recv", "gshank"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
}

/// What the checks need to know about the machine. Lookups return `Ok(None)` only when
/// the thing really doesn't exist; any error is `Err`, and callers refuse on it.
pub trait Accounts {
    fn by_name(&self, name: &str) -> Result<Option<Account>, Refused>;
    fn by_uid(&self, uid: u32) -> Result<Option<Account>, Refused>;
    /// Every group the account is in: its primary group and all supplementary ones.
    fn group_ids(&self, a: &Account) -> Result<Vec<u32>, Refused>;
    fn group_by_name(&self, name: &str) -> Result<Option<u32>, Refused>;
    fn group_name(&self, gid: u32) -> Result<Option<String>, Refused>;
    /// Whether any sudo on the machine grants this account anything at all.
    fn has_sudo_rules(&self, name: &str) -> Result<bool, Refused>;
    /// The polkit rule file that names any of `names` (as a user or a group), if one does.
    fn polkit_names(&self, names: &[String]) -> Result<Option<String>, Refused>;
    /// The sudoers file that names group `name` (gid `gid`) as a group, if one does.
    fn sudoers_group(&self, name: &str, gid: u32) -> Result<Option<String>, Refused>;
    /// Whether `path` and every folder above it are owned by root and writable by no one
    /// else, without following links.
    fn root_controlled(&self, path: &str) -> Result<bool, Refused>;
    /// Whether `path` is a regular file itself (a link is not).
    fn regular_file(&self, path: &str) -> Result<bool, Refused> {
        match std::fs::symlink_metadata(path) {
            Ok(m) => Ok(m.file_type().is_file()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(Refused(format!("{path}: {e}"))),
        }
    }
}

/// The sudoers file under `etc` that names group `name` as a group (`%name`, `%:name`,
/// `%#gid`), if one does: `sudoers` and every plain file in `sudoers.d`, whether sudo reads it
/// or not. Read as sudo would match: case-folded (`case_insensitive_group`), quotes dropped,
/// `\xHH` and `\c` escapes decoded. An include of anything but `/etc/sudoers.d` refuses,
/// since it isn't read here (reviews of the accounts kind, rounds 1 and 2).
pub fn sudoers_naming_group(etc: &Path, name: &str, gid: u32) -> Result<Option<String>, Refused> {
    // sudo-rs reads its own file when there is one (review round 3).
    let mut files = vec![etc.join("sudoers"), etc.join("sudoers-rs")];
    let dir_ok = etc.join("sudoers.d");
    match std::fs::read_dir(&dir_ok) {
        // Links followed, as sudo follows them (review round 3).
        Ok(d) => files.extend(d.flatten().map(|e| e.path()).filter(|p| std::fs::metadata(p).is_ok_and(|m| m.is_file()))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(Refused(format!("{}: {e}", dir_ok.display()))),
    }
    let name = name.to_ascii_lowercase();
    let tokens = [format!("%{name}"), format!("%:{name}")];
    for f in files {
        let raw = match std::fs::read(&f) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(Refused(format!("{}: {e}", f.display()))),
        };
        // Lines as sudo's lexer joins them: a `\` before the end of a line continues it.
        let joined = String::from_utf8_lossy(&raw).replace("\\\r\n", " ").replace("\\\n", " ");
        for line in joined.lines() {
            let t = line.trim();
            for inc in ["@includedir", "#includedir", "@include", "#include"] {
                let Some(rest) = t.strip_prefix(inc) else { continue };
                if rest.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_') {
                    continue; // another word, such as a comment's `#includes`
                }
                if !(inc.ends_with("dir") && Path::new(rest.trim()) == dir_ok.as_path()) {
                    return Err(Refused(format!("{} includes {}, which isn't checked", f.display(), rest.trim())));
                }
                break;
            }
        }
        let text = sudoers_fold(&raw);
        let edge = |i: usize| !text[i..].bytes().next().is_some_and(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b));
        for t in &tokens {
            if text.match_indices(t.as_str()).any(|(i, _)| edge(i + t.len())) {
                return Ok(Some(f.display().to_string()));
            }
        }
        // `%#gid` and `%:#gid`, with any leading zeros (sudo reads the number in base 10).
        for marker in ["%#", "%:#"] {
            for (i, _) in text.match_indices(marker) {
                let digits: String = text[i + marker.len()..].chars().take_while(|c| c.is_ascii_digit()).collect();
                if !digits.is_empty() && edge(i + marker.len() + digits.len()) && digits.parse::<u64>().is_ok_and(|n| n == u64::from(gid)) {
                    return Ok(Some(f.display().to_string()));
                }
            }
        }
    }
    Ok(None)
}

/// sudoers text as its matcher sees names: lowercase, no quotes, escapes decoded.
fn sudoers_fold(raw: &[u8]) -> String {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        match raw[i] {
            b'"' => i += 1,
            b'\\' if raw.get(i + 1) == Some(&b'x') && raw.len() > i + 3 && raw[i + 2].is_ascii_hexdigit() && raw[i + 3].is_ascii_hexdigit() => {
                out.push(u8::from_str_radix(std::str::from_utf8(&raw[i + 2..i + 4]).expect("hex"), 16).expect("hex"));
                i += 4;
            }
            b'\\' if i + 1 < raw.len() => {
                out.push(raw[i + 1]);
                i += 2;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).to_ascii_lowercase()
}

/// A name systemd and the shadow tools would accept, and safe to pass as an argument.
pub fn plain_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 32
        && n.bytes().next().is_some_and(|b| b.is_ascii_lowercase() || b == b'_')
        && n.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Why the group `gid` may not be held by a hook or unit user of an env that allows
/// `allowed` (beside the user's own primary group, `primary`).
/// `journal_ok`: this gid is a supplementary group of the journal reader, checked as its
/// own account (only account_refusal sets it); then `JOURNAL_GROUP`, and only it, is allowed
/// if no other powerful group shares its gid.
fn gid_refusal(acc: &dyn Accounts, gid: u32, primary: Option<(u32, &str)>, allowed: &[String], journal_ok: bool) -> Result<Option<String>, Refused> {
    if gid == 0 {
        return Ok(Some("gid 0".into()));
    }
    let Some(name) = acc.group_name(gid)? else {
        return Ok(Some(format!("gid {gid} has no name on this machine")));
    };
    let excepted = journal_ok && name == JOURNAL_GROUP && journal_gid_alone(acc, gid)?;
    if POWERFUL_GROUPS.contains(&name.as_str()) && !excepted {
        return Ok(Some(format!("group {name} gives power over the machine")));
    }
    // The account's own primary group is allowed only if it is its own (same name as the
    // account): a primary group shared with someone else must be listed like any other.
    let own_primary = primary.is_some_and(|(g, owner)| g == gid && owner == name);
    if !own_primary && !excepted && !allowed.contains(&name) {
        return Ok(Some(format!("group {name} is not one envs.toml allows for this env")));
    }
    Ok(None)
}

/// No powerful group but `JOURNAL_GROUP` has this gid (another name on the same gid would
/// ride in on the exception).
fn journal_gid_alone(acc: &dyn Accounts, gid: u32) -> Result<bool, Refused> {
    for n in POWERFUL_GROUPS.iter().filter(|n| **n != JOURNAL_GROUP) {
        if acc.group_by_name(n)? == Some(gid) {
            return Ok(false);
        }
    }
    Ok(true)
}

fn resolve_user(acc: &dyn Accounts, user: &str) -> Result<Option<Account>, Refused> {
    match user.parse::<u32>() {
        Ok(uid) => acc.by_uid(uid),
        Err(_) if plain_name(user) => acc.by_name(user),
        Err(_) => Err(Refused(format!("{user:?} is not a plain user name"))),
    }
}

/// Why the existing account `a` may not run an env's code, or `None` if it may.
/// `journal`: the env's `journal_reader`, when this check is of its hooks or its reader's unit.
fn account_refusal(acc: &dyn Accounts, a: &Account, allowed: &[String], journal: Option<&str>) -> Result<Option<String>, Refused> {
    if a.uid == 0 {
        return Ok(Some("it is uid 0".into()));
    }
    for own in OWN_ACCOUNTS {
        if a.name == *own || acc.by_name(own)?.is_some_and(|o| o.uid == a.uid) {
            return Ok(Some(format!("it is Greenshank's own account {own}")));
        }
    }
    // Every name this uid has: the one given, and the one the uid resolves to (what sudo,
    // polkit and the kernel's group checks see).
    let mut accounts = vec![a.clone()];
    if let Some(b) = acc.by_uid(a.uid)?
        && b.name != a.name
    {
        accounts.push(b);
    }
    let mut names: Vec<String> = vec![];
    // The reader by its own name and uid: an alias name on the uid never gets the exception.
    let reader = match journal {
        Some(r) => acc.by_name(r)?.is_some_and(|x| x.uid == a.uid),
        None => false,
    };
    for x in &accounts {
        names.push(x.name.clone());
        names.push(x.uid.to_string());
        for g in acc.group_ids(x)? {
            let journal_ok = reader && journal == Some(x.name.as_str()) && g != x.gid;
            if let Some(why) = gid_refusal(acc, g, Some((x.gid, x.name.as_str())), allowed, journal_ok)? {
                return Ok(Some(format!("{} is in a group it may not hold: {why}", x.name)));
            }
            if let Some(n) = acc.group_name(g)? {
                names.push(n);
            }
            names.push(g.to_string());
        }
        if acc.has_sudo_rules(&x.name)? {
            return Ok(Some(format!("sudo grants {} rights", x.name)));
        }
    }
    names.sort();
    names.dedup();
    if let Some(file) = acc.polkit_names(&names)? {
        return Ok(Some(format!("the polkit rules in {file} name it or one of its groups")));
    }
    Ok(None)
}

/// Why `user` (a name or a numeric uid) may not run an env's code, or `None` if it may.
/// `allowed` is the env's `groups` list. An account that can't be found is refused.
pub fn user_refusal(acc: &dyn Accounts, user: &str, allowed: &[String]) -> Option<String> {
    user_refusal_journal(acc, user, allowed, None)
}

/// [`user_refusal`] for a hook of an env with `journal_reader` (`journal` names it): the
/// reader, named as such, may hold `JOURNAL_GROUP`.
pub fn user_refusal_journal(acc: &dyn Accounts, user: &str, allowed: &[String], journal: Option<&str>) -> Option<String> {
    let r = (|| -> Result<Option<String>, Refused> {
        let Some(a) = resolve_user(acc, user)? else {
            return Ok(Some("it does not exist on this machine".to_string()));
        };
        account_refusal(acc, &a, allowed, journal.filter(|r| *r == user))
    })();
    match r {
        Ok(None) => None,
        Ok(Some(why)) => Some(format!("user {user:?}: {why}")),
        Err(e) => Some(format!("user {user:?}: can't be checked: {}", e.0)),
    }
}

/// Why `group` (a name or gid) may not be a unit's `Group=` or supplementary group.
pub fn group_refusal(acc: &dyn Accounts, group: &str, allowed: &[String]) -> Option<String> {
    group_refusal_for(acc, group, None, allowed)
}

/// As [`group_refusal`], for a unit whose user's own primary group is `primary`.
fn group_refusal_for(acc: &dyn Accounts, group: &str, primary: Option<(u32, &str)>, allowed: &[String]) -> Option<String> {
    let r = (|| -> Result<Option<String>, Refused> {
        let gid = match group.parse::<u32>() {
            Ok(g) => g,
            Err(_) if plain_name(group) => match acc.group_by_name(group)? {
                Some(g) => g,
                None => return Ok(Some("it does not exist on this machine".to_string())),
            },
            Err(_) => return Ok(Some("it is not a plain group name".to_string())),
        };
        let r = gid_refusal(acc, gid, primary, allowed, false)?;
        let name = acc.group_name(gid)?.unwrap_or_default();
        if r.is_none()
            && let Some(file) = acc.polkit_names(std::slice::from_ref(&name))?
        {
            return Ok(Some(format!("the polkit rules in {file} name it")));
        }
        // A unit's Group= or SupplementaryGroups= counts for sudo too (review round 2).
        if r.is_none()
            && let Some(file) = acc.sudoers_group(&name, gid)?
        {
            return Ok(Some(format!("{file} names it")));
        }
        Ok(r)
    })();
    match r {
        Ok(None) => None,
        Ok(Some(why)) => Some(format!("group {group:?}: {why}")),
        Err(e) => Some(format!("group {group:?}: can't be checked: {}", e.0)),
    }
}

/// The command properties a service may have. Each has an `…Ex` twin on current systemd
/// that shows its flags.
pub(crate) const COMMAND_KEYS: &[&str] = &["ExecCondition", "ExecStartPre", "ExecStart", "ExecStartPost", "ExecReload", "ExecStop", "ExecStopPost"];

/// The only Exec flags allowed; anything else (`privileged`, `no-setuid`, `ambient`, or a
/// flag systemd adds later) is refused.
const SAFE_FLAGS: &[&str] = &["ignore-failure", "no-env-expand", "via-shell"];

/// Properties naming units that a restart also starts, or that its failure or success
/// triggers. Each must be checked too.
const RELATED: &[&str] = &["Requires", "Requisite", "Wants", "BindsTo", "Upholds", "PartOf", "OnFailure", "OnSuccess", "PropagatesReloadTo", "Triggers"];

/// Unit kinds a restart may start without them being checked: they run no code of their own.
/// (Targets are checked by name: [`ORDINARY_TARGETS`].)
const INERT_KINDS: &[&str] = &["slice", "mount", "device", "swap", "scope"];

/// The targets a unit may pull in or trigger. Any other (`reboot.target`, `poweroff.target`,
/// `rescue.target`, `emergency.target`…) could take the machine down, so it is refused.
const ORDINARY_TARGETS: &[&str] = &[
    "basic.target",
    "default.target",
    "local-fs.target",
    "multi-user.target",
    "network.target",
    "network-online.target",
    "network-pre.target",
    "nss-lookup.target",
    "nss-user-lookup.target",
    "paths.target",
    "remote-fs.target",
    "sockets.target",
    "sysinit.target",
    "time-set.target",
    "time-sync.target",
    "timers.target",
];

/// The name systemd gives a unit's dynamic user: the part before `@` for a template
/// instance, else the name without its suffix.
pub fn dynamic_user_name(unit: &str) -> &str {
    match unit.split_once('@') {
        Some((prefix, _)) => prefix,
        None => unit.rsplit_once('.').map_or(unit, |(n, _)| n),
    }
}

/// Properties under which systemd, as root, opens or mounts a path for the unit before it
/// drops to the unit's user. `systemctl show` doesn't print their paths (it shows
/// `StandardOutput=append` with no file, and `LoadCredential` not at all, which
/// `helper::show` reads over D-Bus instead), so they can't be checked against links the app
/// might plant: they are refused outright. Logs go to the journal. `LoadCredential`
/// is checked by [`credential_refusal`] instead (docs/root-run-units.md's rule): refused
/// unless the env lists the folder it loads from.
const ROOT_OPENS: &[&str] = &[
    "TTYPath",
    "BindPaths",
    "BindReadOnlyPaths",
    "RootDirectory",
    "RootImage",
    "MountImages",
    "ExtensionImages",
    "ExtensionDirectories",
    "NetworkNamespacePath",
    "IPCNamespacePath",
    "PAMName",
    // systemd 253+: opens any path as root and hands the open file to the unit.
    "OpenFile",
    // Hands the unit the machine's own system credentials.
    "ImportCredential",
];

/// Why the unit's standard streams or root-opened properties must refuse it, if they must.
fn root_opens_refusal(all: &HashMap<&str, Vec<&str>>) -> Option<String> {
    for k in ["StandardInput", "StandardOutput", "StandardError"] {
        for v in all.get(k).into_iter().flatten() {
            let kind = v.split(':').next().unwrap_or("");
            if matches!(kind, "file" | "append" | "truncate") {
                return Some(format!("{k}={v}: systemd opens a file for it as root (use the journal)"));
            }
            if kind.starts_with("tty") {
                return Some(format!("{k}={v}: systemd opens a terminal for it as root"));
            }
        }
    }
    for k in ROOT_OPENS {
        if let Some(v) = all.get(k).into_iter().flatten().find(|v| !v.trim().is_empty()) {
            return Some(format!("{k}={v}: systemd opens or mounts a path for it as root"));
        }
    }
    None
}

/// Why the unit's `LoadCredential=` or `LoadCredentialEncrypted=` must refuse it, if they must
/// (docs/root-run-units.md, "`LoadCredential=` for app units"). Each is `ID:/absolute/path`
/// as `helper::show` reads it from D-Bus: the bare-ID form (the manager's credentials,
/// `/etc/credstore`), `%`, `.` and `..` are refused; the path must be a regular file inside
/// one of the env's `credentials` folders, root-controlled all the way, with no link.
fn credential_refusal(acc: &dyn Accounts, all: &HashMap<&str, Vec<&str>>, folders: &[String]) -> Option<String> {
    for k in ["LoadCredential", "LoadCredentialEncrypted"] {
        for v in all.get(k).into_iter().flatten().map(|v| v.trim()).filter(|v| !v.is_empty()) {
            if folders.is_empty() {
                return Some(format!("{k}={v}: systemd opens a path for it as root, and the env lists no credentials folder"));
            }
            let Some((id, path)) = v.split_once(':') else { return Some(format!("{k}={v}: not the ID:/path form")) };
            if id.is_empty() || id.contains(['/', '%']) || !path.starts_with('/') {
                return Some(format!("{k}={v}: only ID:/absolute/path is allowed (a bare ID reads the manager's own credentials)"));
            }
            if path.contains('%') || path.ends_with('/') || path.split('/').any(|c| c == "." || c == "..") {
                return Some(format!("{k}={v}: the path must be a plain file path, with no %, . or .."));
            }
            if !folders.iter().any(|f| path.starts_with(&format!("{}/", f.trim_end_matches('/')))) {
                return Some(format!("{k}={v}: {path} isn't inside the env's credentials folders"));
            }
            match acc.root_controlled(path) {
                Ok(true) => {}
                Ok(false) => return Some(format!("{k}={v}: {path} isn't root-controlled (root's, writable by no one else, no link)")),
                Err(e) => return Some(format!("{k}={v}: can't check {path}: {}", e.0)),
            }
            match acc.regular_file(path) {
                Ok(true) => {}
                Ok(false) => return Some(format!("{k}={v}: {path} isn't a regular file")),
                Err(e) => return Some(format!("{k}={v}: can't check {path}: {}", e.0)),
            }
        }
    }
    None
}

/// `EnvironmentFile=` paths, which `systemctl show` prints as `EnvironmentFiles=<path> (…)`.
fn environment_files(all: &HashMap<&str, Vec<&str>>) -> Vec<String> {
    all.get("EnvironmentFiles").into_iter().flatten().map(|v| v.split(" (").next().unwrap_or(v).trim().to_string()).collect()
}

/// Check the unit `unit`, as described by `show` (the output of `systemctl show <unit>`).
/// `Ok` lists the related units a restart may also start or trigger, which the caller must
/// check in turn ([`check_units`] does); `Err` says why it must not be restarted.
pub fn unit_check(acc: &dyn Accounts, unit: &str, show: &str, allowed: &[String], credentials: &[String]) -> Result<Vec<String>, String> {
    unit_check_journal(acc, unit, show, allowed, credentials, None)
}

/// [`unit_check`]; with `journal` (the env's `journal_reader`), `<reader>.service` alone may
/// run as the reader in `JOURNAL_GROUP`, and must then keep its network to `JOURNAL_ALLOW`.
pub fn unit_check_journal(acc: &dyn Accounts, unit: &str, show: &str, allowed: &[String], credentials: &[String], journal: Option<&str>) -> Result<Vec<String>, String> {
    let refuse = |why: String| Err(format!("{unit}: {why}"));
    let journal = journal.filter(|r| unit.strip_suffix(".service") == Some(*r));
    if !unit.ends_with(".service") || unit.contains(['/', '\n', ' ']) {
        return refuse("only .service units can be listed (for a timer, list the service it starts)".into());
    }
    // systemctl prints one line per entry for list properties (Exec…, DeviceAllow, …), so
    // keys may repeat. The single-valued properties these checks decide on may not: a
    // repeat is a sign the text isn't systemctl's own.
    let mut all: HashMap<&str, Vec<&str>> = HashMap::new();
    for line in show.lines() {
        if let Some((k, v)) = line.split_once('=') {
            all.entry(k).or_default().push(v);
        }
    }
    const DECIDING: &[&str] = &[
        "Id",
        "LoadState",
        "NoNewPrivileges",
        "PermissionsStartOnly",
        "NeedDaemonReload",
        "AmbientCapabilities",
        "User",
        "Group",
        "SupplementaryGroups",
        "DynamicUser",
        "IPAddressAllow",
        "IPAddressDeny",
        "InaccessiblePaths",
        "RestrictAddressFamilies",
        "RefuseManualStart",
        "RefuseManualStop",
    ];
    let mut f: HashMap<&str, &str> = HashMap::new();
    for k in DECIDING {
        match all.get(k).map(Vec::as_slice) {
            None | Some([]) => {}
            Some([v]) => {
                f.insert(k, v);
            }
            Some(_) => return refuse(format!("property {k} appears twice")),
        }
    }
    if f.get("Id").copied() != Some(unit) {
        return refuse(format!("systemctl show describes {:?}, not this unit", f.get("Id").copied().unwrap_or("")));
    }
    if f.get("LoadState").copied() != Some("loaded") {
        return refuse(format!("is not loaded ({})", f.get("LoadState").copied().unwrap_or("unknown")));
    }
    if f.get("NoNewPrivileges").copied() != Some("yes") {
        return refuse("must set NoNewPrivileges=yes".into());
    }
    // A deploy stops and restarts each listed service itself: a unit that refuses that would
    // fail a deploy half way, after the stop.
    for k in ["RefuseManualStart", "RefuseManualStop"] {
        if f.get(k).copied() == Some("yes") {
            return refuse(format!("sets {k}=yes, but a deploy stops and starts it by hand"));
        }
    }
    // The journal reader's unit keeps its network to 127.0.0.1 and can't reach the resolver or
    // D-Bus (docs/journal-exception.md, "The change" 4): a release that widened it could ship
    // the whole journal elsewhere. After the reload check, so a pending drop-in says that.
    if let Some(reader) = journal
        && f.get("NeedDaemonReload").copied() != Some("yes")
    {
        let hidden: Vec<&str> = f.get("InaccessiblePaths").copied().unwrap_or("").split_whitespace().map(|p| p.strip_prefix('-').unwrap_or(p)).collect();
        if !same_set(f.get("IPAddressDeny").copied(), JOURNAL_DENY)
            || !same_set(f.get("IPAddressAllow").copied(), JOURNAL_ALLOW)
            || !JOURNAL_HIDDEN.iter().all(|p| hidden.contains(p))
            || !same_set(f.get("RestrictAddressFamilies").copied(), JOURNAL_FAMILIES)
        {
            return refuse(format!(
                "runs as {reader} in {JOURNAL_GROUP}, so it must have IPAddressDeny={JOURNAL_DENY}, IPAddressAllow={JOURNAL_ALLOW}, RestrictAddressFamilies={JOURNAL_FAMILIES} and InaccessiblePaths with {} (Greenshank's greenshank-limits.conf drop-in); it has {:?}, {:?}, {:?} and {:?}",
                JOURNAL_HIDDEN.join(" "),
                f.get("IPAddressDeny").copied().unwrap_or(""),
                f.get("IPAddressAllow").copied().unwrap_or(""),
                f.get("RestrictAddressFamilies").copied().unwrap_or(""),
                f.get("InaccessiblePaths").copied().unwrap_or("")
            ));
        }
    }
    if f.get("PermissionsStartOnly").copied() == Some("yes") {
        return refuse("sets PermissionsStartOnly=yes".into());
    }
    if f.get("NeedDaemonReload").copied() == Some("yes") {
        return refuse("its unit file changed since the last daemon-reload".into());
    }
    if let Some(caps) = f.get("AmbientCapabilities")
        && !caps.trim().is_empty()
    {
        return refuse(format!("sets AmbientCapabilities={caps}"));
    }

    // Who it runs as. With DynamicUser=yes systemd reuses a static account (and a group)
    // of the same name if one exists; otherwise it makes a fresh, powerless one.
    let user = f.get("User").copied().unwrap_or("");
    let dynamic = f.get("DynamicUser").copied() == Some("yes");
    let name = if !user.is_empty() { user } else { dynamic_user_name(unit) };
    if user.is_empty() && !dynamic {
        return refuse("runs as root (no User= and no DynamicUser=yes)".into());
    }
    let existing = match resolve_user(acc, name) {
        Ok(a) => a,
        Err(e) => return refuse(format!("user {name:?} can't be checked: {}", e.0)),
    };
    let primary_owned = existing.as_ref().map(|a| (a.gid, a.name.clone()));
    let primary = primary_owned.as_ref().map(|(g, n)| (*g, n.as_str()));
    match existing {
        Some(a) => match account_refusal(acc, &a, allowed, journal.filter(|r| *r == name)) {
            Ok(None) => {}
            Ok(Some(why)) => return refuse(format!("user {name:?}: {why}")),
            Err(e) => return refuse(format!("user {name:?} can't be checked: {}", e.0)),
        },
        None if dynamic => {
            // A fresh dynamic user; but a static group of that name would be reused.
            match acc.group_by_name(name) {
                Ok(None) => {}
                Ok(Some(g)) => {
                    if let Some(why) = group_refusal(acc, &g.to_string(), allowed) {
                        return refuse(format!("its dynamic user would reuse a group: {why}"));
                    }
                }
                Err(e) => return refuse(format!("group {name:?} can't be checked: {}", e.0)),
            }
        }
        None => return refuse(format!("user {name:?} does not exist on this machine")),
    }
    for g in f.get("Group").into_iter().chain(f.get("SupplementaryGroups")).flat_map(|v| v.split_whitespace()) {
        // A stopped DynamicUser unit still shows its own group, which exists only while it
        // runs: a fresh one then, and a static one of that name was checked just above.
        if dynamic && primary_owned.is_none() && g == name {
            match acc.group_by_name(g) {
                Ok(None) => continue,
                Ok(Some(_)) => {}
                Err(e) => return refuse(format!("group {g:?} can't be checked: {}", e.0)),
            }
        }
        if let Some(why) = group_refusal_for(acc, g, primary, allowed) {
            return refuse(why);
        }
    }

    // Files systemd opens as root for it.
    if let Some(why) = root_opens_refusal(&all) {
        return refuse(why);
    }
    if let Some(why) = credential_refusal(acc, &all, credentials) {
        return refuse(why);
    }
    for p in environment_files(&all) {
        match acc.root_controlled(&p) {
            Ok(true) => {}
            Ok(false) => return refuse(format!("systemd opens {p} for it as root, and that path isn't root-controlled")),
            Err(e) => return refuse(format!("can't check {p}: {}", e.0)),
        }
    }

    // Commands. Only the …Ex form shows flags, so a command without its twin is refused,
    // as is any Exec property this check doesn't know.
    for k in all.keys().filter(|k| k.starts_with("Exec")) {
        let base = k.strip_suffix("Ex").unwrap_or(k);
        let is_command = COMMAND_KEYS.contains(&base);
        let has_value = all[k].iter().any(|v| v.trim_start().starts_with('{'));
        if !is_command && has_value {
            return refuse(format!("has {k}, which these checks don't know"));
        }
    }
    for key in COMMAND_KEYS {
        let ex_key = format!("{key}Ex");
        let plain = all.get(key).into_iter().flatten().any(|v| !v.trim().is_empty());
        let ex: Vec<&str> = all.get(ex_key.as_str()).into_iter().flatten().map(|v| v.trim()).filter(|v| !v.is_empty()).collect();
        if plain && ex.is_empty() {
            return refuse(format!("{key} has no {key}Ex, so its flags can't be seen (systemd too old?)"));
        }
        // Every `flags=` field in every command counts, so text inside an argument can add a
        // refusal but never hide one.
        for field in ex.iter().flat_map(|v| v.split(';')) {
            let field = field.trim().trim_start_matches('{').trim();
            if let Some(flags) = field.strip_prefix("flags=") {
                for fl in flags.split_whitespace() {
                    let fl = fl.trim_end_matches('}');
                    if !fl.is_empty() && !SAFE_FLAGS.contains(&fl) {
                        return refuse(format!("{ex_key} runs a command with the {fl:?} flag"));
                    }
                }
            }
        }
    }

    // What systemd does when the unit fails, succeeds or times out: anything but `none`
    // (reboot, poweroff, exit…) acts on the whole machine.
    for (k, vals) in all.iter().filter(|(k, _)| k.ends_with("Action")) {
        if let Some(v) = vals.iter().find(|v| !v.is_empty() && **v != "none") {
            return refuse(format!("{k}={v}: it would act on the whole machine"));
        }
    }

    // Units a restart also starts, or its failure or success triggers.
    let mut related = BTreeSet::new();
    for k in RELATED {
        for v in all.get(k).into_iter().flatten() {
            for u in v.split_whitespace() {
                let kind = u.rsplit_once('.').map_or("", |(_, k)| k);
                if kind == "target" {
                    if ORDINARY_TARGETS.contains(&u) {
                        continue;
                    }
                    return refuse(format!("{k}={u}: that target could take the machine down"));
                }
                if INERT_KINDS.contains(&kind) {
                    continue;
                }
                if kind != "service" {
                    return refuse(format!("{k}={u}: a restart may start it, and only services can be checked"));
                }
                if u != unit {
                    related.insert(u.to_string());
                }
            }
        }
    }
    Ok(related.into_iter().collect())
}

/// Check `units` and every service a restart of them may also start or trigger, following
/// [`unit_check`]'s related units. `show` gives `systemctl show` output for a unit.
pub fn check_units(acc: &dyn Accounts, units: &[String], allowed: &[String], credentials: &[String], show: &dyn Fn(&str) -> Result<String, Refused>) -> Result<(), Refused> {
    check_units_journal(acc, units, allowed, credentials, None, show)
}

/// [`check_units`] for an env with `journal_reader` (`journal` names it): only `<reader>.service` gets the
/// exception; every other unit, related or loaded, is checked without it.
pub fn check_units_journal(
    acc: &dyn Accounts,
    units: &[String],
    allowed: &[String],
    credentials: &[String],
    journal: Option<&str>,
    show: &dyn Fn(&str) -> Result<String, Refused>,
) -> Result<(), Refused> {
    let mut todo: Vec<(String, String)> = units.iter().map(|u| (u.clone(), u.clone())).collect();
    let mut seen = BTreeSet::new();
    while let Some((u, via)) = todo.pop() {
        if !seen.insert(u.clone()) {
            continue;
        }
        if seen.len() > 64 {
            return Err(Refused("more than 64 related units: too many to check".into()));
        }
        let text = show(&u)?;
        match unit_check_journal(acc, &u, &text, allowed, credentials, journal) {
            Ok(related) => todo.extend(related.into_iter().map(|r| (r, u.clone()))),
            Err(why) if via == u => return Err(Refused(why)),
            Err(why) => return Err(Refused(format!("{why} (a restart of {via} may start or trigger it)"))),
        }
    }
    Ok(())
}

/// The machine's real accounts. `has_sudo_rules` and `polkit_names` need root.
pub struct System;

/// The sudo programs Greenshank asks; each one present must answer "not allowed".
const SUDOS: &[&str] = &["/usr/bin/sudo", "/usr/bin/sudo.ws", "/usr/bin/sudo-rs"];
const POLKIT_DIRS: &[&str] = &["/etc/polkit-1/rules.d", "/run/polkit-1/rules.d", "/usr/share/polkit-1/rules.d", "/usr/local/share/polkit-1/rules.d"];
const PKLA_DIRS: &[&str] = &["/etc/polkit-1/localauthority", "/var/lib/polkit-1/localauthority"];

fn cstr(s: &str) -> Result<CString, Refused> {
    CString::new(s).map_err(|_| Refused(format!("{s:?} has a NUL byte")))
}

/// Call a getpw*_r/getgr*_r function, growing the buffer on ERANGE. `Ok(false)` means not found.
fn with_buf(mut f: impl FnMut(*mut libc::c_char, usize) -> (libc::c_int, bool)) -> Result<bool, Refused> {
    let mut len = 16 * 1024;
    loop {
        let mut buf = vec![0 as libc::c_char; len];
        let (rc, found) = f(buf.as_mut_ptr(), len);
        match rc {
            0 => return Ok(found),
            libc::ERANGE if len < (1 << 24) => len *= 4,
            // glibc reports "not found" as 0 with a null result, but some NSS modules use these.
            libc::ENOENT | libc::ESRCH if !found => return Ok(false),
            e => return Err(Refused(format!("account lookup failed: {}", std::io::Error::from_raw_os_error(e)))),
        }
    }
}

fn getpw(mut call: impl FnMut(*mut libc::passwd, *mut libc::c_char, usize, *mut *mut libc::passwd) -> libc::c_int) -> Result<Option<Account>, Refused> {
    let mut out_acc = None;
    with_buf(|buf, len| {
        // SAFETY: an all-zero passwd is a valid value to be overwritten.
        let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
        let mut out: *mut libc::passwd = std::ptr::null_mut();
        let rc = call(&mut pw, buf, len, &mut out);
        if rc == 0 && !out.is_null() {
            // SAFETY: pw_name points into buf, which is alive here.
            let name = unsafe { CStr::from_ptr(pw.pw_name) }.to_string_lossy().into_owned();
            out_acc = Some(Account { name, uid: pw.pw_uid, gid: pw.pw_gid });
        }
        (rc, !out.is_null())
    })?;
    Ok(out_acc)
}

fn getgr(mut call: impl FnMut(*mut libc::group, *mut libc::c_char, usize, *mut *mut libc::group) -> libc::c_int) -> Result<Option<(u32, String)>, Refused> {
    let mut res = None;
    with_buf(|buf, len| {
        // SAFETY: as above.
        let mut gr: libc::group = unsafe { std::mem::zeroed() };
        let mut out: *mut libc::group = std::ptr::null_mut();
        let rc = call(&mut gr, buf, len, &mut out);
        if rc == 0 && !out.is_null() {
            // SAFETY: gr_name points into buf, which is alive here.
            let name = unsafe { CStr::from_ptr(gr.gr_name) }.to_string_lossy().into_owned();
            res = Some((gr.gr_gid, name));
        }
        (rc, !out.is_null())
    })?;
    Ok(res)
}

/// Accounts and groups must come from local files: a directory service that is down would
/// hide memberships that `initgroups` sees once it's back.
fn nss_is_local() -> Result<(), Refused> {
    let text = std::fs::read_to_string("/etc/nsswitch.conf").map_err(|e| Refused(format!("/etc/nsswitch.conf: {e}")))?;
    for db in ["passwd", "group", "initgroups", "passwd_compat", "group_compat"] {
        let lines: Vec<&str> = text.lines().filter(|l| l.trim_start().starts_with(&format!("{db}:"))).collect();
        if lines.is_empty() && matches!(db, "passwd" | "group") {
            return Err(Refused(format!("/etc/nsswitch.conf has no {db} line")));
        }
        for s in lines.iter().flat_map(|l| l.split_once(':').map_or("", |(_, s)| s).split_whitespace()) {
            if !matches!(s, "files" | "systemd") {
                return Err(Refused(format!("/etc/nsswitch.conf takes {db} from {s}; only local files are supported")));
            }
        }
    }
    Ok(())
}

impl Accounts for System {
    fn by_name(&self, name: &str) -> Result<Option<Account>, Refused> {
        nss_is_local()?;
        let c = cstr(name)?;
        // SAFETY: every pointer is valid for the call; getpwnam_r writes only into them.
        getpw(|pw, buf, len, out| unsafe { libc::getpwnam_r(c.as_ptr(), pw, buf, len, out) })
    }

    fn by_uid(&self, uid: u32) -> Result<Option<Account>, Refused> {
        nss_is_local()?;
        // SAFETY: as above.
        getpw(|pw, buf, len, out| unsafe { libc::getpwuid_r(uid, pw, buf, len, out) })
    }

    fn group_ids(&self, a: &Account) -> Result<Vec<u32>, Refused> {
        nss_is_local()?;
        let c = cstr(&a.name)?;
        let mut n: libc::c_int = 64;
        loop {
            let mut gids = vec![0 as libc::gid_t; n as usize];
            let asked = n;
            // SAFETY: gids has room for n entries; getgrouplist sets n to the real count.
            let rc = unsafe { libc::getgrouplist(c.as_ptr(), a.gid, gids.as_mut_ptr(), &mut n) };
            if rc >= 0 {
                gids.truncate(n as usize);
                return Ok(gids);
            }
            if n <= asked {
                n = asked * 2;
            }
            if n > 65536 {
                return Err(Refused(format!("{} is in too many groups", a.name)));
            }
        }
    }

    fn group_by_name(&self, name: &str) -> Result<Option<u32>, Refused> {
        nss_is_local()?;
        let c = cstr(name)?;
        // SAFETY: as above.
        Ok(getgr(|gr, buf, len, out| unsafe { libc::getgrnam_r(c.as_ptr(), gr, buf, len, out) })?.map(|(g, _)| g))
    }

    fn group_name(&self, gid: u32) -> Result<Option<String>, Refused> {
        nss_is_local()?;
        // SAFETY: as above.
        Ok(getgr(|gr, buf, len, out| unsafe { libc::getgrgid_r(gid, gr, buf, len, out) })?.map(|(_, n)| n))
    }

    fn has_sudo_rules(&self, name: &str) -> Result<bool, Refused> {
        if !plain_name(name) {
            return Err(Refused(format!("{name:?} is not a plain user name")));
        }
        let mut asked = 0;
        let mut seen = BTreeSet::new();
        for path in SUDOS {
            // The same program under two names is asked once.
            let Ok(real) = std::fs::canonicalize(path) else { continue };
            if !seen.insert(real.clone()) {
                continue;
            }
            let mut cmd = std::process::Command::new(&real);
            cmd.args(["-n", "-l", "-U", name]).env_clear().env("LC_ALL", "C").env("PATH", "/usr/bin:/bin");
            let (status, out, err) = crate::run_capped(&mut cmd, 64 * 1024).map_err(|e| Refused(format!("cannot run {}: {e}", real.display())))?;
            if sudo_answer(name, status.success(), &out, &err).map_err(|e| Refused(format!("{}: {}", real.display(), e.0)))? {
                return Ok(true);
            }
            asked += 1;
        }
        if asked == 0 && std::path::Path::new("/etc/sudoers").exists() {
            return Err(Refused("/etc/sudoers exists but no sudo program was found to ask".into()));
        }
        Ok(false)
    }

    fn sudoers_group(&self, name: &str, gid: u32) -> Result<Option<String>, Refused> {
        sudoers_naming_group(Path::new("/etc"), name, gid)
    }
    fn polkit_names(&self, names: &[String]) -> Result<Option<String>, Refused> {
        for dir in PKLA_DIRS {
            if std::path::Path::new(dir).exists() && std::fs::read_dir(dir).map_err(|e| Refused(format!("{dir}: {e}")))?.next().is_some() {
                return Err(Refused(format!("{dir} holds old-style polkit rules, which aren't checked")));
            }
        }
        for dir in POLKIT_DIRS {
            let list = match std::fs::read_dir(dir) {
                Ok(l) => l,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(Refused(format!("{dir}: {e}"))),
            };
            for e in list {
                let e = e.map_err(|e| Refused(format!("{dir}: {e}")))?;
                let p = e.path();
                if p.extension().and_then(|x| x.to_str()) != Some("rules") {
                    continue;
                }
                let text = std::fs::read_to_string(&p).map_err(|e| Refused(format!("{}: {e}", p.display())))?;
                if let Some(n) = polkit_mentions(&text, names) {
                    return Ok(Some(format!("{} ({n})", p.display())));
                }
            }
        }
        Ok(None)
    }

    fn root_controlled(&self, path: &str) -> Result<bool, Refused> {
        use std::os::unix::fs::MetadataExt;
        if !path.starts_with('/') || path.split('/').any(|c| c == ".." || c == ".") {
            return Ok(false);
        }
        let ok = |m: &std::fs::Metadata| !m.file_type().is_symlink() && m.uid() == 0 && m.mode() & 0o022 == 0;
        let mut cur = std::path::PathBuf::from("/");
        let root = std::fs::symlink_metadata(&cur).map_err(|e| Refused(format!("/: {e}")))?;
        if !ok(&root) {
            return Ok(false);
        }
        for part in path.split('/').filter(|c| !c.is_empty()) {
            cur.push(part);
            match std::fs::symlink_metadata(&cur) {
                Ok(m) if ok(&m) => {}
                Ok(_) => return Ok(false),
                // A file that doesn't exist yet would be created by root in a root-controlled folder.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(true),
                Err(e) => return Err(Refused(format!("{}: {e}", cur.display()))),
            }
        }
        Ok(true)
    }
}

/// Whether a polkit rules file names any of `names` as a quoted user or group: `"x"`,
/// `'x'`, `"unix-user:x"`, `"unix-group:x"`. Over-matching only refuses more.
pub fn polkit_mentions(text: &str, names: &[String]) -> Option<String> {
    for n in names {
        if n.is_empty() {
            continue;
        }
        for q in ['"', '\''] {
            for form in [n.clone(), format!("unix-user:{n}"), format!("unix-group:{n}")] {
                if text.contains(&format!("{q}{form}{q}")) {
                    return Some(n.clone());
                }
            }
        }
    }
    None
}

/// Read `sudo -l -U <name>`'s answer (in the C locale). Anything but one of its two known
/// answers, or any warning on stderr (a rule it skipped), is "can't tell".
pub fn sudo_answer(name: &str, ok: bool, out: &str, err: &str) -> Result<bool, Refused> {
    let not_allowed = format!("User {name} is not allowed to run sudo");
    let allowed = format!("User {name} may run the following commands");
    if !err.trim().is_empty() {
        return Err(Refused(format!("sudo -l -U {name} warned: {}", err.trim().chars().take(200).collect::<String>())));
    }
    match (ok, out.contains(&allowed), out.contains(&not_allowed)) {
        (true, true, false) => Ok(true),
        (true, false, true) => Ok(false),
        _ => Err(Refused(format!("sudo -l -U {name} gave no clear answer: {}", out.trim().chars().take(200).collect::<String>()))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A machine described in plain data.
    #[derive(Default)]
    struct Fake {
        users: Vec<(&'static str, u32, u32, Vec<u32>)>,
        groups: Vec<(&'static str, u32)>,
        sudo: Vec<&'static str>,
        broken: Vec<&'static str>,
        polkit: &'static str,
        writable: Vec<&'static str>,
        not_files: Vec<&'static str>,
    }

    impl Accounts for Fake {
        fn by_name(&self, name: &str) -> Result<Option<Account>, Refused> {
            if self.broken.contains(&name) {
                return Err(Refused("NSS is down".into()));
            }
            Ok(self.users.iter().find(|u| u.0 == name).map(|u| Account { name: u.0.into(), uid: u.1, gid: u.2 }))
        }
        fn by_uid(&self, uid: u32) -> Result<Option<Account>, Refused> {
            Ok(self.users.iter().find(|u| u.1 == uid).map(|u| Account { name: u.0.into(), uid: u.1, gid: u.2 }))
        }
        fn group_ids(&self, a: &Account) -> Result<Vec<u32>, Refused> {
            let u = self.users.iter().find(|u| u.0 == a.name).unwrap();
            Ok(std::iter::once(u.2).chain(u.3.iter().copied()).collect())
        }
        fn group_by_name(&self, name: &str) -> Result<Option<u32>, Refused> {
            Ok(self.groups.iter().find(|g| g.0 == name).map(|g| g.1))
        }
        fn group_name(&self, gid: u32) -> Result<Option<String>, Refused> {
            Ok(self.groups.iter().find(|g| g.1 == gid).map(|g| g.0.into()))
        }
        fn has_sudo_rules(&self, name: &str) -> Result<bool, Refused> {
            Ok(self.sudo.contains(&name))
        }
        fn sudoers_group(&self, _: &str, _: u32) -> Result<Option<String>, Refused> {
            Ok(None)
        }
        fn polkit_names(&self, names: &[String]) -> Result<Option<String>, Refused> {
            Ok(polkit_mentions(self.polkit, names).map(|n| format!("test.rules ({n})")))
        }
        fn root_controlled(&self, path: &str) -> Result<bool, Refused> {
            Ok(!self.writable.iter().any(|w| path.starts_with(w)))
        }
        fn regular_file(&self, path: &str) -> Result<bool, Refused> {
            Ok(!self.not_files.contains(&path))
        }
    }

    fn machine() -> Fake {
        Fake {
            users: vec![
                ("root", 0, 0, vec![]),
                ("toor", 0, 0, vec![]),
                ("shop", 1001, 1001, vec![]),
                ("shop2", 1001, 1001, vec![]),
                ("alice", 1000, 1000, vec![27]),
                ("logs", 1002, 1002, vec![4]),
                ("gshank-recv", 990, 990, vec![]),
                ("recv2", 990, 990, vec![]),
                ("ops", 1003, 1003, vec![]),
                ("mon", 1004, 1004, vec![]),
                ("notes", 1005, 1005, vec![]),
                ("reader", 1006, 1006, vec![1005]),
                ("shared", 1007, 1007, vec![1100]),
                ("emp", 1008, 1008, vec![1200]),
                ("named", 1009, 1009, vec![]),
                ("borrower", 1010, 1000, vec![]),
            ],
            groups: vec![
                ("root", 0),
                ("adm", 4),
                ("sudo", 27),
                ("shop", 1001),
                ("alice", 1000),
                ("logs", 1002),
                ("gshank-recv", 990),
                ("ops", 1003),
                ("mon", 1004),
                ("notes", 1005),
                ("reader", 1006),
                ("shared", 1007),
                ("shop-readers", 1100),
                ("empower", 1200),
                ("emp", 1008),
                ("named", 1009),
                ("docker", 998),
                ("worker", 1300),
            ],
            sudo: vec!["ops"],
            broken: vec![],
            polkit: "polkit.addRule(function(action, subject) { if (subject.user == \"named\") return polkit.Result.YES; });",
            writable: vec!["/services/"],
            not_files: vec![],
        }
    }

    fn allow(groups: &[&str]) -> Vec<String> {
        groups.iter().map(|g| g.to_string()).collect()
    }

    #[test]
    fn plain_accounts_pass_and_privileged_ones_are_refused() {
        let m = machine();
        assert_eq!(user_refusal(&m, "shop", &[]), None);
        assert_eq!(user_refusal(&m, "1001", &[]), None);
        assert_eq!(user_refusal(&m, "shared", &allow(&["shop-readers"])), None, "a listed group");
        for (u, why) in [
            ("root", "uid 0"),
            ("toor", "uid 0"),
            ("0", "uid 0"),
            ("alice", "sudo"),
            ("logs", "adm"),
            ("gshank-recv", "own account"),
            ("recv2", "own account"),
            ("ops", "sudo grants"),
            ("reader", "notes is not one envs.toml allows"),
            ("shared", "shop-readers is not one envs.toml allows"),
            ("emp", "empower"),
            ("named", "polkit"),
            ("borrower", "alice is not one envs.toml allows"),
            ("nobody-here", "does not exist"),
            ("4242", "does not exist"),
            ("-U", "plain user name"),
            ("Mi", "plain user name"),
        ] {
            let r = user_refusal(&m, u, &[]).unwrap_or_else(|| panic!("{u} passed"));
            assert!(r.contains(why), "{u}: {r}");
        }
        // Listing a powerful group doesn't make it allowed.
        assert!(user_refusal(&m, "alice", &allow(&["sudo"])).unwrap().contains("power"));
    }

    #[test]
    fn a_name_sharing_a_uid_is_checked_as_the_name_the_uid_resolves_to() {
        let mut m = machine();
        // shop2 shares shop's uid, but the uid resolves to shop; make shop powerful.
        m.users.iter_mut().find(|u| u.0 == "shop").unwrap().3.push(27);
        assert!(user_refusal(&m, "shop2", &[]).is_some(), "refused: by shop's group, or shop's sudo");
    }

    #[test]
    fn a_lookup_error_is_a_refusal_never_a_pass() {
        let mut m = machine();
        m.broken.push("gshank-recv");
        assert!(user_refusal(&m, "shop", &[]).unwrap().contains("can't be checked"));
    }

    #[test]
    fn sudos_answers_are_read_strictly() {
        assert_eq!(sudo_answer("shop", true, "User shop is not allowed to run sudo on web1.\n", ""), Ok(false));
        assert_eq!(
            sudo_answer(
                "shop",
                true,
                "Matching Defaults entries for shop on web1:\n    env_reset\n\nUser shop may run the following commands on web1:\n    (ALL) NOPASSWD: /usr/bin/true\n",
                ""
            ),
            Ok(true)
        );
        assert!(sudo_answer("shop", false, "", "sudo: you must be root to use -U\n").is_err(), "not root");
        assert!(sudo_answer("shop", true, "", "").is_err(), "silence");
        assert!(sudo_answer("shop", true, "User shops is not allowed to run sudo", "").is_err(), "another user's answer");
        assert!(sudo_answer("shop", true, "User shop is not allowed to run sudo\nUser shop may run the following commands", "").is_err(), "both");
        assert!(sudo_answer("shop", true, "User shop is not allowed to run sudo", "sudo-rs: unsupported directive netgroup, skipped").is_err(), "a skipped rule");
    }

    #[test]
    fn polkit_names_are_found_in_their_usual_forms() {
        let names = allow(&["shop", "wheelish"]);
        assert_eq!(polkit_mentions("subject.isInGroup(\"wheelish\")", &names).as_deref(), Some("wheelish"));
        assert_eq!(polkit_mentions("return [\"unix-user:shop\"];", &names).as_deref(), Some("shop"));
        assert_eq!(polkit_mentions("subject.user == 'shop'", &names).as_deref(), Some("shop"));
        assert_eq!(polkit_mentions("subject.isInGroup(\"sudo\") /* shop */", &names), None);
        assert_eq!(polkit_mentions("return [\"unix-user:1001\"];", &allow(&["1001"])).as_deref(), Some("1001"), "numeric ids");
    }

    /// The example journal reader: env logs-collector's account and its unit.
    const READER: &str = "logship";
    const UNIT: &str = "logship.service";

    /// machine() plus the reader's account in systemd-journal (999).
    fn journal_machine() -> Fake {
        let mut m = machine();
        m.users.insert(0, (READER, 1400, 1400, vec![999]));
        m.users.push(("logalias", 1400, 1402, vec![999])); // its own primary group: only 999 can refuse it
        m.users.push(("otherreader", 1401, 1401, vec![999]));
        m.groups.push(("systemd-journal", 999));
        m.groups.push((READER, 1400));
        m.groups.push(("otherreader", 1401));
        m.groups.push(("logalias", 1402));
        m
    }

    /// The reader's unit as systemctl shows it with both drop-ins (the UI fixture, renamed).
    fn collector() -> String {
        let s = with(&with(&with(&fixture("show-notes-ui-service.txt"), "User", READER), "Group", READER), "Id", UNIT);
        with(
            &with(&with(&with(&s, "IPAddressDeny", JOURNAL_DENY), "IPAddressAllow", JOURNAL_ALLOW), "InaccessiblePaths", "-/run/systemd/resolve -/run/dbus"),
            "RestrictAddressFamilies",
            JOURNAL_FAMILIES,
        )
    }

    #[test]
    fn only_the_journal_reader_may_hold_systemd_journal_and_only_where_its_env_says() {
        let m = journal_machine();
        // Hooks: the reader, with the env's field, as itself.
        assert_eq!(user_refusal_journal(&m, READER, &[], Some(READER)), None);
        assert!(user_refusal_journal(&m, READER, &[], None).unwrap().contains("systemd-journal gives power"), "no field");
        assert!(user_refusal(&m, READER, &[]).is_some(), "the old entry point never excepts");
        assert!(user_refusal_journal(&m, "1400", &[], Some(READER)).is_some(), "by uid, not its name");
        assert!(user_refusal_journal(&m, "logalias", &[], Some(READER)).is_some(), "an alias on its uid");
        assert!(user_refusal_journal(&m, "otherreader", &[], Some(READER)).is_some(), "another account in the group");
        // Another env's reader name never excepts this one.
        assert!(user_refusal_journal(&m, READER, &[], Some("otherreader")).is_some(), "named for another reader");
        // The unit: only <reader>.service, with the limits, with the field.
        assert_eq!(unit_check_journal(&m, UNIT, &collector(), &[], &[], Some(READER)).map(|_| ()), Ok(()));
        assert!(unit_check_journal(&m, UNIT, &collector(), &[], &[], None).unwrap_err().contains("gives power"), "no field");
        let other = with(&collector(), "Id", "logship-extra.service");
        assert!(unit_check_journal(&m, "logship-extra.service", &other, &[], &[], Some(READER)).unwrap_err().contains("gives power"), "another unit as the reader");
        assert!(unit_check_journal(&m, UNIT, &collector(), &[], &[], Some("otherreader")).unwrap_err().contains("gives power"), "the field names another reader");
        let e = unit_check_journal(&m, UNIT, &with(&collector(), "IPAddressAllow", ""), &[], &[], Some(READER)).unwrap_err();
        assert!(e.contains("runs as logship in systemd-journal"), "{e}");
        // systemd prints these lists in hash order: any order of the same entries passes.
        let reordered = with(
            &with(&with(&collector(), "IPAddressDeny", "::/0 0.0.0.0/0"), "InaccessiblePaths", "/run/dbus -/run/systemd/resolve /var/x"),
            "RestrictAddressFamilies",
            "AF_INET6 AF_INET",
        );
        assert_eq!(unit_check_journal(&m, UNIT, &reordered, &[], &[], Some(READER)).map(|_| ()), Ok(()));
        for (k, v) in [
            ("IPAddressDeny", ""),
            ("IPAddressDeny", "0.0.0.0/0"),
            ("IPAddressAllow", "127.0.0.1/32 0.0.0.0/0"),
            ("IPAddressAllow", "127.0.0.0/8 ::1/128"),
            ("IPAddressAllow", "127.0.0.1/32 127.0.0.1/32 127.0.0.53/32"),
            ("IPAddressAllow", ""),
            ("InaccessiblePaths", "-/run/dbus"),
            ("InaccessiblePaths", ""),
            ("RestrictAddressFamilies", ""),
            ("RestrictAddressFamilies", "AF_INET AF_INET6 AF_UNIX"),
            ("RestrictAddressFamilies", "~AF_UNIX"),
        ] {
            let e = unit_check_journal(&m, UNIT, &with(&collector(), k, v), &[], &[], Some(READER)).unwrap_err();
            assert!(e.contains("must have IPAddressDeny"), "{k}={v}: {e}");
        }
        // A pending drop-in: the reload message, not the limits one.
        let e = unit_check_journal(&m, UNIT, &with(&with(&collector(), "IPAddressAllow", ""), "NeedDaemonReload", "yes"), &[], &[], Some(READER)).unwrap_err();
        assert!(e.contains("daemon-reload"), "{e}");
        for g in ["systemd-journal", "999"] {
            let e = unit_check_journal(&m, UNIT, &with(&collector(), "SupplementaryGroups", g), &[], &[], Some(READER)).unwrap_err();
            assert!(e.contains("gives power"), "the unit naming it itself ({g}): {e}");
            let e = unit_check_journal(&m, UNIT, &with(&collector(), "Group", g), &[], &[], Some(READER)).unwrap_err();
            assert!(e.contains("gives power"), "as Group= ({g}): {e}");
        }
        // Wider rights on the account are still refused.
        let mut m2 = journal_machine();
        m2.users[0].3.push(4);
        assert!(user_refusal_journal(&m2, READER, &[], Some(READER)).unwrap().contains("adm"), "also in adm");
        // systemd-journal as its primary group.
        let mut m3 = journal_machine();
        m3.users[0] = (READER, 1400, 999, vec![]);
        assert!(user_refusal_journal(&m3, READER, &[], Some(READER)).is_some(), "primary group");
        // An alias listed first, so the uid resolves to it: its own groups get no exception.
        let mut m5 = journal_machine();
        let alias = m5.users.iter().position(|u| u.0 == "logalias").unwrap();
        let a = m5.users.remove(alias);
        m5.users.insert(0, a);
        let r = user_refusal_journal(&m5, READER, &[], Some(READER));
        assert!(r.as_deref().is_some_and(|w| w.contains("systemd-journal")), "alias first: {r:?}");
        assert!(unit_check_journal(&m5, UNIT, &collector(), &[], &[], Some(READER)).is_err(), "alias first, unit");
        // A powerful group sharing the gid.
        let mut m4 = journal_machine();
        m4.groups.push(("disk", 999));
        assert!(user_refusal_journal(&m4, READER, &[], Some(READER)).is_some(), "disk shares gid 999");
    }

    #[test]
    fn groups_are_checked_against_the_allow_list() {
        let m = machine();
        assert_eq!(group_refusal(&m, "worker", &allow(&["worker"])), None);
        for (g, allowed) in
            [("worker", vec![]), ("root", vec![]), ("0", vec![]), ("adm", allow(&["adm"])), ("docker", allow(&["docker"])), ("nope", vec![]), ("31337", vec![]), ("a b", vec![])]
        {
            assert!(group_refusal(&m, g, &allowed).is_some(), "{g}");
        }
    }

    fn fixture(name: &str) -> String {
        std::fs::read_to_string(format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
    }

    /// Replace one property's line (or add it) in real `systemctl show` output.
    fn with(show: &str, key: &str, value: &str) -> String {
        let mut found = false;
        let mut out: Vec<String> = show
            .lines()
            .map(|l| {
                if l.split_once('=').is_some_and(|(k, _)| k == key) {
                    found = true;
                    format!("{key}={value}")
                } else {
                    l.to_string()
                }
            })
            .collect();
        if !found {
            out.push(format!("{key}={value}"));
        }
        out.join("\n")
    }

    /// A real UI unit, running as `notes`.
    fn ui() -> String {
        with(&with(&fixture("show-notes-ui-service.txt"), "User", "notes"), "Group", "notes")
    }

    const UI: &str = "notes-ui.service";

    fn check(m: &Fake, unit: &str, show: &str) -> Result<Vec<String>, String> {
        unit_check(m, unit, show, &[], &[])
    }

    #[test]
    fn a_real_unit_with_a_plain_user_passes() {
        let related = check(&machine(), UI, &ui()).unwrap();
        assert!(related.is_empty(), "{related:?}");
    }

    #[test]
    fn real_root_units_are_refused() {
        let m = machine();
        for (unit, file) in [("cron.service", "show-cron-service.txt"), ("ssh.service", "show-ssh-service.txt"), ("systemd-journald.service", "show-systemd-journald-service.txt")]
        {
            let show = fixture(file);
            assert!(check(&m, unit, &show).is_err(), "{unit}");
            let r = check(&m, unit, &with(&show, "NoNewPrivileges", "yes")).unwrap_err();
            assert!(r.contains("root") || r.contains("uid 0") || r.contains("Ambient") || r.contains("flag") || r.contains("opens"), "{unit}: {r}");
        }
    }

    /// `LoadCredential=` (docs/root-run-units.md): only ID:/path, inside the env's credentials
    /// folders, root-controlled, a regular file; anything else refused, as with no folder.
    #[test]
    fn credentials_load_only_from_the_envs_root_controlled_folders() {
        let mut m = machine();
        m.writable = vec!["/etc/mon/secrets/open"];
        m.not_files = vec!["/etc/mon/secrets/adir"];
        let folders = ["/etc/mon/secrets/".to_string()];
        let base = ui();
        let try_cred = |k: &str, v: &str| unit_check(&m, UI, &with(&base, k, v), &[], &folders);
        try_cred("LoadCredential", "pushover:/etc/mon/secrets/pushover").unwrap();
        try_cred("LoadCredentialEncrypted", "k:/etc/mon/secrets/k.cred").unwrap();
        for (v, why) in [
            ("pushover", "ID:/path"),
            ("pushover:", "ID:/absolute/path"),
            (":/etc/mon/secrets/pushover", "ID:/absolute/path"),
            ("p:relative/path", "ID:/absolute/path"),
            ("p%i:/etc/mon/secrets/x", "ID:/absolute/path"),
            ("p:/etc/mon/secrets/%i", "no %"),
            ("p:/etc/mon/secrets/../../shadow", "no %, . or .."),
            ("p:/etc/mon/secrets/", "plain file path"),
            ("p:/etc/shadow", "isn't inside"),
            ("p:/etc/mon/secrets2/x", "isn't inside"),
            ("p:/etc/mon/secrets/open/x", "isn't root-controlled"),
            ("p:/etc/mon/secrets/adir", "isn't a regular file"),
        ] {
            let r = try_cred("LoadCredential", v).expect_err(&format!("LoadCredential={v} passed"));
            assert!(r.contains(why), "{v}: {r}");
        }
        let r = unit_check(&m, UI, &with(&base, "LoadCredential", "p:/etc/mon/secrets/pushover"), &[], &[]).unwrap_err();
        assert!(r.contains("lists no credentials folder"), "{r}");
    }

    #[test]
    fn each_unit_rule_refuses() {
        let m = machine();
        let base = ui();
        for (k, v, why) in [
            ("NoNewPrivileges", "no", "NoNewPrivileges"),
            ("RefuseManualStop", "yes", "RefuseManualStop=yes"),
            ("RefuseManualStart", "yes", "RefuseManualStart=yes"),
            ("User", "alice", "sudo"),
            ("User", "root", "uid 0"),
            ("User", "", "runs as root"),
            ("Group", "adm", "adm"),
            ("Group", "worker", "not one envs.toml allows"),
            ("SupplementaryGroups", "notes docker", "docker"),
            ("SupplementaryGroups", "0", "gid 0"),
            ("AmbientCapabilities", "cap_net_bind_service", "Ambient"),
            ("PermissionsStartOnly", "yes", "PermissionsStartOnly"),
            ("NeedDaemonReload", "yes", "daemon-reload"),
            ("LoadState", "not-found", "not loaded"),
            ("Id", "other.service", "not this unit"),
            ("ExecStartPre", "/bin/true", "ExecStartPreEx"),
            ("ExecStartPreEx", "{ path=/bin/true ; argv[]=/bin/true ; flags=privileged }", "privileged"),
            ("ExecFutureThing", "{ path=/bin/true ; argv[]=/bin/true }", "don't know"),
            // What systemctl really prints: the kind, with no path.
            ("StandardOutput", "append", "opens a file"),
            ("StandardError", "truncate", "opens a file"),
            ("StandardInput", "file", "opens a file"),
            ("StandardOutput", "append:/services/notes/ui.log", "opens a file"),
            ("EnvironmentFiles", "/services/notes/env (ignore_errors=no)", "opens"),
            ("LoadCredential", "[unprintable]", "lists no credentials folder"),
            // What helper::show adds from D-Bus, which systemctl show leaves out.
            ("LoadCredential", "pushover:/etc/mon-watch/pushover", "lists no credentials folder"),
            ("LoadCredentialEncrypted", "k:/etc/credstore.encrypted/k", "lists no credentials folder"),
            ("BindReadOnlyPaths", "/services/x/tok:/run/tok", "opens or mounts"),
            ("TTYPath", "/dev/tty1", "opens or mounts"),
            ("PAMName", "login", "opens or mounts"),
            ("OpenFile", "/etc/shadow:shadow:read-only", "opens or mounts"),
            ("ImportCredential", "*", "opens or mounts"),
            ("StandardInput", "tty", "terminal"),
            ("StandardOutput", "tty-force", "terminal"),
            ("OnFailure", "notify@x.socket", "only services"),
            ("OnFailure", "reboot.target", "take the machine down"),
            ("Wants", "poweroff.target", "take the machine down"),
            ("Requires", "rescue.target", "take the machine down"),
            ("FailureAction", "reboot-force", "whole machine"),
            ("SuccessAction", "poweroff", "whole machine"),
            ("StartLimitAction", "reboot", "whole machine"),
            ("JobTimeoutAction", "exit", "whole machine"),
        ] {
            let r = check(&m, UI, &with(&base, k, v)).expect_err(&format!("{k}={v} passed"));
            assert!(r.contains(why), "{k}={v}: {r}");
        }
        // Root-controlled paths and plain output are fine.
        for (k, v) in
            [("StandardOutput", "journal"), ("StandardError", "inherit"), ("StandardInput", "null"), ("TTYPath", ""), ("EnvironmentFiles", "/etc/notes/env (ignore_errors=no)")]
        {
            check(&m, UI, &with(&base, k, v)).unwrap_or_else(|e| panic!("{k}={v}: {e}"));
        }
        assert!(check(&m, "notes-ui.socket", &with(&base, "Id", "notes-ui.socket")).unwrap_err().contains("only .service"));
    }

    #[test]
    fn exec_flags_are_allowed_only_from_a_short_list() {
        let m = machine();
        let base = ui();
        for ex in [
            "{ path=/bin/true ; argv[]=/bin/true ; flags=privileged ; start_time=[n/a] }",
            "{ path=/bin/true ; argv[]=/bin/true ; flags=ignore-failure ambient ; start_time=[n/a] }",
            "{ path=/bin/true ; argv[]=/bin/true ; flags=no-setuid }",
            "{ path=/bin/true ; argv[]=/bin/true ; flags=some-future-flag }",
            // An argument that looks like a harmless flags field can't hide the real one.
            "{ path=/bin/true ; argv[]=/bin/true ; flags= ; x ; flags=privileged }",
        ] {
            assert!(check(&m, UI, &with(&base, "ExecStartEx", ex)).is_err(), "{ex}");
        }
        for ex in ["{ path=/bin/true ; argv[]=/bin/true ; flags=ignore-failure }", "{ path=/bin/true ; argv[]=/bin/true ; flags= }"] {
            check(&m, UI, &with(&base, "ExecStartEx", ex)).unwrap_or_else(|e| panic!("{ex}: {e}"));
        }
        let two = format!(
            "{base}\nExecStartPost={{ path=/bin/a }}\nExecStartPost={{ path=/bin/b }}\nExecStartPostEx={{ path=/bin/a ; flags= }}\nExecStartPostEx={{ path=/bin/b ; flags=privileged }}"
        );
        assert!(check(&m, UI, &two).unwrap_err().contains("privileged"), "the second command's flags count");
    }

    #[test]
    fn dynamic_users_are_named_as_systemd_names_them() {
        assert_eq!(dynamic_user_name("mon.service"), "mon");
        assert_eq!(dynamic_user_name("ops@x.service"), "ops");
        assert_eq!(dynamic_user_name("a.b.service"), "a.b");
        let m = machine();
        let dynamic = with(&with(&with(&ui(), "User", ""), "DynamicUser", "yes"), "Group", "");
        let as_unit = |u: &str| with(&dynamic, "Id", u);
        check(&m, "fresh.service", &as_unit("fresh.service")).unwrap();
        check(&m, "mon.service", &as_unit("mon.service")).unwrap();
        // Stopped, it still shows Group=mon, a group that exists only while it runs.
        check(&m, "mon.service", &with(&as_unit("mon.service"), "Group", "mon")).unwrap();
        assert!(check(&m, "mon.service", &with(&as_unit("mon.service"), "Group", "docker")).is_err(), "only its own group");
        assert!(check(&m, "ops.service", &as_unit("ops.service")).unwrap_err().contains("sudo"));
        assert!(check(&m, "ops@x.service", &as_unit("ops@x.service")).unwrap_err().contains("sudo"), "a template instance");
        assert!(check(&m, "docker.service", &as_unit("docker.service")).unwrap_err().contains("docker"), "reuses a powerful group");
        // DynamicUser=yes with a User= that doesn't exist yet is a fresh dynamic user.
        check(&m, UI, &with(&with(&with(&ui(), "DynamicUser", "yes"), "User", "newname"), "Group", "")).unwrap();
        assert!(check(&m, UI, &with(&with(&ui(), "DynamicUser", "yes"), "User", "newname")).unwrap_err().contains("not one envs.toml allows"), "another account's group");
    }

    #[test]
    fn properties_shown_twice() {
        let m = machine();
        let twice = format!("{}\nUser=root", ui());
        assert!(check(&m, UI, &twice).unwrap_err().contains("twice"));
        let list = format!("{}\nDeviceAllow=/dev/null rw\nDeviceAllow=/dev/zero rw", ui());
        check(&m, UI, &list).unwrap();
    }

    #[test]
    fn related_units_are_checked_in_turn() {
        let m = machine();
        let main = with(&with(&ui(), "OnFailure", "notify@notes-ui.service"), "Wants", "network-online.target notes-sync.service");
        let related = check(&m, UI, &main).unwrap();
        assert_eq!(related, vec!["notes-sync.service", "notify@notes-ui.service"]);
        let units = |root_notify: bool| {
            let main = main.clone();
            move |u: &str| -> Result<String, Refused> {
                Ok(match u {
                    UI => main.clone(),
                    "notify@notes-ui.service" if root_notify => with(&with(&ui(), "User", ""), "Id", u),
                    _ => with(&ui(), "Id", u),
                })
            }
        };
        check_units(&m, &[UI.to_string()], &[], &[], &units(false)).unwrap();
        let e = check_units(&m, &[UI.to_string()], &[], &[], &units(true)).unwrap_err();
        assert!(e.0.contains("notify@notes-ui.service") && e.0.contains("a restart of notes-ui.service"), "{e}");
    }

    #[test]
    fn the_real_system_answers_for_this_machine() {
        let s = System;
        let root = s.by_name("root").unwrap().expect("root exists");
        assert_eq!(root.uid, 0);
        assert_eq!(s.by_uid(0).unwrap().unwrap().name, "root");
        assert!(s.group_ids(&root).unwrap().contains(&0));
        assert_eq!(s.group_name(0).unwrap().as_deref(), Some("root"));
        assert_eq!(s.group_by_name("root").unwrap(), Some(0));
        assert!(s.by_name("no-such-user-greenshank").unwrap().is_none());
        assert!(user_refusal(&s, "root", &[]).is_some());
        // Inside a user namespace (a sandboxed check) root's files show as the
        // overflow uid, so root's control of them can't be seen from here.
        use std::os::unix::fs::MetadataExt;
        if std::fs::metadata("/etc/passwd").unwrap().uid() != 0 {
            eprintln!("skipped the ownership checks: root's ownership is hidden here (a user namespace)");
            return;
        }
        assert!(s.root_controlled("/etc/passwd").unwrap());
        assert!(s.root_controlled("/etc/no-such-file-greenshank").unwrap(), "a new file in a root folder");
        assert!(!s.root_controlled("/tmp/x").unwrap(), "/tmp is world-writable");
        assert!(!s.root_controlled(env!("CARGO_MANIFEST_DIR")).unwrap());
        assert!(!s.root_controlled("/usr/../tmp/x").unwrap());
    }

    #[test]
    fn kvm_is_allowed_when_an_env_lists_it() {
        assert!(!POWERFUL_GROUPS.contains(&"kvm"), "kvm runs VMs, not root");
        let mut m = machine();
        m.groups.push(("kvm", 993));
        m.users.push(("vmuser", 1020, 1020, vec![993]));
        m.groups.push(("vmuser", 1020));
        assert!(user_refusal(&m, "vmuser", &[]).is_some(), "not listed: refused");
        assert_eq!(user_refusal(&m, "vmuser", &allow(&["kvm"])), None, "listed: allowed");
    }

    #[test]
    fn plain_names_start_lowercase_and_stay_boring() {
        for ok in ["a", "shop", "notes", "a-b_c9", &"a".repeat(32)] {
            assert!(plain_name(ok), "{ok}");
        }
        for bad in ["", "A", "9a", "-a", "a b", "a.b", "a/b", "a\\x", "Ü", &"a".repeat(33)] {
            assert!(!plain_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn sudoers_text_is_folded_as_sudo_matches_it() {
        assert_eq!(sudoers_fold(b"USER"), "user");
        assert_eq!(sudoers_fold(b"%\"worker\""), "%worker", "quotes dropped");
        assert_eq!(sudoers_fold(b"\\x77orker"), "worker", "a hex escape decodes");
        assert_eq!(sudoers_fold(b"a\\nb"), "anb", "a backslash takes its next character");
        assert_eq!(sudoers_fold(b"\\xzz"), "xzz", "a bad hex escape loses its backslash");
    }

    #[test]
    fn a_sudoers_file_naming_a_group_is_found_wherever_sudo_reads_it() {
        let d = tempfile::tempdir().unwrap();
        let etc = d.path();
        // Nothing at all: no file, no directory.
        assert_eq!(sudoers_naming_group(etc, "worker", 1300).unwrap(), None);
        let mk = |f: &str, b: &[u8]| {
            let p = etc.join(f);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, b).unwrap();
        };
        // A plain name in the main file, case-folded, in its named and named-by-colon forms.
        mk("sudoers", b"%WORKER=(ALL) ALL\n%:Worker=(ALL) ALL\n");
        assert!(sudoers_naming_group(etc, "worker", 1300).unwrap().is_some());
        // The number form, with or without a colon, and with leading zeros.
        mk("sudoers.d/50", b"%#01300 ALL=(ALL) ALL\n%:#1300 ALL=(ALL) ALL\n");
        let g = etc.join("sudoers.d").join("50").display().to_string();
        std::fs::remove_file(etc.join("sudoers")).unwrap();
        assert_eq!(sudoers_naming_group(etc, "other", 1300).unwrap().as_deref(), Some(g.as_str()), "%#gid in sudoers.d");
        // A hex escape decodes to the name.
        mk("sudoers.d/60", b"%wor\x6b\x65r=(ALL) ALL\n");
        assert!(sudoers_naming_group(etc, "worker", 1300).unwrap().is_some());
        // A longer name sharing the prefix is not the group.
        mk("sudoers.d/70", b"%workers=(ALL) ALL\n");
        assert!(sudoers_naming_group(etc, "worker-x", 99999).unwrap().is_none(), "no such group: nothing names it");
        // A link in sudoers.d is followed, as sudo follows it.
        std::fs::create_dir(etc.join("outside")).unwrap();
        std::fs::write(etc.join("outside").join("x"), b"%linkonly=(ALL) ALL\n").unwrap();
        std::os::unix::fs::symlink(etc.join("outside").join("x"), etc.join("sudoers.d").join("90")).unwrap();
        let f = sudoers_naming_group(etc, "linkonly", 99999).unwrap().unwrap();
        assert!(f.ends_with("90"), "the linked file: {f}");
        std::fs::remove_file(etc.join("sudoers.d").join("90")).unwrap();
        // The sudo-rs file is read when present.
        std::fs::write(etc.join("sudoers-rs"), b"%worker=(ALL) ALL\n").unwrap();
        assert!(sudoers_naming_group(etc, "worker", 1300).unwrap().is_some());
        // An include of anything but sudoers.d itself is not checked, so it is an error.
        std::fs::write(etc.join("sudoers-rs"), b"@include /etc/other\n").unwrap();
        let r = sudoers_naming_group(etc, "worker", 1300).unwrap_err().0;
        assert!(r.contains("/etc/other"), "{r}");
        // An includedir of some other folder is checked nowhere, so it is refused too.
        std::fs::write(etc.join("sudoers-rs"), b"@includedir /somewhere/else\n").unwrap();
        let r = sudoers_naming_group(etc, "worker", 1300).unwrap_err().0;
        assert!(r.contains("/somewhere/else"), "{r}");
    }
}
