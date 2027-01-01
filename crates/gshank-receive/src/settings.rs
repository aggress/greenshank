//! `/services/greenshank-receive/envs.toml`: written by the operator by hand, owned by root.
//! The only source of truth about which apps this machine runs and who may approve.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::{Refused, refuse};

/// The receiver's own folder: settings, state and freezes. No app may live inside it.
pub const RECEIVER_ROOT: &str = "/services/greenshank-receive";

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// This machine's name, as statements spell it (`host=`).
    pub host: String,
    /// The folder every app lives in, one folder each (`<apps_root>/<name>`). Default
    /// `/services`. Hooks see it empty except their own app.
    #[serde(default)]
    pub apps_root: Option<PathBuf>,
    pub env: BTreeMap<String, EnvSettings>,
    /// Root's own node_exporter folder, read before any other, where the root helper writes
    /// the added-passkeys alert (docs/passkey-add.md). Default
    /// `/var/lib/node_exporter/textfile-root`.
    #[serde(default)]
    pub alert_dir: Option<PathBuf>,
    /// Passkeys added from the phone (`passkeys-added.json` beside this file), as
    /// [`Settings::load`] found them; empty from [`Settings::parse`].
    #[serde(skip)]
    pub added: crate::addedkeys::File,
    /// Why the added keys couldn't be read, if they couldn't: then none count, and the keys
    /// pinned by hand still do.
    #[serde(skip)]
    pub added_error: Option<String>,
    /// Who may approve root steps on this machine (docs/root-step.md): host-level and
    /// apart from every env's keys. None: this machine takes no root steps.
    #[serde(default)]
    pub root: Option<RootKeys>,
}

/// `[root]`: the passkeys whose touch runs a root step here, and the site they are bound to.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootKeys {
    pub passkeys: Vec<String>,
    pub origin: String,
    /// Key ids ([`crate::addedkeys::key_id`]) of keys added from the phone that count
    /// for root too, once their 24 hours are up. Only a key listed here or in `passkeys` counts:
    /// who approved an added key never makes it count.
    #[serde(default)]
    pub added: Vec<String>,
    /// The projects whose root steps this host takes (docs/root-step-hosts.md §3). None: any
    /// project (the screen says so). Root's own list: the server and its accounts can't widen it.
    #[serde(default)]
    pub projects: Option<Vec<String>>,
    /// Where each step's output is kept: a folder directly under /var/log. Default
    /// [`crate::rootstep::LOG_DIR`].
    #[serde(default)]
    pub log_dir: Option<String>,
    /// A group that may read the kept output: the folder is then root:<group> 0750 and each log
    /// root:<group> 0640. Without it, root's alone (0700, 0600).
    #[serde(default)]
    pub log_group: Option<String>,
}

impl RootKeys {
    /// Why this host won't take a root step from `project`, if it won't.
    pub fn project_refusal(&self, project: &str) -> Option<String> {
        match &self.projects {
            Some(ps) if !ps.iter().any(|p| p == project) => {
                Some(format!("this machine takes root steps only from {} ([root] projects in envs.toml), not {project}", ps.join(", ")))
            }
            _ => None,
        }
    }
}

/// A key that may approve a root step now, with how the host screen names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootApprover {
    pub key: String,
    /// "pinned in [root]", or the name it was added with from the phone.
    pub name: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvSettings {
    pub app: String,
    pub app_dir: PathBuf,
    /// The app's own account. Required, except for a module env, which runs nothing as an
    /// app account and must leave it out (docs/module-envs.md).
    #[serde(default)]
    pub app_user: String,
    /// The only units the root helper may stop and start for this env, in order.
    #[serde(default)]
    pub units: Vec<Unit>,
    /// Gated envs need a passkey approval for every deploy, lock and unlock.
    pub gated: bool,
    #[serde(default)]
    pub passkeys: Vec<String>,
    #[serde(default)]
    pub origin: Option<String>,
    /// Old spelling of `on_failed_migration = "lock"`.
    #[serde(default)]
    pub migrates: bool,
    /// When a release that declared migrations fails health: restore the snapshot and roll
    /// back (the default), or lock in place for a person to look.
    #[serde(default)]
    pub on_failed_migration: Option<OnFailedMigration>,
    /// State files snapshotted before each deploy, with their sidecars. Files only: a folder
    /// listed here is refused, and folders (a raw archive, say) are never copied.
    #[serde(default)]
    pub state: Vec<PathBuf>,
    /// Where this env's snapshot lives: root's own folder, on the same filesystem as the
    /// state. Default `/services/greenshank-receive/snapshots/<env>`.
    #[serde(default)]
    pub snapshot_dir: Option<PathBuf>,
    /// Windows when no deploy may run, each `"HH:MM <Zone> - HH:MM <Zone>"`.
    #[serde(default)]
    pub quiet_hours: Vec<String>,
    /// `quiet_hours`, parsed when the settings were loaded.
    #[serde(skip)]
    pub quiet: Vec<crate::quiet::QuietWindow>,
    /// Groups the env's accounts (hook and unit users) may hold besides their own.
    #[serde(default)]
    pub groups: Vec<String>,
    /// Extra one-part folder names (under /run, /var/lib, …) this env's units may use besides
    /// the app user's and their own. A temporary allowance for an app
    /// whose folder is not yet named for its app user.
    #[serde(default)]
    pub own_dirs: Vec<String>,
    /// Paths Greenshank never reads or writes: plain prefixes, a trailing `/` for a folder.
    #[serde(default)]
    pub secret_paths: Vec<String>,
    /// Folders whose files this env's units may load with `LoadCredential=` (systemd opens
    /// them as root; docs/root-run-units.md). Each is root-controlled when checked and sits
    /// outside every env's app folder, state and secret paths. Empty: `LoadCredential=` is
    /// refused.
    #[serde(default)]
    pub credentials: Vec<String>,
    /// The release's own scripts, and how each may run.
    #[serde(default)]
    pub hook: Hooks,
    /// How long each restarted service must stay up, without restarting, before the deploy
    /// moves on: `"60s"` (default) up to `"10m"`.
    #[serde(default)]
    pub settle: Option<String>,
    /// The root files a release may install for this env, each by exact path
    /// (docs/apply-root.md §2). Gated envs only.
    #[serde(default)]
    pub root_paths: Vec<RootPath>,
    /// A module env: this env deploys one module file for a program that loads modules from a
    /// folder (docs/module-envs.md).
    #[serde(default)]
    pub module: Option<ModuleSettings>,
    /// What every file of the newer root kinds (`sbin`, `accounts`, `tmpfiles`, `nginx`) is
    /// named with: `signin-` (docs/root-kinds.md). Also starts the names of the env's
    /// accounts, tmpfiles folders and www folders.
    #[serde(default)]
    pub file_prefix: Option<String>,
    /// The accounts an `accounts` file may make.
    #[serde(default)]
    pub accounts: Vec<String>,
    /// The folders a `tmpfiles` file may make or set owners and modes in.
    #[serde(default)]
    pub tmpfiles_dirs: Vec<PathBuf>,
    /// The `server_name`s this env's nginx files may serve.
    #[serde(default)]
    pub hostnames: Vec<String>,
    /// Folders in `/var/www/` this env's nginx files may serve from.
    #[serde(default)]
    pub www_dirs: Vec<PathBuf>,
    /// Exact certificate and key paths its nginx files may name.
    #[serde(default)]
    pub tls_files: Vec<PathBuf>,
    /// What its nginx variables, maps, upstreams and zones are named with: `signin_`.
    #[serde(default)]
    pub nginx_prefix: Option<String>,
    /// Local ports its nginx files may proxy to.
    #[serde(default)]
    pub nginx_ports: Vec<u16>,
    /// Other machines its nginx files may proxy to, on 443.
    #[serde(default)]
    pub nginx_upstreams: Vec<std::net::Ipv4Addr>,
    /// Other envs' snippets its nginx files may include, by exact path.
    #[serde(default)]
    pub nginx_includes: Vec<PathBuf>,
    /// The one env whose account may hold `systemd-journal` (docs/journal-exception.md): at
    /// most one env, naming its own `app_user`, in exactly the shape check_journal_reader allows.
    #[serde(default)]
    pub journal_reader: Option<String>,
}

/// What a module env deploys and how it is checked, set by the machine's admin, never by a
/// release. The file is `<modules_dir>/<service>.toml`, root:root 0644, taken from the
/// release's `<release_dir>/<service>.toml`. The program that loads it runs as `unit`, whose
/// `ExecStart` is exactly `<program> -c <config> run`; its `doctor` checks a new module.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModuleSettings {
    /// The module's `[service]` name.
    pub service: String,
    /// The folder the program loads modules from: must equal its config's `modules_dir`, and
    /// sit inside `/etc/<unit's stem>/`.
    pub modules_dir: PathBuf,
    /// The live program that checks a new module.
    pub program: PathBuf,
    /// The env that deploys the program itself, once it does. `program` must then be exactly
    /// that env's `<app_dir>/current/bin/<name>`, and the check runs the live release's binary
    /// from the receiver's release folder (trusted until releases get root-only copies, as
    /// every app's release is). Without it, `program` must be root-controlled.
    #[serde(default)]
    pub program_env: Option<String>,
    /// The program's systemd unit, the module env's only unit: `<stem>.service`.
    pub unit: String,
    /// The folder in a release that holds `<service>.toml`.
    pub release_dir: String,
    /// The program's config, given to `doctor` with `-c`.
    pub config: PathBuf,
    /// The only addresses besides localhost the check may reach (IPv4; ports not enforced).
    #[serde(default)]
    pub check_net: Vec<String>,
    /// The program's own health page: `http://127.0.0.1:<port>/healthz`.
    pub health: String,
    /// The metric on `/metrics` beside the health page whose value is the time of the
    /// program's last finished pass, in Unix seconds: the program is healthy once it is newer
    /// than its start.
    pub pass_metric: String,
    /// Settings the program also reads from its environment: set there, `doctor` (run without
    /// that environment) would check something other than what the live service uses, so the
    /// check refuses them. Required: an empty list is written out, so none is forgotten.
    pub env_only: Vec<String>,
}

impl ModuleSettings {
    /// Where the module file goes.
    pub fn path(&self) -> PathBuf {
        self.modules_dir.join(format!("{}.toml", self.service))
    }
    /// Where it is in a release.
    pub fn from(&self) -> String {
        format!("{}/{}.toml", self.release_dir, self.service)
    }
    /// The unit's name without `.service`: the program's own folder is `/etc/<stem>/`.
    pub fn stem(&self) -> &str {
        self.unit.strip_suffix(".service").unwrap_or(&self.unit)
    }
}

/// A systemd service name for a module env's unit: `<stem>.service`, the stem 1-56 of
/// `a-z 0-9 _ -` starting with a letter or digit. No `@` (one instance of one program) and no
/// `.`: the stem names `/etc/<stem>/`, and root runs every file of folders such as
/// `logrotate.d` and `bash_completion.d`.
pub(crate) fn plain_service_unit(u: &str) -> bool {
    u.len() <= 64
        && u.strip_suffix(".service").is_some_and(|stem| {
            !stem.is_empty()
                && stem.bytes().next().is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                && stem.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-".contains(&b))
        })
}

/// A Prometheus metric name, as the program prints it: `[a-zA-Z_:][a-zA-Z0-9_:]*`, at most 128.
fn plain_metric(n: &str) -> bool {
    (1..=128).contains(&n.len())
        && n.bytes().next().is_some_and(|b| b.is_ascii_alphabetic() || b"_:".contains(&b))
        && n.bytes().all(|b| b.is_ascii_alphanumeric() || b"_:".contains(&b))
}

/// An environment variable name: `[A-Z_][A-Z0-9_]*`, at most 64.
fn plain_env_key(k: &str) -> bool {
    (1..=64).contains(&k.len())
        && k.bytes().next().is_some_and(|b| b.is_ascii_uppercase() || b == b'_')
        && k.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// The journal reader's shape (docs/journal-exception.md, "The change" 1): one env, one account,
/// one restarted unit, and nothing that widens what its hooks or units may do.
fn check_journal_reader(name: &str, e: &EnvSettings, r: &str) -> Result<(), Refused> {
    let bad = |why: &str| refuse(format!("envs.toml: env {name:?}: journal_reader: {why}"));
    if !is_name(r, false) || e.app_user != r {
        return bad("it must name the env's own app_user");
    }
    if crate::privileged::OWN_ACCOUNTS.contains(&r) {
        return bad(&format!("{r} is Greenshank's own account"));
    }
    let unit = format!("{r}.service");
    if e.units.len() != 1 || e.units[0].name != unit || e.units[0].action != UnitAction::Restart || e.units[0].enable {
        return bad(&format!("its only unit is {unit}, restarted"));
    }
    if e.module.is_some()
        || !e.root_paths.is_empty()
        || !e.accounts.is_empty()
        || !e.groups.is_empty()
        || !e.credentials.is_empty()
        || !e.secret_paths.is_empty()
        || !e.own_dirs.is_empty()
        || !e.state.is_empty()
        || e.file_prefix.is_some()
        || !e.tmpfiles_dirs.is_empty()
        || !e.hostnames.is_empty()
        || !e.www_dirs.is_empty()
        || !e.tls_files.is_empty()
        || e.nginx_prefix.is_some()
        || !e.nginx_ports.is_empty()
        || !e.nginx_upstreams.is_empty()
        || !e.nginx_includes.is_empty()
    {
        return bad("the env has no module, root_paths, accounts, groups, credentials, secret_paths, own_dirs, state, or root-kind settings");
    }
    for h in [&e.hook.preflight, &e.hook.install, &e.hook.health].into_iter().flatten() {
        if h.user.is_some() || h.network || !h.writable.is_empty() {
            return bad("its hooks run as the app_user, with no network and nothing writable");
        }
    }
    if !e.gated {
        return bad("the env must be gated");
    }
    Ok(())
}

/// The checks on a module env when `envs.toml` loads (docs/module-envs.md, "What a module env
/// is"). Root control of the three paths is checked on the machine, at Accept.
fn check_module(name: &str, e: &EnvSettings, m: &ModuleSettings) -> Result<(), Refused> {
    let bad = |why: String| refuse(format!("envs.toml: env {name:?}: module: {why}"));
    if !e.gated {
        return bad("a module env must be gated".into());
    }
    if !e.app_user.is_empty() || !e.state.is_empty() || !e.root_paths.is_empty() || e.hook.preflight.is_some() || e.hook.install.is_some() || e.hook.health.is_some() {
        return bad("a module env has no app_user, state, root_paths or hooks".into());
    }
    if !plain_service_unit(&m.unit) {
        return bad(format!("unit {:?} must be <name>.service, the name 1-56 lowercase letters, digits, _ or -", m.unit));
    }
    if e.units.len() != 1 || e.units[0].name != m.unit || e.units[0].action != UnitAction::Restart {
        return bad(format!("a module env's only unit is {}, restarted", m.unit));
    }
    if !is_name(&m.service, false) {
        return bad(format!("service {:?} must be 1-64 lowercase letters, digits, - or _", m.service));
    }
    if !is_name(&m.release_dir, false) {
        return bad(format!("release_dir {:?} must be 1-64 lowercase letters, digits, - or _", m.release_dir));
    }
    if !plain_metric(&m.pass_metric) {
        return bad(format!("pass_metric {:?} must be a metric name: letters, digits, _ or :, not starting with a digit", m.pass_metric));
    }
    if let Some(k) = m.env_only.iter().find(|k| !plain_env_key(k)) {
        return bad(format!("env_only entry {k:?} must be an environment variable name: A-Z, 0-9 or _, not starting with a digit"));
    }
    for (what, p) in [("modules_dir", &m.modules_dir), ("program", &m.program), ("config", &m.config)] {
        // Plain characters only: these go into the check's command line.
        let t = p.to_string_lossy();
        if !plain_abs(&t) || !t.bytes().all(|c| c.is_ascii_alphanumeric() || b"/._-".contains(&c)) {
            return bad(format!("{what} must be a plain absolute path of letters, digits, / . _ -"));
        }
    }
    // The program's own folder only, named for its unit: no module file can land where another
    // program reads every file as its config (logrotate.d, apt.conf.d, …), whatever its name.
    let own = format!("/etc/{}/", m.stem());
    if !m.modules_dir.starts_with(&own) || m.modules_dir.components().count() <= 3 {
        return bad(format!("modules_dir must be a folder inside {own}"));
    }
    // The program is named as its unit, so the unit's folder is the program's own.
    if m.program.file_name().and_then(|n| n.to_str()) != Some(m.stem()) {
        return bad(format!("program must be named {}, as its unit is", m.stem()));
    }
    let path = m.path().to_string_lossy().to_string();
    // The module file never replaces the config, and the config never sits among the modules.
    let config = m.config.to_string_lossy();
    if overlaps(&path, &config) || m.config.starts_with(&m.modules_dir) {
        return bad(format!("config {config} must be outside modules_dir"));
    }
    if let Some(n) = never_written(&path) {
        return bad(format!("{path} overlaps {n}, which Greenshank never writes"));
    }
    if path.starts_with(RECEIVER_ROOT) || path.starts_with("/services/greenshank/") {
        return bad(format!("{path} is one of Greenshank's own files"));
    }
    if let Some(sec) = e.secret_paths.iter().find(|sec| overlaps(&path, sec)) {
        return bad(format!("{path} overlaps the secret path {sec}"));
    }
    for a in &m.check_net {
        if a.parse::<std::net::Ipv4Addr>().is_err() {
            return bad(format!("check_net entry {a:?} must be a plain IPv4 address"));
        }
    }
    let port_ok = m.health.strip_prefix("http://127.0.0.1:").and_then(|r| r.strip_suffix("/healthz")).is_some_and(|p| p.parse::<u16>().is_ok_and(|n| n > 0));
    if !port_ok {
        return bad("health must be http://127.0.0.1:<port>/healthz".into());
    }
    Ok(())
}

/// One root file a release may install: where, what kind, and the owner and mode it gets.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootPath {
    pub path: String,
    pub kind: RootKind,
    pub owner: String,
    pub group: String,
    /// Octal, as a string: `"0644"`.
    pub mode: String,
}

/// What a root file is, which decides where it may go and what follows its install.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RootKind {
    /// A unit or drop-in under /etc/systemd/system, followed by `daemon-reload`.
    Unit,
    /// A script in /usr/local/bin.
    File,
    /// A script in /usr/local/sbin, named with the env's `file_prefix`.
    Sbin,
    /// `/etc/sysusers.d/<file_prefix>….conf`, whose accounts the helper makes itself.
    Accounts,
    /// `/etc/tmpfiles.d/<file_prefix>….conf`, run with `systemd-tmpfiles --create`.
    Tmpfiles,
    /// `/etc/nginx/conf.d/<file_prefix>….conf` or `/etc/nginx/snippets/<file_prefix>….conf`.
    Nginx,
}

impl RootKind {
    /// The kinds of docs/root-kinds.md, which need the env's `file_prefix`.
    pub fn is_newer(self) -> bool {
        !matches!(self, RootKind::Unit | RootKind::File)
    }
}

impl RootPath {
    /// The mode as a number (checked at load: no setuid, setgid or sticky bits, no group or
    /// other write).
    pub fn mode_bits(&self) -> u32 {
        u32::from_str_radix(&self.mode, 8).unwrap_or(0o600)
    }
}

/// A plain file name for a root file: letters, digits, `.`, `_`, `-`; not starting with `.`
/// or `-`; at most 100 bytes.
fn root_file_name(n: &str) -> bool {
    (1..=100).contains(&n.len()) && !n.starts_with(['.', '-']) && n.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Why `rp` can't be one of env `e`'s root paths, if it can't (docs/apply-root.md, "Scope"):
/// a unit must be `/etc/systemd/system/<n>.service`, `<n>.timer` or
/// `<n>.service.d/<x>.conf` for one of the env's own units; a file must be
/// `/usr/local/bin/<name>`. Owner root; no group or other write; no special bits.
fn root_path_refusal(rp: &RootPath, e: &EnvSettings) -> Option<String> {
    let units: Vec<&str> = e.units.iter().map(|u| u.name.as_str()).collect();
    match rp.kind {
        RootKind::Unit => {
            let Some(rest) = rp.path.strip_prefix("/etc/systemd/system/") else {
                return Some("a unit must be directly under /etc/systemd/system/".into());
            };
            let unit = match rest.split_once('/') {
                None if rest.ends_with(".service") || rest.ends_with(".timer") => rest,
                None => return Some("a unit must be a .service or a .timer".into()),
                Some((dir, file)) => {
                    let Some(unit) = dir.strip_suffix(".d").filter(|u| u.ends_with(".service")) else {
                        return Some("a drop-in must be in a <name>.service.d/ folder".into());
                    };
                    if !file.ends_with(".conf") || !root_file_name(file) {
                        return Some("a drop-in must be a plain <name>.conf file".into());
                    }
                    unit
                }
            };
            if !root_file_name(unit) || unit.contains('@') || unit.ends_with("-.service") || unit.starts_with("gshank-") {
                return Some(format!("{unit} isn't a plain unit name (no templates, no prefix drop-ins, not Greenshank's own)"));
            }
            if !units.contains(&unit) {
                return Some(format!("{unit} isn't one of the env's units"));
            }
        }
        RootKind::File => {
            let Some(name) = rp.path.strip_prefix("/usr/local/bin/") else {
                return Some("a file must be directly in /usr/local/bin/".into());
            };
            if !root_file_name(name) {
                return Some("a file must have a plain name".into());
            }
        }
        kind => {
            let Some(prefix) = e.file_prefix.as_deref() else {
                return Some(format!("the {kind:?} kind needs the env's file_prefix").to_lowercase());
            };
            let (dirs, conf): (&[&str], bool) = match kind {
                RootKind::Sbin => (&["/usr/local/sbin/"], false),
                RootKind::Accounts => (&["/etc/sysusers.d/"], true),
                RootKind::Tmpfiles => (&["/etc/tmpfiles.d/"], true),
                _ => (&["/etc/nginx/conf.d/", "/etc/nginx/snippets/"], true),
            };
            let Some(name) = dirs.iter().find_map(|d| rp.path.strip_prefix(d)) else {
                return Some(format!("this kind must be directly in {}", dirs.join(" or ")));
            };
            let stem = if conf { name.strip_suffix(".conf") } else { Some(name) };
            if !root_file_name(name) || stem.and_then(|s| s.strip_prefix(prefix)).is_none_or(|rest| rest.is_empty()) {
                return Some(format!("the file name must be {prefix}<name>{}", if conf { ".conf" } else { "" }));
            }
            let need = match kind {
                RootKind::Accounts if e.accounts.is_empty() => Some("accounts"),
                RootKind::Tmpfiles if e.tmpfiles_dirs.is_empty() => Some("tmpfiles_dirs"),
                RootKind::Nginx if e.nginx_prefix.is_none() => Some("nginx_prefix"),
                _ => None,
            };
            if let Some(n) = need {
                return Some(format!("this kind needs the env's {n}"));
            }
            if conf && (rp.group != "root" || rp.mode != "0644") {
                return Some("a config file of this kind is root:root 0644".into());
            }
        }
    }
    if rp.owner != "root" {
        return Some("owner must be root".into());
    }
    if !crate::privileged::plain_name(&rp.group) {
        return Some(format!("group {:?} is not a plain group name", rp.group));
    }
    match u32::from_str_radix(&rp.mode, 8) {
        Ok(m) if rp.mode.len() == 4 && m & 0o7022 == 0 => {}
        _ => return Some(format!("mode {:?} must be four octal digits with no group or other write and no setuid, setgid or sticky bit", rp.mode)),
    }
    if let Some(sec) = e.secret_paths.iter().find(|sec| overlaps(&rp.path, sec)) {
        return Some(format!("it overlaps the secret path {sec}"));
    }
    None
}

/// A unit the helper may stop and start for an env. Written as a table, or as just its
/// name (`"x.service"`), which means restart it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "UnitSpec")]
pub struct Unit {
    pub name: String,
    /// What a deploy does to it: `restart` (stop before the switch, start after), `reload`
    /// (left running; reloaded after the switch), or `install` (stopped, never started).
    pub action: UnitAction,
    /// Also `systemctl enable` it after a deploy (for timers, so they survive a reboot).
    pub enable: bool,
}

#[derive(Deserialize)]
#[serde(
    untagged,
    expecting = "a unit name like \"x.service\", or a table { name = \"x.service\", action = \"restart\", \"reload\" or \"install\", enable = true or false } with no other keys"
)]
enum UnitSpec {
    Name(String),
    Full(UnitTable),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UnitTable {
    name: String,
    #[serde(default = "restart")]
    action: UnitAction,
    #[serde(default)]
    enable: bool,
}

impl TryFrom<UnitSpec> for Unit {
    type Error = String;
    fn try_from(s: UnitSpec) -> Result<Unit, String> {
        Ok(match s {
            UnitSpec::Name(name) => Unit { name, action: UnitAction::Restart, enable: false },
            UnitSpec::Full(t) if t.action == UnitAction::Install && t.enable => return Err(format!("{}: action = \"install\" can't be combined with enable = true", t.name)),
            UnitSpec::Full(t) => Unit { name: t.name, action: t.action, enable: t.enable },
        })
    }
}

fn restart() -> UnitAction {
    UnitAction::Restart
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UnitAction {
    Restart,
    Reload,
    /// Installed through `root_paths` and stopped like the others, but never started,
    /// reloaded, restarted, enabled or settle-watched by a deploy.
    Install,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OnFailedMigration {
    Rollback,
    Lock,
}

/// The three hooks a release may ship (`deploy/<name>.sh`).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hooks {
    #[serde(default)]
    pub preflight: Option<Hook>,
    #[serde(default)]
    pub install: Option<Hook>,
    #[serde(default)]
    pub health: Option<Hook>,
}

/// How one hook runs: as whom, what it may write (folders inside `app_dir`), for how long.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hook {
    /// A plain account name, or `unit:<name>.service` to run as that unit's own user (for a
    /// `DynamicUser=` unit). Default: the env's `app_user`.
    #[serde(default)]
    pub user: Option<String>,
    /// Folders inside `app_dir` the hook may write, as plain relative names.
    #[serde(default)]
    pub writable: Vec<String>,
    /// `"<n>s"`, `"<n>m"` or `"<n>h"`, at most 3 hours. Default 5 minutes.
    #[serde(default)]
    pub timeout: Option<String>,
    /// Let the hook reach the network beyond this machine. Default: localhost only.
    #[serde(default)]
    pub network: bool,
}

impl Hook {
    /// The time limit in seconds (checked when the settings were loaded).
    pub fn timeout_secs(&self) -> u64 {
        self.timeout.as_deref().and_then(duration_secs).unwrap_or(300)
    }
}

impl EnvSettings {
    /// Whether a failed migrating release locks in place instead of restoring the snapshot.
    pub fn locks_on_failed_migration(&self) -> bool {
        self.migrates || self.on_failed_migration == Some(OnFailedMigration::Lock)
    }

    /// The settle time, in seconds.
    pub fn settle_secs(&self) -> u64 {
        self.settle.as_deref().and_then(duration_secs).unwrap_or(60)
    }

    /// The env's snapshot folder.
    pub fn snapshot_dir(&self, env: &str) -> PathBuf {
        self.snapshot_dir.clone().unwrap_or_else(|| Path::new(RECEIVER_ROOT).join("snapshots").join(env))
    }
}

/// `"90s"`, `"20m"`, `"1h"`: seconds, at most 3 hours, at least 1 second.
pub fn duration_secs(s: &str) -> Option<u64> {
    let last = s.chars().last()?;
    let (n, unit) = (&s[..s.len() - last.len_utf8()], &s[s.len() - last.len_utf8()..]);
    let n: u64 = n.parse().ok().filter(|_| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))?;
    let secs = n.checked_mul(match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        _ => return None,
    })?;
    (1..=3 * 3600).contains(&secs).then_some(secs)
}

/// What Greenshank never writes. An entry is a path and everything inside it; an entry
/// ending in `*` is a prefix of names (`/etc/sudoers*` covers `/etc/sudoers.d`).
pub const NEVER_WRITTEN: &[&str] = &[
    "/etc/passwd*",
    "/etc/shadow*",
    "/etc/group*",
    "/etc/gshadow*",
    "/etc/sudoers*",
    "/etc/ssh",
    "/etc/pam.d",
    "/etc/ld.so.*",
    "/etc/systemd",
    "/etc/polkit-1",
    "/etc/cron*",
    "/root",
    "/boot",
    "/proc",
    "/sys",
    "/dev",
    "/run",
    "/usr",
    "/services/greenshank-receive",
    "/etc/sudoers.d",
];

/// Whether `p` is something Greenshank never writes, and which rule says so.
pub fn never_written(p: &str) -> Option<&'static str> {
    if p.rsplit('/').next().is_some_and(|f| f.starts_with("authorized_keys")) {
        return Some("authorized_keys");
    }
    NEVER_WRITTEN.iter().copied().find(|n| match n.strip_suffix('*') {
        Some(prefix) => p.starts_with(prefix) || prefix.starts_with(&format!("{p}/")),
        None => overlaps(p, n),
    })
}

/// A plain absolute path: starts with `/`, no empty, `.` or `..` parts, no trailing `/`.
fn plain_abs(p: &str) -> bool {
    p.len() > 1
        && p.starts_with('/')
        && !p.ends_with('/')
        && p[1..].split('/').all(|c| !c.is_empty() && c != "." && c != "..")
        && !p.chars().any(|c| c.is_control() || matches!(c, '*' | '?' | '['))
}

/// Whether two paths overlap: one is the other or inside it (a trailing `/` is ignored).
fn overlaps(a: &str, b: &str) -> bool {
    let inside = |x: &str, y: &str| {
        let y = y.trim_end_matches('/');
        x.trim_end_matches('/') == y || x.starts_with(&format!("{y}/"))
    };
    inside(a, b) || inside(b, a)
}

impl Settings {
    /// The folder every app lives in.
    pub fn apps_root(&self) -> &Path {
        self.apps_root.as_deref().unwrap_or(Path::new("/services"))
    }

    pub fn parse(text: &str) -> Result<Settings, Refused> {
        let mut s: Settings = toml::from_str(text).map_err(|e| Refused(format!("envs.toml: {e}")))?;
        if let Some(r) = &s.apps_root
            && !plain_abs(&r.to_string_lossy())
        {
            return refuse("envs.toml: apps_root must be a plain absolute path");
        }
        let apps_root = s.apps_root().to_path_buf();
        if !is_name(&s.host, true) {
            return refuse(format!("envs.toml: host {:?} is not a lowercase host name", s.host));
        }
        for (name, e) in &s.env {
            // A module env leaves app_user out (check_module); every other env names one.
            if !is_name(name, false) || !is_name(&e.app, false) || (e.module.is_none() && !is_name(&e.app_user, false)) {
                return refuse(format!("envs.toml: env {name:?}: names must be lowercase letters, digits, - or _"));
            }
            // `gshank-apply-root <env>` would be taken as one of its own commands.
            if ["run", "root-keys"].contains(&name.as_str()) {
                return refuse(format!("envs.toml: env {name:?}: that name is a gshank-apply-root command"));
            }
            if !plain_abs(&e.app_dir.to_string_lossy())
                || e.app_dir.parent() != Some(apps_root.as_path())
                || e.app_dir.file_name().is_none_or(|f| !is_name(&f.to_string_lossy(), false))
            {
                return refuse(format!("envs.toml: env {name:?}: app_dir must be {}/<name>", apps_root.display()));
            }
            if let Some(u) = e.units.iter().find(|u| !is_unit(&u.name)) {
                return refuse(format!("envs.toml: env {name:?}: {:?} is not a .service or .timer unit name", u.name));
            }
            if e.migrates && e.on_failed_migration.is_some() {
                return refuse(format!("envs.toml: env {name:?}: give on_failed_migration or the old migrates, not both"));
            }
            check_root_kinds(name, e, &s)?;
            check_env_paths(name, e, &s)?;
            if let Some(m) = &e.module {
                check_module(name, e, m)?;
            }
            if let Some(r) = &e.journal_reader {
                check_journal_reader(name, e, r)?;
            }
            if e.gated && (e.passkeys.is_empty() || e.origin.is_none()) {
                return refuse(format!("envs.toml: env {name:?} is gated but has no passkeys or origin"));
            }
            // Mistakes show up when the file is read, not as a refused approval later.
            for k in &e.passkeys {
                crate::passkey::parse_pinned_key(k).map_err(|err| Refused(format!("envs.toml: env {name:?}: {}", err.0)))?;
            }
            if let Some(o) = &e.origin {
                crate::passkey::rp_id(o).map_err(|err| Refused(format!("envs.toml: env {name:?}: {}", err.0)))?;
            }
        }
        if let Some(r) = &s.root {
            if r.passkeys.is_empty() {
                return refuse("envs.toml: [root] has no passkeys");
            }
            for k in &r.passkeys {
                crate::passkey::parse_pinned_key(k).map_err(|err| Refused(format!("envs.toml: [root]: {}", err.0)))?;
            }
            crate::passkey::rp_id(&r.origin).map_err(|err| Refused(format!("envs.toml: [root]: {}", err.0)))?;
            if let Some(bad) = r.added.iter().find(|id| id.len() != 64 || !id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))) {
                return refuse(format!("envs.toml: [root]: added {bad:?} isn't a key id (64 lowercase hex)"));
            }
            if let Some(ps) = &r.projects {
                if ps.is_empty() {
                    return refuse("envs.toml: [root]: projects is empty (remove [root] to take no root steps)");
                }
                if let Some(bad) = ps.iter().find(|p| !crate::privileged::plain_name(p)) {
                    return refuse(format!("envs.toml: [root]: projects: {bad:?} isn't a plain project name"));
                }
                if ps.iter().collect::<std::collections::BTreeSet<_>>().len() != ps.len() {
                    return refuse("envs.toml: [root]: projects names one twice");
                }
            }
            if let Some(d) = &r.log_dir
                && !d.strip_prefix("/var/log/").is_some_and(crate::privileged::plain_name)
            {
                return refuse(format!("envs.toml: [root]: log_dir {d:?} must be a folder directly under /var/log, with a plain name"));
            }
            if let Some(g) = &r.log_group
                && !crate::privileged::plain_name(g)
            {
                return refuse(format!("envs.toml: [root]: log_group {g:?} isn't a plain group name"));
            }
        }
        // One journal reader per host (docs/journal-exception.md).
        let readers: Vec<&String> = s.env.iter().filter(|(_, e)| e.journal_reader.is_some()).map(|(n, _)| n).collect();
        if readers.len() > 1 {
            return refuse(format!("envs.toml: envs {readers:?} all have journal_reader; at most one env may"));
        }
        // One module env per service: two deploying the same file would undo each other.
        // And no module file inside any env's secrets, state, app or snapshot folder.
        let mut services = std::collections::BTreeSet::new();
        for (n, e) in &s.env {
            let Some(m) = &e.module else { continue };
            if !services.insert(m.service.clone()) {
                return refuse(format!("envs.toml: env {n:?}: another module env already deploys service {:?}", m.service));
            }
            if let Some(ce) = &m.program_env {
                let Some(c) = s.env.get(ce) else {
                    return refuse(format!("envs.toml: env {n:?}: module: program_env {ce:?} is not an env here"));
                };
                if c.module.is_some() || !c.units.iter().any(|u| u.name == m.unit) {
                    return refuse(format!("envs.toml: env {n:?}: module: program_env {ce:?} must be the env that deploys {}", m.unit));
                }
                let bin = c.app_dir.join("current/bin");
                if !program_in(&m.program, &bin) {
                    return refuse(format!("envs.toml: env {n:?}: module: with program_env, program must be {}/<name>", bin.display()));
                }
            }
            let path = m.path().to_string_lossy().to_string();
            for (o, oe) in &s.env {
                let theirs = oe
                    .secret_paths
                    .iter()
                    .cloned()
                    .chain(oe.state.iter().map(|p| p.to_string_lossy().to_string()))
                    .chain([oe.app_dir.to_string_lossy().to_string(), oe.snapshot_dir(o).to_string_lossy().to_string()]);
                for t in theirs {
                    if overlaps(&path, &t) {
                        return refuse(format!("envs.toml: env {n:?}: its module file overlaps env {o:?}'s {t}"));
                    }
                }
            }
        }
        // Snapshot folders: one per env, named for it, overlapping nothing of anyone's.
        for (n, e) in &s.env {
            let mine = e.snapshot_dir(n).to_string_lossy().to_string();
            for (m, o) in &s.env {
                if n != m && (overlaps(&mine, &o.snapshot_dir(m).to_string_lossy()) || overlaps(&mine, &o.app_dir.to_string_lossy())) {
                    return refuse(format!("envs.toml: env {n:?}: its snapshot folder overlaps env {m:?}'s"));
                }
            }
        }
        for (n, e) in s.env.iter_mut() {
            e.quiet = crate::quiet::parse_all(&e.quiet_hours).map_err(|r| Refused(format!("envs.toml: env {n:?}: {}", r.0)))?;
        }
        // A module env's unit is never the journal reader's.
        for (mn, m) in s.env.iter().filter_map(|(mn, o)| Some((mn, o.module.as_ref()?))) {
            if let Some((rn, _)) = s.env.iter().find(|(_, o)| o.journal_reader.as_ref().is_some_and(|r| format!("{r}.service") == m.unit)) {
                return refuse(format!("envs.toml: env {mn:?}: module: {} is env {rn:?}'s journal reader's unit", m.unit));
            }
            // A module env's unit is shared only by module envs and the env each names as its
            // program_env (review round 3; generic module env round 1): an ordinary env that lists
            // it must be that env, so it is checked as the program's.
            for (n, e) in s.env.iter().filter(|(_, e)| e.module.is_none()) {
                for u in &e.units {
                    for (mn, m) in s.env.iter().filter_map(|(mn, o)| Some((mn, o.module.as_ref()?))).filter(|(_, m)| m.unit == u.name) {
                        if m.program_env.as_ref() != Some(n) {
                            return refuse(format!("envs.toml: env {n:?} lists {}, so module env {mn:?} must name it as program_env", u.name));
                        }
                    }
                }
            }
        }
        // A unit belongs to one env (a module env's unit is the one shared name): two
        // would stop each other's service and could borrow its account (review round 2).
        for (n, e) in s.env.iter().filter(|(_, e)| e.module.is_none()) {
            for (m, o) in s.env.iter().filter(|(m, o)| *m != n && o.module.is_none()) {
                if let Some(u) = e.units.iter().find(|u| o.units.iter().any(|x| x.name == u.name)) {
                    return refuse(format!("envs.toml: envs {n:?} and {m:?} both list {}", u.name));
                }
            }
        }
        let dirs: Vec<(&String, &PathBuf)> = s.env.iter().map(|(n, e)| (n, &e.app_dir)).collect();
        for (n, d) in &dirs {
            if d.starts_with(RECEIVER_ROOT) || Path::new(RECEIVER_ROOT).starts_with(d) {
                return refuse(format!("envs.toml: env {n:?}: app_dir overlaps the receiver's own folder"));
            }
            for (m, other) in &dirs {
                if n != m && (d.starts_with(other) || other.starts_with(d)) {
                    return refuse(format!("envs.toml: envs {n:?} and {m:?} share or nest their app_dir"));
                }
            }
        }
        Ok(s)
    }

    pub fn load(path: &Path) -> Result<Settings, Refused> {
        Settings::load_as(path, 0)
    }

    /// [`Settings::load`], with the added keys' file required to be `owner`'s (root's on a
    /// machine; a test's own uid in tests).
    pub fn load_as(path: &Path, owner: u32) -> Result<Settings, Refused> {
        let text = std::fs::read_to_string(path).map_err(|e| Refused(format!("cannot read {}: {e}", path.display())))?;
        let mut s = Settings::parse(&text)?;
        match crate::addedkeys::read(&crate::addedkeys::path_for(path), owner) {
            Ok(f) => s.added = f.unwrap_or_default(),
            Err(e) => s.added_error = Some(e.0),
        }
        Ok(s)
    }

    /// Who may approve for `env` now: its keys pinned by hand, and the keys added from the
    /// phone for its origin whose 24 hours are up and whose approving key is still pinned
    /// here by hand (docs/passkey-add.md). Every approval check uses this; only `add-key`
    /// itself uses `passkeys` alone, so an added key can never add another.
    pub fn approvers(&self, env: &EnvSettings, now: u64) -> Vec<String> {
        let mut keys = env.passkeys.clone();
        if !env.gated {
            return keys;
        }
        let pinned: Vec<String> = env.passkeys.iter().map(|k| crate::addedkeys::key_id(k)).collect();
        for a in &self.added.keys {
            let refused = self.added.refused.contains(&crate::addedkeys::key_id(&a.key));
            if now >= a.active_from && !refused && env.origin.as_deref() == Some(a.origin.as_str()) && pinned.contains(&a.approved_by) && !keys.contains(&a.key) {
                keys.push(a.key.clone());
            }
        }
        keys
    }

    /// Who may approve a root step now (docs/root-step.md, "Which keys count"): only keys named
    /// in `[root]`: its `passkeys`, and each phone-added key whose id its `added` lists, for
    /// `[root]`'s origin, not cancelled, once its 24 hours are up. An env's keys never count,
    /// nor does an added key for who approved it. Empty when there is no `[root]`.
    pub fn root_approvers(&self, now: u64) -> Vec<RootApprover> {
        let Some(r) = &self.root else { return vec![] };
        let mut out: Vec<RootApprover> = r.passkeys.iter().map(|k| RootApprover { key: k.clone(), name: "pinned in [root]".into() }).collect();
        for a in &self.added.keys {
            let id = crate::addedkeys::key_id(&a.key);
            let refused = self.added.refused.contains(&id);
            // Its 24 hours by both of its times, whatever the file says active_from is.
            let waited = now >= a.active_from && now >= a.added_at.saturating_add(crate::addedkeys::WAIT_SECS);
            if r.added.contains(&id) && waited && !refused && a.origin == r.origin && !out.iter().any(|o| o.key == a.key) {
                out.push(RootApprover { key: a.key.clone(), name: a.name.clone() });
            }
        }
        out
    }

    pub fn env(&self, name: &str) -> Result<&EnvSettings, Refused> {
        self.env.get(name).ok_or_else(|| Refused(format!("unknown env {name:?}")))
    }
}

/// The checks on an env's paths, groups, quiet hours and hooks.
fn check_env_paths(name: &str, e: &EnvSettings, all: &Settings) -> Result<(), Refused> {
    let bad = |what: String| refuse(format!("envs.toml: env {name:?}: {what}"));
    let app_dir = e.app_dir.to_string_lossy().to_string();
    for p in &e.secret_paths {
        let trimmed = p.strip_suffix('/').unwrap_or(p);
        if !plain_abs(trimmed) {
            return bad(format!("secret path {p:?} must be a plain absolute path (a trailing / for a folder; no globs)"));
        }
    }
    for p in &e.state {
        let s = p.to_string_lossy();
        if !plain_abs(&s) {
            return bad(format!("state path {s:?} must be a plain absolute path to a file"));
        }
        if s.rsplit('/').next().is_some_and(|f| f.len() > 200) {
            return bad(format!("state path {s:?}: the file name is too long"));
        }
        if let Some(n) = never_written(&s) {
            return bad(format!("state path {s:?} overlaps {n}, which Greenshank never writes"));
        }
        if !(s.starts_with(&format!("{app_dir}/")) || s.starts_with("/var/lib/")) {
            return bad(format!("state path {s:?} must be inside app_dir or /var/lib"));
        }
        if let Some(sec) = e.secret_paths.iter().find(|sec| overlaps(&s, sec)) {
            return bad(format!("state path {s:?} overlaps the secret path {sec}"));
        }
    }
    if let Some(d) = &e.snapshot_dir {
        let s = d.to_string_lossy();
        if !plain_abs(&s) {
            return bad(format!("snapshot_dir {s:?} must be a plain absolute path"));
        }
        if overlaps(&s, &app_dir) || e.secret_paths.iter().any(|sec| overlaps(&s, sec)) || e.state.iter().any(|st| overlaps(&s, &st.to_string_lossy())) {
            return bad(format!("snapshot_dir {s:?} must sit outside the app's folder, its state and its secrets"));
        }
        if d.file_name().is_none_or(|f| f.to_string_lossy() != name) {
            return bad(format!("snapshot_dir {s:?} must end in the env's own name, {name}"));
        }
        if s.starts_with(RECEIVER_ROOT) && s != format!("{RECEIVER_ROOT}/snapshots/{name}") {
            return bad(format!("inside the receiver's folder, snapshot_dir can only be {RECEIVER_ROOT}/snapshots/{name}"));
        }
        if let Some(n) = never_written(&s).filter(|n| *n != "/services/greenshank-receive") {
            return bad(format!("snapshot_dir {s:?} overlaps {n}, which Greenshank never writes"));
        }
    }
    for c in &e.credentials {
        let s = c.strip_suffix('/').unwrap_or(c);
        if !plain_abs(s) || s[1..].split('/').count() < 2 {
            return bad(format!("credentials folder {c:?} must be a plain absolute folder at least two deep, e.g. /etc/myapp/secrets/"));
        }
        if let Some(n) = never_written(s) {
            return bad(format!("credentials folder {c:?} overlaps {n}"));
        }
        // Shared stores a unit must never load from: the host's own credential key and store,
        // certificates, homes; and folders too broad to name.
        if ["/var/lib/systemd", "/etc/credstore", "/etc/credstore.encrypted", "/etc/ssl", "/etc/letsencrypt", "/home", "/var/lib/greenshank-receive"].iter().any(|x| overlaps(s, x))
            || ["/var/lib", "/var", "/etc", "/srv", "/opt"].contains(&s)
        {
            return bad(format!("credentials folder {c:?} is a shared store or too broad"));
        }
        for (other, o) in &all.env {
            // Its own secrets folder may be its credentials; another env's never is.
            let own = other == name;
            if overlaps(s, &o.app_dir.to_string_lossy())
                || o.state.iter().any(|x| overlaps(s, &x.to_string_lossy()))
                || (!own && o.secret_paths.iter().any(|x| overlaps(s, x)))
                || (!own && o.credentials.iter().any(|x| overlaps(s, x)))
            {
                return bad(format!("credentials folder {c:?} overlaps env {other}'s app folder, state, secret paths or credentials"));
            }
        }
    }
    if !e.root_paths.is_empty() && !e.gated {
        return bad("root_paths need a gated env (the approver's passkey approves every root change)".into());
    }
    for rp in &e.root_paths {
        if let Some(why) = root_path_refusal(rp, e) {
            return bad(format!("root path {:?}: {why}", rp.path));
        }
        if let Some((other, _)) = all.env.iter().find(|(n, o)| *n != name && o.root_paths.iter().any(|x| x.path == rp.path)) {
            return bad(format!("root path {:?} also belongs to env {other}", rp.path));
        }
    }
    if let Some(dup) = e.root_paths.iter().enumerate().find(|(i, rp)| e.root_paths[..*i].iter().any(|x| x.path == rp.path)) {
        return bad(format!("root path {:?} is listed twice", dup.1.path));
    }
    if let Some(t) = &e.settle
        && duration_secs(t).is_none_or(|s| s > 600)
    {
        return bad(format!("settle {t:?} must be like 60s or 5m, at most 10m"));
    }
    if let Some(g) = e.groups.iter().find(|g| !crate::privileged::plain_name(g)) {
        return bad(format!("group {g:?} is not a plain group name"));
    }
    if let Some(g) = e.groups.iter().find(|g| crate::privileged::POWERFUL_GROUPS.contains(&g.as_str())) {
        return bad(format!("group {g} gives power over the machine and can't be allowed"));
    }
    // Another env's app user or one of the accounts it makes (review round 2).
    let other_apps: Vec<&str> =
        all.env.iter().filter(|(n, _)| *n != name).flat_map(|(_, o)| std::iter::once(o.app_user.as_str()).chain(o.accounts.iter().map(String::as_str))).collect();
    for d in &e.own_dirs {
        let other = all.env.iter().filter(|(n, _)| *n != name).find(|(_, o)| {
            d == &o.app_user || d.starts_with(&format!("{}-", o.app_user)) || o.own_dirs.contains(d) || o.units.iter().any(|u| u.name.strip_suffix(".service") == Some(d.as_str()))
        });
        if !crate::privileged::plain_name(d) || d.contains('/') || d == "." || d == ".." {
            return bad(format!("own_dirs {d:?} is not a plain one-part folder name"));
        } else if crate::rootinstall::root_reads_dir(d) {
            return bad(format!("own_dirs {d}: root reads that folder"));
        } else if let Some((o, _)) = other {
            return bad(format!("own_dirs {d} is env {o:?}'s"));
        }
    }
    // A unit may use one-part folders named `<app_user>-*`, so nothing of this env may
    // be named so for another env's app_user: that env's release could take its folders. A module env installs no units; one sharing this app_user gains nothing.
    for (o, oe) in all.env.iter().filter(|(n, oe)| *n != name && oe.module.is_none() && oe.app_user != e.app_user) {
        let p = format!("{}-", oe.app_user);
        let mine = std::iter::once(("app_user", e.app_user.as_str()))
            .chain(e.units.iter().map(|u| ("unit", u.name.rsplit_once('.').map_or(u.name.as_str(), |(n, _)| n))))
            .chain(e.accounts.iter().map(|a| ("account", a.as_str())))
            .chain(e.file_prefix.iter().map(|f| ("file_prefix", f.as_str())));
        if let Some((what, n)) = mine.filter(|_| e.module.is_none()).find(|(_, n)| n.starts_with(&p)) {
            return bad(format!("its {what} {n} starts with {p}, and env {o:?}'s units may use folders named so"));
        }
        // And a unit may use a folder named exactly its own name: none of this env's may be the
        // other env's app_user or one of its accounts (round 3's challenger, 3 Dec).
        let theirs = |n: &str| n == oe.app_user || oe.accounts.iter().any(|a| a == n);
        if let Some(u) = e.units.iter().filter(|_| e.module.is_none()).filter_map(|u| u.name.strip_suffix(".service")).find(|n| theirs(n)) {
            return bad(format!("its unit {u}.service is named for env {o:?}'s account {u}, and may use a folder named so"));
        }
    }
    if let Some(g) = e.groups.iter().find(|g| crate::privileged::OWN_ACCOUNTS.contains(&g.as_str()) || other_apps.contains(&g.as_str())) {
        return bad(format!("group {g} belongs to Greenshank or another env's app and can't be allowed"));
    }
    for (which, h) in [("preflight", &e.hook.preflight), ("install", &e.hook.install), ("health", &e.hook.health)] {
        let Some(h) = h else { continue };
        if let Some(u) = &h.user {
            let ok = match u.strip_prefix("unit:") {
                // Only a service of this env's own: another env's unit would hand over its uid.
                Some(unit) => unit.ends_with(".service") && is_unit(unit) && e.units.iter().any(|x| x.name == unit),
                None => crate::privileged::plain_name(u) && u != "root" && !crate::privileged::OWN_ACCOUNTS.contains(&u.as_str()) && !other_apps.contains(&u.as_str()),
            };
            if !ok {
                return bad(format!(
                    "hook.{which}.user {u:?} must be this env's account, a system account that isn't root, Greenshank's or another env's, or unit:<one of this env's services>"
                ));
            }
        }
        if which == "preflight" && !h.writable.is_empty() {
            return bad("hook.preflight can't be given writable folders: preflight only reads".into());
        }
        for w in &h.writable {
            if w.is_empty() || w.starts_with('.') || !w.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) || ["releases", "current"].contains(&w.as_str()) {
                return bad(format!("hook.{which}.writable {w:?} must be one plain folder directly in app_dir (letters, digits, . _ -; not hidden, not releases or current)"));
            }
        }
        if let Some(t) = &h.timeout
            && duration_secs(t).is_none()
        {
            return bad(format!("hook.{which}.timeout {t:?} must be like 90s, 20m or 1h, at most 3h"));
        }
    }
    Ok(())
}

/// The settings of the newer root kinds (docs/root-kinds.md, "New env settings"): plain,
/// named with the env's prefix where they name something, and overlapping no other env's.
fn check_root_kinds(name: &str, e: &EnvSettings, all: &Settings) -> Result<(), Refused> {
    let bad = |what: String| refuse(format!("envs.toml: env {name:?}: {what}"));
    let others = || all.env.iter().filter(move |(n, _)| *n != name);
    let uses = e.file_prefix.is_some()
        || e.nginx_prefix.is_some()
        || !e.accounts.is_empty()
        || !e.tmpfiles_dirs.is_empty()
        || !e.hostnames.is_empty()
        || !e.www_dirs.is_empty()
        || !e.tls_files.is_empty()
        || !e.nginx_ports.is_empty()
        || !e.nginx_upstreams.is_empty()
        || !e.nginx_includes.is_empty();
    // Every env, newer kinds or not: nothing of its own may carry another env's prefix, or
    // its file would sit beside theirs (`/usr/local/bin/signin-x` beside `sbin`'s, which
    // root's PATH reaches first; review round 1).
    for (o, oe) in others() {
        let Some(ofp) = oe.file_prefix.as_deref() else { continue };
        let ostem = ofp.strip_suffix('-').unwrap_or(ofp);
        let theirs = |n: &str| n == ostem || n.starts_with(ofp);
        let base = |p: &str| p.rsplit('/').next().unwrap_or("").to_string();
        let hook_users = [&e.hook.preflight, &e.hook.install, &e.hook.health].into_iter().flatten().filter_map(|h| h.user.as_deref());
        if theirs(&e.app_user)
            || e.accounts.iter().any(|a| theirs(a))
            || e.groups.iter().any(|g| theirs(g))
            || hook_users.map(|u| u.strip_prefix("unit:").unwrap_or(u)).any(theirs)
            // A module env's one unit is its program's, which the program's own env (its
            // program_env, and only it) may be named for.
            || (e.module.as_ref().is_none_or(|m| m.program_env.as_deref() != Some(o.as_str())) && e.units.iter().any(|u| theirs(u.name.rsplit_once('.').map_or(u.name.as_str(), |(n, _)| n))))
            || e.root_paths.iter().any(|rp| theirs(&base(&rp.path)) || rp.path.split('/').any(|c| c.strip_suffix(".service.d").is_some_and(theirs)))
        {
            return bad(format!("its app_user, an account, a group, a hook user, a unit or a root path is named with env {o:?}'s file_prefix {ofp}"));
        }
    }
    if !uses {
        return Ok(());
    }
    if !e.gated || e.module.is_some() {
        return bad("the root-kind settings need a gated env that isn't a module env".into());
    }
    let Some(fp) = e.file_prefix.as_deref() else {
        return bad("the root-kind settings need file_prefix".into());
    };
    // `signin-`: a lowercase name ending in `-`, never Greenshank's own.
    let stem = fp.strip_suffix('-').unwrap_or("");
    if !(3..=33).contains(&fp.len())
        || !stem.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
        || stem.ends_with('-')
        || !stem.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        || fp.starts_with("gshank")
        || fp.starts_with("greenshank")
        || RESERVED_STEMS.contains(&stem)
    {
        return bad(format!("file_prefix {fp:?} must be 2-32 lowercase letters, digits or -, starting with a letter, then a final - (not Greenshank's own or a system name)"));
    }
    // A name of this env's: its prefix's stem itself (`signin`), or starting with the prefix.
    let ours = |n: &str| n == stem || n.strip_prefix(fp).is_some_and(|r| !r.is_empty());
    if let Some(np) = &e.nginx_prefix {
        // Tied to the file prefix, so two envs' prefixes can't nest; and no name of nginx's
        // own may start with it, nor it with one of nginx's prefixes: a map that defines
        // `$upstream_http_remote_user` would take over every server's (review round 1).
        let want = format!("{}_", stem.replace('-', "_"));
        if *np != want {
            return bad(format!("nginx_prefix {np:?} must be {want:?}, the file_prefix with _ for -"));
        }
        if let Some(b) = NGINX_OWN_VARS.iter().find(|b| if b.ends_with('_') { np.starts_with(**b) || b.starts_with(np.as_str()) } else { b.starts_with(np.as_str()) }) {
            return bad(format!("nginx_prefix {np:?} collides with nginx's own variable ${b}"));
        }
    }
    for (o, oe) in others() {
        let clash = |a: &Option<String>, b: &Option<String>| matches!((a, b), (Some(a), Some(b)) if a.starts_with(b.as_str()) || b.starts_with(a.as_str()));
        if clash(&e.file_prefix, &oe.file_prefix) || clash(&e.nginx_prefix, &oe.nginx_prefix) {
            return bad(format!("its file_prefix or nginx_prefix starts with env {o:?}'s, or theirs with its"));
        }
    }
    // Accounts: named for the env, plain, never anyone else's.
    for a in &e.accounts {
        if !is_name(a, false) || a.len() > 32 || !ours(a) {
            return bad(format!("account {a:?} must be a plain name of at most 32 characters: {stem} or {fp}<name>"));
        }
        if a == "root" || crate::privileged::OWN_ACCOUNTS.contains(&a.as_str()) || crate::privileged::POWERFUL_GROUPS.contains(&a.as_str()) {
            return bad(format!("account {a} can't be made by a deploy"));
        }
        if let Some((o, _)) = others().find(|(_, oe)| oe.app_user == *a || oe.accounts.contains(a)) {
            return bad(format!("account {a} belongs to env {o:?}"));
        }
    }
    if let Some(dup) = e.accounts.iter().enumerate().find(|(i, a)| e.accounts[..*i].contains(a)) {
        return bad(format!("account {} is listed twice", dup.1));
    }
    // Folders: plain, directly in a few system folders, named for the env, nested in nothing.
    let theirs = |oe: &EnvSettings, o: &str| -> Vec<String> {
        let mut v: Vec<String> = oe.secret_paths.clone();
        v.extend(oe.state.iter().chain(&oe.tmpfiles_dirs).chain(&oe.www_dirs).map(|p| p.to_string_lossy().to_string()));
        v.push(oe.app_dir.to_string_lossy().to_string());
        v.push(oe.snapshot_dir(o).to_string_lossy().to_string());
        v
    };
    let folder = |what: &str, p: &Path, parents: &[&str]| -> Result<(), Refused> {
        let s = p.to_string_lossy();
        let in_parent = p.parent().is_some_and(|d| parents.iter().any(|x| d == Path::new(x)));
        let plain = s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"/._-".contains(&b));
        if !plain_abs(&s) || !plain || !in_parent || !p.file_name().is_some_and(|f| ours(&f.to_string_lossy())) {
            return bad(format!("{what} {s:?} must be directly in {} and named {stem} or {fp}<name>", parents.join(", ")));
        }
        if let Some(n) = never_written(&s) {
            return bad(format!("{what} {s:?} overlaps {n}, which Greenshank never writes"));
        }
        if s.starts_with("/services/") || overlaps(&s, &e.app_dir.to_string_lossy()) || overlaps(&s, &e.snapshot_dir(name).to_string_lossy()) {
            return bad(format!("{what} {s:?} overlaps an app's or Greenshank's folders"));
        }
        if e.state.iter().any(|st| overlaps(&s, &st.to_string_lossy())) {
            return bad(format!("{what} {s:?} overlaps the env's state"));
        }
        if let Some((o, m)) = all.env.iter().filter_map(|(o, oe)| oe.module.as_ref().map(|m| (o, m))).find(|(_, m)| overlaps(&s, &m.modules_dir.to_string_lossy())) {
            return bad(format!("{what} {s:?} overlaps env {o:?}'s modules_dir {}", m.modules_dir.display()));
        }
        for (o, oe) in others() {
            if let Some(t) = theirs(oe, o).iter().find(|t| overlaps(&s, t)) {
                return bad(format!("{what} {s:?} overlaps env {o:?}'s {t}"));
            }
        }
        Ok(())
    };
    for d in &e.tmpfiles_dirs {
        folder("tmpfiles_dir", d, &["/etc", "/var/lib", "/var/cache", "/var/log"])?;
        let s = d.to_string_lossy();
        // The same folder as a secret path is allowed (owner and mode only, never contents);
        // a secret inside it, or it inside a secret, is not.
        if let Some(sec) = e.secret_paths.iter().find(|sec| overlaps(&s, sec) && sec.trim_end_matches('/') != s) {
            return bad(format!("tmpfiles_dir {s:?} and the secret path {sec} nest"));
        }
    }
    for (i, d) in e.tmpfiles_dirs.iter().enumerate() {
        if e.tmpfiles_dirs[..i].iter().any(|x| overlaps(&d.to_string_lossy(), &x.to_string_lossy())) {
            return bad(format!("tmpfiles_dir {:?} is listed twice or nests in another", d.display()));
        }
    }
    for d in &e.www_dirs {
        folder("www_dir", d, &["/var/www"])?;
        let s = d.to_string_lossy();
        if e.secret_paths.iter().any(|x| overlaps(&s, x)) || e.tmpfiles_dirs.iter().any(|x| overlaps(&s, &x.to_string_lossy())) {
            return bad(format!("www_dir {:?} overlaps a secret path or a tmpfiles_dir", d.display()));
        }
    }
    // nginx names.
    let origins: Vec<&str> = all.env.values().filter_map(|oe| oe.origin.as_deref()).filter_map(|o| crate::passkey::rp_id(o).ok()).map(|h| h.trim_end_matches('.')).collect();
    for h in &e.hostnames {
        if origins.contains(&h.as_str()) {
            return bad(format!("hostname {h} is Greenshank's own approval site"));
        }
        let labels: Vec<&str> = h.split('.').collect();
        let label_ok =
            |l: &&str| (1..=63).contains(&l.len()) && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if labels.len() < 2 || h.len() > 253 || !labels.iter().all(label_ok) {
            return bad(format!("hostname {h:?} must be a plain lowercase name with at least one dot (no wildcards)"));
        }
        if let Some((o, _)) = others().find(|(_, oe)| oe.hostnames.contains(h)) {
            return bad(format!("hostname {h} belongs to env {o:?}"));
        }
    }
    for t in &e.tls_files {
        let s = t.to_string_lossy();
        if let Some((o, sec)) = others().find_map(|(o, oe)| oe.secret_paths.iter().find(|sec| overlaps(&s, sec)).map(|sec| (o, sec))) {
            return bad(format!("tls_file {s:?} is inside env {o:?}'s secret path {sec}"));
        }
        let under = ["/etc/ssl/", "/etc/letsencrypt/live/"].iter().any(|d| s.starts_with(d));
        if !plain_abs(&s) || !under || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b)) {
            return bad(format!("tls_file {s:?} must be a plain path in /etc/ssl/ or /etc/letsencrypt/live/"));
        }
    }
    if let Some(p) = e.nginx_ports.iter().find(|p| **p == 0) {
        return bad(format!("nginx port {p} isn't a port"));
    }
    // A local port is one env's: another's would publish its service without its login.
    if let Some((o, p)) = others().find_map(|(o, oe)| e.nginx_ports.iter().find(|p| oe.nginx_ports.contains(p)).map(|p| (o, p))) {
        return bad(format!("nginx port {p} belongs to env {o:?}"));
    }
    let health = |m: &ModuleSettings| m.health.strip_prefix("http://127.0.0.1:").and_then(|r| r.strip_suffix("/healthz")).and_then(|p| p.parse::<u16>().ok());
    if let Some(p) = e.nginx_ports.iter().find(|p| **p < 1024 || all.env.values().filter_map(|oe| oe.module.as_ref()).any(|m| health(m) == Some(**p))) {
        return bad(format!("nginx port {p} is a system port or a module program's health port"));
    }
    if let Some(a) = e.nginx_upstreams.iter().find(|a| a.is_unspecified() || a.is_loopback() || a.is_broadcast() || a.is_multicast() || a.is_link_local()) {
        return bad(format!("nginx upstream {a} must be another machine's own address (local ports go in nginx_ports)"));
    }
    for inc in &e.nginx_includes {
        let s = inc.to_string_lossy();
        let theirs = others().any(|(_, oe)| oe.root_paths.iter().any(|rp| rp.kind == RootKind::Nginx && rp.path == s && rp.path.starts_with("/etc/nginx/snippets/")));
        if !theirs {
            return bad(format!("nginx_include {s:?} must be another env's nginx snippet (one of its root_paths in /etc/nginx/snippets/)"));
        }
    }
    Ok(())
}

/// Names a `file_prefix` can't be made from: its folders (`/etc/<stem>`) would be the
/// system's or another program's (review round 1). Not complete, so the helper also refuses
/// a folder that already exists unless root's record has it from this env.
const RESERVED_STEMS: &[&str] = &[
    "acme",
    "avahi",
    "backup",
    "bin",
    "ca-certificates",
    "chrony",
    "colord",
    "daemon",
    "dnsmasq",
    "fwupd",
    "games",
    "gnats",
    "irc",
    "landscape",
    "list",
    "lp",
    "lxd",
    "man",
    "messagebus",
    "news",
    "pi",
    "polkitd",
    "proxy",
    "sshd",
    "sync",
    "syslog",
    "sys",
    "tcpdump",
    "tss",
    "uucp",
    "uuidd",
    "cloud",
    "html",
    "initramfs",
    "initramfs-tools",
    "journal",
    "needrestart",
    "networkd-dispatcher",
    "polkit-1",
    "private",
    "alternatives",
    "apparmor",
    "apt",
    "bash",
    "boot",
    "ca",
    "cache",
    "cron",
    "dbus",
    "debconf",
    "default",
    "dev",
    "docker",
    "dpkg",
    "environment",
    "etc",
    "gnupg",
    "group",
    "gshadow",
    "home",
    "hostname",
    "hosts",
    "init",
    "kernel",
    "letsencrypt",
    "lib",
    "libvirt",
    "local",
    "locale",
    "localtime",
    "log",
    "login",
    "logrotate",
    "mail",
    "modprobe",
    "modules",
    "network",
    "nginx",
    "nobody",
    "opt",
    "pam",
    "passwd",
    "pki",
    "polkit",
    "proc",
    "profile",
    "resolv",
    "root",
    "rsyslog",
    "run",
    "security",
    "selinux",
    "shadow",
    "shells",
    "skel",
    "spool",
    "srv",
    "ssh",
    "ssl",
    "sudo",
    "sudoers",
    "sys",
    "sysctl",
    "systemd",
    "tmp",
    "udev",
    "usr",
    "var",
    "www",
    "x11",
];

/// nginx's own variables and variable prefixes (those ending in `_`).
const NGINX_OWN_VARS: &[&str] = &[
    "acme_",
    "ancient_browser",
    "connections_",
    "modern_browser",
    "otel_",
    "uid_",
    "arg_",
    "args",
    "auth_",
    "binary_remote_addr",
    "body_bytes_sent",
    "bytes_sent",
    "connection",
    "connection_",
    "content_length",
    "content_type",
    "cookie_",
    "date_gmt",
    "date_local",
    "document_root",
    "document_uri",
    "fastcgi_",
    "geoip_",
    "gzip_ratio",
    "host",
    "hostname",
    "http2",
    "http3",
    "http_",
    "https",
    "invalid_referer",
    "is_args",
    "jwt_",
    "limit_",
    "memcached_key",
    "msec",
    "msie",
    "nginx_version",
    "pid",
    "pipe",
    "proxy_",
    "query_string",
    "realip_",
    "realpath_root",
    "remote_",
    "request",
    "request_",
    "scgi_",
    "scheme",
    "secure_link",
    "sent_http_",
    "sent_trailer_",
    "server_",
    "slice_",
    "ssl_",
    "status",
    "tcpinfo_",
    "time_",
    "upstream_",
    "uri",
    "uwsgi_",
];

fn is_name(s: &str, dots: bool) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes().next().is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_' || (dots && b == b'.'))
}

/// `p` is `<bin>/<name>`, the name a plain file name (no `/`, not `.` or `..`).
fn program_in(p: &std::path::Path, bin: &std::path::Path) -> bool {
    p.parent() == Some(bin)
        && p.file_name().and_then(|n| n.to_str()).is_some_and(|n| !n.is_empty() && n != "." && n != ".." && n.bytes().all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c)))
}

fn is_unit(u: &str) -> bool {
    let stem = u.strip_suffix(".service").or_else(|| u.strip_suffix(".timer"));
    // The stem starts with a letter or digit, so `.service`, `..service` and `-x.service` (names
    // systemd won't load, or ones that read as options) are refused here, not at deploy time.
    stem.is_some_and(|s| (1..=100).contains(&s.len()) && s.as_bytes()[0].is_ascii_alphanumeric() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.@".contains(&b)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn good() -> String {
        let key = crate::passkey::testkit::pinned(&crate::passkey::testkit::key(7));
        r#"
host = "web1"
[env.web1]
app = "shop"
app_dir = "/services/shop"
app_user = "shop"
units = ["shop-daemon.service", { name = "shop-web.service", action = "reload" }, { name = "shop-backup.timer", enable = true }]
gated = true
passkeys = ["{KEY}"]
origin = "https://greenshank.example.com"
migrates = true
"#
        .replace("{KEY}", &key)
    }

    fn root(path: &str, kind: &str, mode: &str) -> String {
        format!("[[env.web1.root_paths]]\npath = \"{path}\"\nkind = \"{kind}\"\nowner = \"root\"\ngroup = \"root\"\nmode = \"{mode}\"\n")
    }

    #[test]
    fn root_paths_allow_only_the_envs_own_units_and_plain_scripts() {
        for (path, kind, mode) in [
            ("/etc/systemd/system/shop-daemon.service", "unit", "0644"),
            ("/etc/systemd/system/shop-backup.timer", "unit", "0644"),
            ("/etc/systemd/system/shop-daemon.service.d/limits.conf", "unit", "0644"),
            ("/usr/local/bin/shop-reboot-check", "file", "0755"),
        ] {
            let s = Settings::parse(&format!("{}{}", good(), root(path, kind, mode))).unwrap_or_else(|e| panic!("{path}: {e}"));
            assert_eq!(s.env("web1").unwrap().root_paths[0].path, path);
        }
        for (path, kind, mode, why) in [
            ("/etc/systemd/system/sshd.service", "unit", "0644", "env's units"),
            ("/etc/systemd/system/shop-web.socket", "unit", "0644", ".service or a .timer"),
            ("/etc/systemd/system/service.d/x.conf", "unit", "0644", "<name>.service.d"),
            ("/etc/systemd/system/shop-.service.d/x.conf", "unit", "0644", "plain unit name"),
            ("/etc/systemd/system/shop@.service", "unit", "0644", "plain unit name"),
            ("/etc/systemd/system/shop-backup.timer.d/x.conf", "unit", "0644", "<name>.service.d"),
            ("/etc/systemd/system/shop-daemon.service.d/x.sh", "unit", "0644", ".conf"),
            ("/etc/systemd/system/shop-daemon.service.d/../../x.conf", "unit", "0644", ""),
            ("/etc/systemd/system/gshank-apply@.service", "unit", "0644", "plain unit name"),
            ("/etc/systemd/user/shop-daemon.service", "unit", "0644", "directly under"),
            ("/lib/systemd/system/shop-daemon.service", "unit", "0644", "directly under"),
            ("/etc/systemd/system/shop-daemon.service", "file", "0644", "/usr/local/bin"),
            ("/usr/local/bin/../sbin/x", "file", "0755", "plain name"),
            ("/usr/local/bin/.hidden", "file", "0755", "plain name"),
            ("/usr/local/bin/sub/x", "file", "0755", "plain name"),
            ("/usr/local/sbin/x", "file", "0755", "/usr/local/bin"),
            ("/usr/local/bin/x", "file", "4755", "setuid"),
            ("/usr/local/bin/x", "file", "0775", "group or other write"),
            ("/usr/local/bin/x", "file", "0757", "group or other write"),
            ("/usr/local/bin/x", "file", "755", "four octal"),
            ("/usr/local/bin/x", "file", "0789", "four octal"),
        ] {
            let e = Settings::parse(&format!("{}{}", good(), root(path, kind, mode))).expect_err(path);
            assert!(e.0.contains(why), "{path} {kind} {mode}: {e}");
        }
        // Owner root only; known kinds only; no unknown fields.
        let e = Settings::parse(&format!("{}{}", good(), root("/usr/local/bin/x", "file", "0755").replace("owner = \"root\"", "owner = \"shop\""))).unwrap_err();
        assert!(e.0.contains("owner must be root"), "{e}");
        assert!(Settings::parse(&format!("{}{}", good(), root("/usr/local/bin/x", "nginx", "0644"))).is_err());
        assert!(Settings::parse(&format!("{}{}mystery = 1\n", good(), root("/usr/local/bin/x", "file", "0755"))).is_err());
        // Twice, or on an ungated env.
        let twice = format!("{}{}{}", good(), root("/usr/local/bin/x", "file", "0755"), root("/usr/local/bin/x", "file", "0755"));
        assert!(Settings::parse(&twice).unwrap_err().0.contains("twice"));
        let ungated = format!("{}{}", good().replace("gated = true", "gated = false"), root("/usr/local/bin/x", "file", "0755"));
        assert!(Settings::parse(&ungated).unwrap_err().0.contains("gated"));
        // A secret path wins.
        let secret = format!("{}{}", good().replace("migrates = true", "migrates = true\nsecret_paths = [\"/usr/local/bin/\"]"), root("/usr/local/bin/x", "file", "0755"));
        assert!(Settings::parse(&secret).unwrap_err().0.contains("secret path"));
    }

    #[test]
    fn one_env_may_name_its_own_account_as_journal_reader_in_one_shape() {
        let keys = "passkeys = [\"es256:MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEf1GjJbRCUVe6hRmfhEF8ndbGWB2Ycege3Ua022UByiTHfqfMjVCnJyrQk8DpVZsxVQTYqaW341g98epMhjHLfA\"]\norigin = \"https://greenshank.example.com\"\n";
        let env = |name: &str, body: &str| format!("[env.{name}]\napp = \"logship\"\napp_dir = \"/services/{name}\"\ngated = true\n{keys}{body}");
        let host = |envs: &str| format!("host = \"web1\"\n{envs}");
        let good = "app_user = \"logship\"\njournal_reader = \"logship\"\nunits = [\"logship.service\"]\n";
        Settings::parse(&host(&env("logs-collector", good))).unwrap();
        // Any env name and any plain account will do, as long as the reader is the env's own.
        Settings::parse(&host(&env("other-env", &good.replace("logship", "shipper")))).unwrap();
        let bad = [
            ("logs-collector", good.replace("journal_reader = \"logship\"", "journal_reader = \"shop\"")),
            ("logs-collector", good.replace("journal_reader = \"logship\"", "journal_reader = \"Log Ship\"")),
            ("logs-collector", good.replace("app_user = \"logship\"", "app_user = \"998\"")),
            ("logs-collector", good.replace("units = [\"logship.service\"]", "units = [\"other.service\"]")),
            ("logs-collector", good.replace("units = [\"logship.service\"]", "units = [\"logship.service\", \"x.service\"]")),
            ("logs-collector", good.replace("units = [\"logship.service\"]", "units = [{ name = \"logship.service\", enable = true }]")),
            ("logs-collector", format!("{good}groups = [\"logs\"]\n")),
            ("logs-collector", format!("{good}accounts = [\"logship-x\"]\nfile_prefix = \"logship-\"\n")),
            ("logs-collector", format!("{good}secret_paths = [\"/etc/x\"]\n")),
            ("logs-collector", format!("{good}own_dirs = [\"x\"]\n")),
            ("logs-collector", format!("{good}hostnames = [\"x.example\"]\n")),
            ("logs-collector", format!("{good}[[env.logs-collector.root_paths]]\npath = \"/etc/systemd/system/logship.service.d/x.conf\"\nmode = \"0644\"\n")),
            ("logs-collector", good.replace("units = [\"logship.service\"]", "units = [{ name = \"logship.service\", action = \"install\" }]")),
            ("logs-collector", good.replace("units = [\"logship.service\"]", "units = [{ name = \"logship.service\", action = \"reload\" }]")),
            ("logs-collector", format!("{good}credentials = [\"/etc/x\"]\n")),
            ("logs-collector", format!("{good}[env.logs-collector.hook.health]\nnetwork = true\n")),
            ("logs-collector", format!("{good}[env.logs-collector.hook.preflight]\nuser = \"logship\"\n")),
            ("logs-collector", format!("{good}[env.logs-collector.hook.install]\nwritable = [\"x\"]\n")),
        ];
        assert!(Settings::parse(&host(&env("logs-collector", good)).replace("gated = true", "gated = false")).is_err(), "ungated");
        for (name, body) in bad {
            let e = Settings::parse(&host(&env(name, &body))).err().unwrap_or_else(|| panic!("accepted {name}: {body}"));
            assert!(e.0.contains("journal_reader") || e.0.contains("names must") || e.0.contains("root-kind") || e.0.contains("root_paths"), "{name}: {body}: {}", e.0);
        }
        // At most one journal reader on a machine.
        let two = host(&format!("{}{}", env("logs-collector", good), env("logs-two", &good.replace("logship", "shipper"))));
        assert_eq!(Settings::parse(&two).unwrap_err().0, "envs.toml: envs [\"logs-collector\", \"logs-two\"] all have journal_reader; at most one env may");
    }

    #[test]
    fn parses_the_design_example() {
        let s = Settings::parse(&good()).unwrap();
        let e = s.env("web1").unwrap();
        assert!(e.gated && e.locks_on_failed_migration());
        assert_eq!(e.units[1].action, UnitAction::Reload);
        assert!(e.units[2].enable);
        let inst = good().replace("{ name = \"shop-backup.timer\", enable = true }", "{ name = \"shop-backup.timer\", action = \"install\" }");
        assert_eq!(Settings::parse(&inst).unwrap().env("web1").unwrap().units[2].action, UnitAction::Install);
        let both = good().replace("{ name = \"shop-backup.timer\", enable = true }", "{ name = \"shop-backup.timer\", action = \"install\", enable = true }");
        assert!(Settings::parse(&both).unwrap_err().0.contains("can't be combined"));
        // An install unit may be a root path.
        let rp = format!(
            "{}{}",
            inst.replace("shop-backup.timer\", action", "shop-push.service\", action = \"install\" }, { name = \"shop-backup.timer\", action"),
            root("/etc/systemd/system/shop-push.service", "unit", "0644")
        );
        assert!(Settings::parse(&rp).is_ok(), "{:?}", Settings::parse(&rp).err());
        assert_eq!(e.snapshot_dir("web1"), Path::new("/services/greenshank-receive/snapshots/web1"));
        assert!(s.env("build1").is_err());
    }

    #[test]
    fn rejects_bad_settings() {
        let good = good();
        let base = good.as_str();
        for bad in [
            base.replace("migrates", "migrate"),
            base.replace("/services/shop", "/services/../etc"),
            base.replace("/services/shop", "services/shop"),
            base.replace("shop-web.service", "shop-web.service; reboot"),
            base.replace("\"reload\"", "\"kill\""),
            base.replace("passkeys = [\"es256:", "passkeys = [\"es256:x"),
            base.replace("example.com\"", "example.com/\""),
            {
                let i = base.find("passkeys").unwrap();
                let j = base[i..].find('\n').unwrap();
                format!("{}passkeys = []{}", &base[..i], &base[i + j..])
            },
            base.replace("host = \"web1\"", "host = \"Web1\""),
            base.replace("/services/shop", "/services/greenshank-receive/x"),
            base.replace("/services/shop", "/services"),
            format!("{base}[env.two]\napp = \"x\"\napp_dir = \"/services/shop/sub\"\napp_user = \"x\"\ngated = false\n"),
        ] {
            assert!(Settings::parse(&bad).is_err(), "{bad}");
        }
    }

    /// auth's env as docs/root-kinds.md has it, next to the design example's: `auth_extra`
    /// goes into auth's env, `shop_extra` into shop's.
    fn kinds(auth_extra: &str, shop_extra: &str) -> String {
        let key = crate::passkey::testkit::pinned(&crate::passkey::testkit::key(7));
        let mut t = format!("{}{shop_extra}\n", good());
        t.push_str(&format!(
            r#"[env.auth]
app = "signin"
app_dir = "/services/signin"
app_user = "signin"
units = ["signin.service"]
gated = true
passkeys = ["{key}"]
origin = "https://greenshank.example.com"
secret_paths = ["/etc/signin/"]
file_prefix = "signin-"
accounts = ["signin"]
tmpfiles_dirs = ["/etc/signin"]
hostnames = ["auth.example.com"]
www_dirs = ["/var/www/signin-idp-down"]
tls_files = ["/etc/ssl/example/fullchain.pem", "/etc/ssl/example/privkey.pem"]
nginx_prefix = "signin_"
nginx_ports = [9091]
nginx_upstreams = ["192.0.2.10"]
{auth_extra}
"#
        ));
        for (path, kind, mode) in [
            ("/etc/sysusers.d/signin-account.conf", "accounts", "0644"),
            ("/etc/tmpfiles.d/signin-etc.conf", "tmpfiles", "0644"),
            ("/etc/nginx/conf.d/signin-maps.conf", "nginx", "0644"),
            ("/etc/nginx/snippets/signin-protect.conf", "nginx", "0644"),
            ("/usr/local/sbin/signin-rotate", "sbin", "0755"),
        ] {
            t.push_str(&format!("[[env.auth.root_paths]]\npath = \"{path}\"\nkind = \"{kind}\"\nowner = \"root\"\ngroup = \"root\"\nmode = \"{mode}\"\n"));
        }
        t
    }

    #[test]
    fn auths_root_kinds_parse() {
        let s = Settings::parse(&kinds("", "")).unwrap_or_else(|e| panic!("{e}"));
        let a = s.env("auth").unwrap();
        assert_eq!(a.root_paths.iter().map(|r| r.kind).collect::<Vec<_>>(), [RootKind::Accounts, RootKind::Tmpfiles, RootKind::Nginx, RootKind::Nginx, RootKind::Sbin]);
        assert!(a.root_paths.iter().all(|r| r.kind.is_newer()));
        // Another app's server may include auth's snippet.
        Settings::parse(&kinds("", "nginx_includes = [\"/etc/nginx/snippets/signin-protect.conf\"]\nfile_prefix = \"shop-\"")).unwrap_or_else(|e| panic!("{e}"));
        // A root path of a newer kind needs the env's file_prefix.
        assert!(Settings::parse(&format!("{}{}", good(), root("/usr/local/sbin/shop-x", "sbin", "0755"))).is_err());
        assert!(Settings::parse(&format!("{}file_prefix = \"shop-\"\n{}", good(), root("/usr/local/sbin/shop-x", "sbin", "0755"))).is_ok());
    }

    #[test]
    fn root_kind_paths_are_named_and_placed() {
        for (from, to, why) in [
            ("/etc/sysusers.d/signin-account.conf", "/etc/sysusers.d/account.conf", "no prefix"),
            ("/etc/sysusers.d/signin-account.conf", "/etc/sysusers.d/signin-.conf", "nothing after the prefix"),
            ("/etc/sysusers.d/signin-account.conf", "/etc/sysusers.d/signin-account", "not .conf"),
            ("/etc/sysusers.d/signin-account.conf", "/etc/sysusers.d/sub/signin-account.conf", "a subfolder"),
            ("/etc/sysusers.d/signin-account.conf", "/usr/lib/sysusers.d/signin-account.conf", "the system's folder"),
            ("/etc/tmpfiles.d/signin-etc.conf", "/etc/tmpfiles.d/../sudoers.d/signin-etc.conf", "climbing"),
            ("/etc/nginx/conf.d/signin-maps.conf", "/etc/nginx/sites-enabled/signin-maps.conf", "sites-enabled is host-wide"),
            ("/etc/nginx/conf.d/signin-maps.conf", "/etc/nginx/nginx.conf", "nginx's own"),
            ("/usr/local/sbin/signin-rotate", "/usr/local/sbin/rotate", "no prefix"),
            ("/usr/local/sbin/signin-rotate", "/usr/sbin/signin-rotate", "the system's sbin"),
        ] {
            assert!(Settings::parse(&kinds("", "").replace(from, to)).is_err(), "{why}: {to}");
        }
        // Config files are root:root 0644.
        let t = kinds("", "");
        let i = t.find("signin-etc.conf").unwrap();
        let mode = i + t[i..].find("0644").unwrap();
        assert!(Settings::parse(&format!("{}0640{}", &t[..mode], &t[mode + 4..])).is_err(), "0640");
        // Each kind needs its own setting.
        for (line, why) in [("accounts = [\"signin\"]\n", "accounts"), ("tmpfiles_dirs = [\"/etc/signin\"]\n", "tmpfiles_dirs"), ("nginx_prefix = \"signin_\"\n", "nginx_prefix")] {
            assert!(Settings::parse(&kinds("", "").replace(line, "")).is_err(), "{why}");
        }
        // The new settings need a gated env.
        assert!(Settings::parse(&with("file_prefix = \"shop-\"\n")).is_err());
    }

    #[test]
    fn root_kind_settings_are_plain_named_and_their_own() {
        let ok = kinds("", "");
        for (from, to, why) in [
            ("file_prefix = \"signin-\"", "file_prefix = \"signin\"", "no final -"),
            ("file_prefix = \"signin-\"", "file_prefix = \"a-\"", "too short"),
            ("file_prefix = \"signin-\"", "file_prefix = \"gshank-\"", "Greenshank's"),
            ("file_prefix = \"signin-\"", "file_prefix = \"Signin-\"", "capitals"),
            ("nginx_prefix = \"signin_\"", "nginx_prefix = \"signin\"", "no final _"),
            ("nginx_prefix = \"signin_\"", "nginx_prefix = \"a_\"", "too short"),
            ("accounts = [\"signin\"]", "accounts = [\"root\"]", "root"),
            ("accounts = [\"signin\"]", "accounts = [\"kvm\"]", "not named for the env"),
            ("accounts = [\"signin\"]", "accounts = [\"signin\", \"signin\"]", "twice"),
            ("accounts = [\"signin\"]", "accounts = [\"signin-a-name-much-longer-than-32\"]", "over 32"),
            ("tmpfiles_dirs = [\"/etc/signin\"]", "tmpfiles_dirs = [\"/etc\"]", "/etc itself"),
            ("tmpfiles_dirs = [\"/etc/signin\"]", "tmpfiles_dirs = [\"/etc/ssl\"]", "not named for the env"),
            ("tmpfiles_dirs = [\"/etc/signin\"]", "tmpfiles_dirs = [\"/etc/signin/sub\"]", "not directly in /etc, and inside a secret"),
            ("tmpfiles_dirs = [\"/etc/signin\"]", "tmpfiles_dirs = [\"/home/signin\"]", "/home"),
            ("tmpfiles_dirs = [\"/etc/signin\"]", "tmpfiles_dirs = [\"/services/signin\"]", "an app_dir"),
            ("tmpfiles_dirs = [\"/etc/signin\"]", "tmpfiles_dirs = [\"/etc/signin\", \"/etc/signin\"]", "twice"),
            ("tmpfiles_dirs = [\"/etc/signin\"]", "tmpfiles_dirs = [\"/etc/signin/\"]", "a trailing /"),
            ("secret_paths = [\"/etc/signin/\"]", "secret_paths = [\"/etc/signin/keys/\"]", "a secret strictly inside a tmpfiles_dir"),
            ("secret_paths = [\"/etc/signin/\"]", "secret_paths = [\"/etc/\"]", "a tmpfiles_dir inside a secret"),
            ("www_dirs = [\"/var/www/signin-idp-down\"]", "www_dirs = [\"/var/www/html\"]", "not named for the env"),
            ("www_dirs = [\"/var/www/signin-idp-down\"]", "www_dirs = [\"/var/www\"]", "/var/www itself"),
            ("www_dirs = [\"/var/www/signin-idp-down\"]", "www_dirs = [\"/srv/signin-x\"]", "outside /var/www"),
            ("hostnames = [\"auth.example.com\"]", "hostnames = [\"*.example.com\"]", "a wildcard"),
            ("hostnames = [\"auth.example.com\"]", "hostnames = [\"localhost\"]", "no dot"),
            ("hostnames = [\"auth.example.com\"]", "hostnames = [\"Auth.example.com\"]", "capitals"),
            ("hostnames = [\"auth.example.com\"]", "hostnames = [\"auth.example.com;\"]", "a ;"),
            ("tls_files = [\"/etc/ssl/example/fullchain.pem\", ", "tls_files = [\"/etc/shadow\", ", "outside /etc/ssl"),
            ("tls_files = [\"/etc/ssl/example/fullchain.pem\", ", "tls_files = [\"/etc/ssl/../shadow\", ", "climbing"),
            ("nginx_ports = [9091]", "nginx_ports = [0]", "port 0"),
            ("nginx_upstreams = [\"192.0.2.10\"]", "nginx_upstreams = [\"127.0.0.1\"]", "loopback"),
            ("nginx_upstreams = [\"192.0.2.10\"]", "nginx_upstreams = [\"169.254.169.254\"]", "link-local"),
            ("nginx_upstreams = [\"192.0.2.10\"]", "nginx_upstreams = [\"0.0.0.0\"]", "unspecified"),
            ("nginx_upstreams = [\"192.0.2.10\"]", "nginx_upstreams = [\"mon1.home\"]", "a name"),
        ] {
            assert!(ok.contains(from), "{from}");
            assert!(Settings::parse(&ok.replace(from, to)).is_err(), "{why}: {to}");
        }
        // Between envs: prefixes, accounts, hostnames, folders and includes.
        for (shop, why) in [
            ("file_prefix = \"signin-x-\"", "a prefix starting with another's"),
            ("file_prefix = \"signin-x-\"\nnginx_prefix = \"signin_x_\"", "an nginx prefix starting with another's"),
            ("file_prefix = \"shop-\"\nhostnames = [\"auth.example.com\"]", "another env's hostname"),
            ("file_prefix = \"shop-\"\nnginx_includes = [\"/etc/nginx/snippets/signin-other.conf\"]", "not one of auth's root_paths"),
            ("file_prefix = \"shop-\"\nnginx_includes = [\"/etc/nginx/conf.d/signin-maps.conf\"]", "a conf.d file, not a snippet"),
            ("file_prefix = \"shop-\"\nnginx_includes = [\"/etc/shadow\"]", "not a snippet at all"),
            ("file_prefix = \"shop-\"\nsecret_paths = [\"/etc/signin/x\"]", "another env's secret inside auth's tmpfiles_dir"),
        ] {
            assert!(Settings::parse(&kinds("", shop)).is_err(), "{why}");
        }
        assert!(Settings::parse(&kinds("", "file_prefix = \"shop-\"\naccounts = [\"shop\"]")).is_ok(), "the env's own stem as an account");
    }

    /// Challenger round 1 on these settings (16 Oct).
    #[test]
    fn review_round_1_settings() {
        let ok = kinds("", "");
        // A system folder by way of the prefix; nginx's own variables; odd folder names.
        for (from, to, why) in [
            ("signin", "nginx", "/etc/nginx"),
            ("signin", "dpkg", "/var/lib/dpkg"),
            ("signin", "ssl", "/etc/ssl"),
            ("signin", "systemd", "/var/lib/systemd"),
            ("nginx_prefix = \"signin_\"", "nginx_prefix = \"upstream_http_\"", "upstream_http_"),
            ("nginx_prefix = \"signin_\"", "nginx_prefix = \"signin_x_\"", "not the file prefix's"),
            ("/var/www/signin-idp-down", "/var/www/signin-a b;", "a space and ;"),
            ("/var/www/signin-idp-down", "/var/www/signin-$x", "a $"),
            ("hostnames = [\"auth.example.com\"]", "hostnames = [\"greenshank.example.com\"]", "Greenshank's own site"),
        ] {
            assert!(Settings::parse(&ok.replace(from, to)).is_err(), "{why}");
        }
        for (stem, why) in [("http", "$http_"), ("upstream", "$upstream_"), ("cookie", "$cookie_"), ("content", "$content_length")] {
            let t = ok.replace("signin-", &format!("{stem}-")).replace("signin_", &format!("{stem}_")).replace("signin", stem);
            assert!(Settings::parse(&t).is_err(), "{why}");
        }
        // Between envs: ports, another's secret as a TLS file, names in another's prefix.
        for (shop, why) in [
            ("file_prefix = \"shop-\"\nnginx_ports = [9091]", "auth's port"),
            ("file_prefix = \"shop-\"\ntls_files = [\"/etc/signin/key.pem\"]", "auth's secret"),
            ("", "file_prefix"),
        ] {
            if shop.is_empty() {
                let t = format!("{}{}", kinds("", ""), root("/usr/local/bin/signin-rotate", "file", "0755"));
                assert!(Settings::parse(&t).is_err(), "shop's /usr/local/bin/signin-rotate");
                continue;
            }
            assert!(Settings::parse(&kinds("", shop)).is_err(), "{why}");
        }
        assert!(Settings::parse(&kinds("", "").replace("app_user = \"shop\"", "app_user = \"signin-shop\"")).is_err(), "an app_user in auth's prefix");
        // The shared wildcard certificate stays allowed.
        Settings::parse(&kinds("", "file_prefix = \"shop-\"\ntls_files = [\"/etc/ssl/example/privkey.pem\"]")).unwrap_or_else(|e| panic!("{e}"));
    }

    /// Challenger round 2 on these settings (17 Oct).
    #[test]
    fn review_round_2_settings() {
        let accounts = "accounts = [\"signin\", \"signin-db\"]";
        let ok = kinds("", "").replace("accounts = [\"signin\"]", accounts);
        Settings::parse(&ok).unwrap_or_else(|e| panic!("{e}"));
        let shop = |extra: &str| {
            let i = ok.find("[env.auth]").unwrap();
            format!("{}{extra}\n{}", &ok[..i], &ok[i..])
        };
        for (extra, why) in [
            ("groups = [\"signin-db\"]", "another env's account as a group"),
            ("[env.web1.hook.install]\nuser = \"signin-db\"", "another env's account as a hook user"),
            ("groups = [\"signin-x\"]", "a group in another env's prefix"),
        ] {
            assert!(Settings::parse(&shop(extra)).is_err(), "{why}");
        }
        assert!(Settings::parse(&ok.replace("units = [\"shop-daemon.service\"", "units = [\"signin.service\", \"shop-daemon.service\"")).is_err(), "auth's unit in shop");
        assert!(Settings::parse(&ok.replace("units = [\"signin.service\"]", "units = [\"shop-daemon.service\"]")).is_err(), "shop's unit in auth");
        for p in ["22", "8787"] {
            let module = "[env.cmod]\napp = \"cmod\"\napp_dir = \"/services/cmod\"\nunits = [\"mon.service\"]\ngated = true\npasskeys = [\"KEY\"]\norigin = \"https://greenshank.example.com\"\n[env.cmod.module]\nservice = \"x\"\nmodules_dir = \"/etc/mon/modules.d\"\nprogram = \"/usr/local/bin/mon\"\nunit = \"mon.service\"\nrelease_dir = \"mon\"\nconfig = \"/etc/mon/mon.toml\"\nhealth = \"http://127.0.0.1:8787/healthz\"\npass_metric = \"mon_last_pass_timestamp_seconds\"\nenv_only = []\n";
            let key = crate::passkey::testkit::pinned(&crate::passkey::testkit::key(7));
            let t = format!("{}{}", ok.replace("nginx_ports = [9091]", &format!("nginx_ports = [{p}]")), module.replace("KEY", &key));
            assert!(Settings::parse(&t).is_err(), "port {p}");
        }
        for stem in ["private", "journal", "polkit-1", "ca-certificates", "html"] {
            let t = ok.replace("signin-", &format!("{stem}-")).replace("signin_", &format!("{}_", stem.replace('-', "_"))).replace("signin", stem);
            assert!(Settings::parse(&t).is_err(), "{stem}");
        }
        assert!(Settings::parse(&ok.replace("signin_", "uid_").replace("signin", "uid")).is_err(), "uid_");
        let dot = ok
            .replace("hostnames = [\"auth.example.com\"]", "hostnames = [\"greenshank.example.com\"]")
            .replace("https://greenshank.example.com\"", "https://greenshank.example.com.\"");
        assert!(Settings::parse(&dot).is_err(), "an origin with a trailing dot");
    }

    /// Challenger round 3 on these settings (17 Oct).
    #[test]
    fn review_round_3_settings() {
        let ok = kinds("", "");
        assert!(Settings::parse(&ok.replace("signin-", "ab--").replace("signin_", "ab__").replace("signin", "ab-")).is_err(), "a doubled -");
        assert!(Settings::parse(&ok.replace("{ name = \"shop-backup.timer\"", "{ name = \"signin.timer\"")).is_err(), "a unit with another env's stem");
    }

    #[test]
    fn a_tmpfiles_dir_never_holds_a_programs_modules() {
        let key = crate::passkey::testkit::pinned(&crate::passkey::testkit::key(7));
        let module = format!(
            "[env.cmod]\napp = \"cmod\"\napp_dir = \"/services/cmod\"\nunits = [\"mon.service\"]\ngated = true\npasskeys = [\"{key}\"]\norigin = \"https://greenshank.example.com\"\n[env.cmod.module]\nservice = \"auth\"\nmodules_dir = \"/etc/mon/modules.d\"\nprogram = \"/services/mon/current/bin/mon\"\nprogram_env = \"auth\"\nunit = \"mon.service\"\nrelease_dir = \"mon\"\nconfig = \"/etc/mon/mon.toml\"\nhealth = \"http://127.0.0.1:8787/healthz\"\npass_metric = \"mon_last_pass_timestamp_seconds\"\nenv_only = []\n"
        );
        let base = kinds("", "").replace("secret_paths = [\"/etc/signin/\"]\n", "").replace("signin", "mon");
        Settings::parse(&format!("{}{module}", base.replace("tmpfiles_dirs = [\"/etc/mon\"]", "tmpfiles_dirs = [\"/var/lib/mon\"]"))).unwrap_or_else(|e| panic!("{e}"));
        let e = Settings::parse(&format!("{base}{module}")).map(|_| ()).unwrap_err().0;
        assert!(e.contains("modules_dir"), "{e}");
    }

    /// The design example's env with `extra` lines added.
    fn with(extra: &str) -> String {
        format!("host = \"web1\"\n[env.web1-shop]\napp = \"shop\"\napp_dir = \"/services/shop\"\napp_user = \"shop\"\ngated = false\n{extra}")
    }

    #[test]
    fn the_full_design_example_parses() {
        let s = Settings::parse(&with(
            r#"units = [
  { name = "shop-daemon.service", action = "restart" },
  { name = "shop-backup.timer", action = "restart", enable = true },
]
state = ["/services/shop/data/shop.duckdb"]
quiet_hours = ["01:30 UTC - 07:30 Europe/London"]
secret_paths = ["/services/shop/secrets/"]
groups = ["shop-readers"]
on_failed_migration = "lock"
[env.web1-shop.hook.install]
user = "shop"
writable = ["data", "backups", "logs"]
timeout = "20m"
[env.web1-shop.hook.health]
user = "unit:shop-daemon.service"
"#,
        ))
        .unwrap_or_else(|e| panic!("{e}"));
        let e = s.env("web1-shop").unwrap();
        assert!(e.locks_on_failed_migration());
        assert_eq!(e.hook.install.as_ref().unwrap().timeout_secs(), 1200);
        assert_eq!(e.hook.health.as_ref().unwrap().timeout_secs(), 300);
    }

    #[test]
    fn bad_paths_hooks_and_groups_are_refused() {
        for (extra, why) in [
            ("state = [\"relative/x.db\"]", "plain absolute"),
            ("state = [\"/a/../b\"]", "plain absolute"),
            ("state = [\"/a//b\"]", "plain absolute"),
            ("state = [\"/etc/shadow\"]", "never writes"),
            ("state = [\"/etc/ssh/x\"]", "never writes"),
            ("state = [\"/etc/ld.so.preload\"]", "never writes"),
            ("state = [\"/root/x\"]", "never writes"),
            ("state = [\"/services/greenshank-receive/state.db\"]", "never writes"),
            ("state = [\"/services/shop/secrets/db\"]\nsecret_paths = [\"/services/shop/secrets/\"]", "secret path"),
            ("state = [\"/etc/mon/x.db\"]", "inside app_dir"),
            ("state = [\"/home/shop/.ssh/authorized_keys\"]", "authorized_keys"),
            ("state = [\"/var/lib/x/authorized_keys2\"]", "authorized_keys"),
            ("state = [\"/etc/sudoers.d/shop\"]", "never writes"),
            ("snapshot_dir = \"/var/lib/snap\"", "own name"),
            ("snapshot_dir = \"/services/greenshank-receive/web1-shop\"", "only be"),
            ("snapshot_dir = \"/etc/ssh/web1-shop\"", "never writes"),
            ("[env.web1-shop.hook.install]\nuser = \"root\"", "hook.install.user"),
            ("[env.web1-shop.hook.install]\nuser = \"gshank-recv\"", "hook.install.user"),
            ("[env.web1-shop.hook.install]\nuser = \"unit:mon.service\"", "hook.install.user"),
            ("[env.web1-shop.hook.install]\nwritable = [\".ssh\"]", "writable"),
            ("[env.web1-shop.hook.install]\nwritable = [\"releases\"]", "writable"),
            ("[env.web1-shop.hook.install]\nwritable = [\"data/sub\"]", "writable"),
            ("[env.web1-shop.hook.preflight]\nwritable = [\"data\"]", "only reads"),
            ("[env.web1-shop.hook.install]\ntimeout = \"5é\"", "timeout"),
            ("groups = [\"gshank-recv\"]", "Greenshank"),
            ("secret_paths = [\"/services/shop/*\"]", "secret path"),
            ("snapshot_dir = \"/services/shop/snap\"", "outside the app"),
            ("groups = [\"sudo\"]", "power"),
            ("groups = [\"Bad Name\"]", "plain group"),
            ("own_dirs = [\"polkit-1\"]", "root reads"),
            ("own_dirs = [\"a/b\"]", "one-part"),
            ("own_dirs = [\"systemd-x\"]", "root reads"),
            ("quiet_hours = [\"25:00 UTC - 01:00 UTC\"]", "quiet hours"),
            ("[env.web1-shop.hook.install]\nuser = \"unit:mon.timer\"", "hook.install.user"),
            ("[env.web1-shop.hook.install]\nuser = \"root; rm\"", "hook.install.user"),
            ("[env.web1-shop.hook.install]\nwritable = [\"../etc\"]", "writable"),
            ("[env.web1-shop.hook.install]\nwritable = [\"data /etc\"]", "writable"),
            ("[env.web1-shop.hook.install]\nwritable = [\"/data\"]", "writable"),
            ("[env.web1-shop.hook.install]\ntimeout = \"4h\"", "timeout"),
            ("[env.web1-shop.hook.install]\ntimeout = \"10\"", "timeout"),
            ("[env.web1-shop.hook.reload]\nuser = \"shop\"", "unknown field"),
            ("never_snapshot = [\"/x\"]", "unknown field"),
            ("settle = \"11m\"", "settle"),
            ("migrates = true\non_failed_migration = \"lock\"", "not both"),
        ] {
            let e = Settings::parse(&with(extra)).expect_err(extra);
            assert!(e.0.contains(why), "{extra}: {e}");
        }
    }

    #[test]
    fn parse_refusals_say_their_exact_message() {
        let key = crate::passkey::testkit::pinned(&crate::passkey::testkit::key(7));
        let good = good();
        let two = |a: &str, b: &str| {
            format!(
                "host = \"web1\"\n[env.a]\napp = \"a\"\napp_dir = \"/services/a\"\napp_user = \"a\"\ngated = false\n{a}[env.b]\napp = \"b\"\napp_dir = \"/services/b\"\napp_user = \"b\"\ngated = false\n{b}"
            )
        };
        let cases: Vec<(String, &str)> = vec![
            (with("").replace("host = \"web1\"", "host = \"Web1\""), "envs.toml: host \"Web1\" is not a lowercase host name"),
            (with("").replace("[env.web1-shop]", "[env.Web1-shop]"), "envs.toml: env \"Web1-shop\": names must be lowercase letters, digits, - or _"),
            (with("").replace("[env.web1-shop]", "[env.run]"), "envs.toml: env \"run\": that name is a gshank-apply-root command"),
            (with("").replace("[env.web1-shop]", "[env.root-keys]"), "envs.toml: env \"root-keys\": that name is a gshank-apply-root command"),
            (with("").replace("[env.web1-shop]", "[env.\".root-steps\"]"), "envs.toml: env \".root-steps\": names must be lowercase letters, digits, - or _"),
            (with("").replace("/services/shop", "/services/shop/sub"), "envs.toml: env \"web1-shop\": app_dir must be /services/<name>"),
            (with("units = [\"shop-web\"]"), "envs.toml: env \"web1-shop\": \"shop-web\" is not a .service or .timer unit name"),
            (with("migrates = true\non_failed_migration = \"lock\""), "envs.toml: env \"web1-shop\": give on_failed_migration or the old migrates, not both"),
            (with("settle = \"11m\""), "envs.toml: env \"web1-shop\": settle \"11m\" must be like 60s or 5m, at most 10m"),
            (with("settle = \"banana\""), "envs.toml: env \"web1-shop\": settle \"banana\" must be like 60s or 5m, at most 10m"),
            (with("groups = [\"sudo\"]"), "envs.toml: env \"web1-shop\": group sudo gives power over the machine and can't be allowed"),
            (with("groups = [\"Bad Name\"]"), "envs.toml: env \"web1-shop\": group \"Bad Name\" is not a plain group name"),
            (with("[env.web1-shop.hook.preflight]\nwritable = [\"data\"]"), "envs.toml: env \"web1-shop\": hook.preflight can't be given writable folders: preflight only reads"),
            (with("[env.web1-shop.hook.install]\ntimeout = \"4h\""), "envs.toml: env \"web1-shop\": hook.install.timeout \"4h\" must be like 90s, 20m or 1h, at most 3h"),
            (with("quiet_hours = [\"nonsense\"]"), "envs.toml: env \"web1-shop\": quiet hours \"nonsense\": expected \"HH:MM <Zone> - HH:MM <Zone>\""),
            (format!("apps_root = \"relative\"\n{}", with("")), "envs.toml: apps_root must be a plain absolute path"),
            (
                format!("apps_root = \"/services/greenshank-receive/sub\"\n{}", with("").replace("/services/shop", "/services/greenshank-receive/sub/shop")),
                "envs.toml: env \"web1-shop\": app_dir overlaps the receiver's own folder",
            ),
            (
                good.replace("gated = true", "gated = false") + &root("/usr/local/bin/x", "file", "0755"),
                "envs.toml: env \"web1\": root_paths need a gated env (the approver's passkey approves every root change)",
            ),
            (
                format!("{}{}", good, root("/usr/local/bin/x", "file", "0755")) + &root("/usr/local/bin/x", "file", "0755"),
                "envs.toml: env \"web1\": root path \"/usr/local/bin/x\" is listed twice",
            ),
            (good.replace("origin = \"https://greenshank.example.com\"\n", ""), "envs.toml: env \"web1\" is gated but has no passkeys or origin"),
            (
                good.replace("origin = \"https://greenshank.example.com\"", "origin = \"http://greenshank.example.com\""),
                "envs.toml: env \"web1\": origin \"http://greenshank.example.com\" is not https",
            ),
            (good.replace(&format!("passkeys = [\"{key}\"]"), "passkeys = [\"rs256:abc\"]"), "envs.toml: env \"web1\": pinned key \"rs256:abc\" does not start with es256:"),
            (two("units = [\"shared.service\"]\n", "units = [\"shared.service\"]\n"), "envs.toml: envs \"a\" and \"b\" both list shared.service"),
            (two("snapshot_dir = \"/var/lib/s/a\"\n", "snapshot_dir = \"/var/lib/s/a/b\"\n"), "envs.toml: env \"a\": its snapshot folder overlaps env \"b\"'s"),
            (two("", "units = [\"a-web.service\"]\n"), "envs.toml: env \"b\": its unit a-web starts with a-, and env \"a\"'s units may use folders named so"),
            (two("", "units = [\"a.service\"]\n"), "envs.toml: env \"b\": its unit a.service is named for env \"a\"'s account a, and may use a folder named so"),
            (
                two("", "").replace("app_user = \"b\"", "app_user = \"a-b\""),
                "envs.toml: env \"b\": its app_user a-b starts with a-, and env \"a\"'s units may use folders named so",
            ),
        ];
        for (t, why) in &cases {
            assert_eq!(Settings::parse(t).expect_err(t).0, *why, "\n{t}\n");
        }
        // An unknown key is serde's own report, after the file name.
        let e = Settings::parse(&with("mystery = 1")).unwrap_err().0;
        assert!(e.starts_with("envs.toml:") && e.contains("unknown field `mystery`"), "{e}");
    }

    #[test]
    fn module_env_refusals_say_their_message() {
        let key = crate::passkey::testkit::pinned(&crate::passkey::testkit::key(7));
        let module = format!(
            "[env.cmod]\napp = \"cmod\"\napp_dir = \"/services/cmod\"\ngated = true\npasskeys = [\"{key}\"]\norigin = \"https://greenshank.example.com\"\nunits = [\"mon.service\"]\n[env.cmod.module]\nservice = \"x\"\nmodules_dir = \"/etc/mon/modules.d\"\nprogram = \"/usr/local/bin/mon\"\nunit = \"mon.service\"\nrelease_dir = \"mon\"\nconfig = \"/etc/mon/mon.toml\"\nhealth = \"http://127.0.0.1:8787/healthz\"\npass_metric = \"mon_last_pass_timestamp_seconds\"\nenv_only = []\n"
        );
        Settings::parse(&format!("host = \"web1\"\n{module}")).unwrap_or_else(|e| panic!("a valid module env must parse: {e}"));
        let cases: Vec<(String, &str)> = vec![
            (module.replace("gated = true", "gated = false"), "envs.toml: env \"cmod\": module: a module env must be gated"),
            (
                module.replace("app_dir = \"/services/cmod\"", "app_dir = \"/services/cmod\"\napp_user = \"cmod\""),
                "envs.toml: env \"cmod\": module: a module env has no app_user, state, root_paths or hooks",
            ),
            (module.replace("units = [\"mon.service\"]", "units = [\"x.service\"]"), "envs.toml: env \"cmod\": module: a module env's only unit is mon.service, restarted"),
            (module.replace("service = \"x\"", "service = \"Bad\""), "envs.toml: env \"cmod\": module: service \"Bad\" must be 1-64 lowercase letters, digits, - or _"),
            (
                module.replace("modules_dir = \"/etc/mon/modules.d\"", "modules_dir = \"/etc/modules\""),
                "envs.toml: env \"cmod\": module: modules_dir must be a folder inside /etc/mon/",
            ),
            (
                // Inside another program's folder: the unit names the folder, not the path.
                module.replace("modules_dir = \"/etc/mon/modules.d\"", "modules_dir = \"/etc/other/modules.d\""),
                "envs.toml: env \"cmod\": module: modules_dir must be a folder inside /etc/mon/",
            ),
            (
                module.replace("modules_dir = \"/etc/mon/modules.d\"", "modules_dir = \"/etc/monx/modules.d\""),
                "envs.toml: env \"cmod\": module: modules_dir must be a folder inside /etc/mon/",
            ),
            (
                module.replace("health = \"http://127.0.0.1:8787/healthz\"", "health = \"http://127.0.0.1:8787/health\""),
                "envs.toml: env \"cmod\": module: health must be http://127.0.0.1:<port>/healthz",
            ),
        ];
        for (m, why) in &cases {
            assert_eq!(Settings::parse(&format!("host = \"web1\"\n{m}")).expect_err(m).0, *why);
        }
        // Between module envs, and against the other envs' folders.
        let m2 = module.replace("cmod", "cmod2");
        let dup = Settings::parse(&format!("host = \"web1\"\n{module}{m2}")).unwrap_err().0;
        assert_eq!(dup, "envs.toml: env \"cmod2\": another module env already deploys service \"x\"");
        let ce = Settings::parse(&format!("host = \"web1\"\n{}", module.replace("service = \"x\"", "service = \"x\"\nprogram_env = \"nope\""))).unwrap_err().0;
        assert_eq!(ce, "envs.toml: env \"cmod\": module: program_env \"nope\" is not an env here");
        let ov = Settings::parse(&format!("{}{}", with("secret_paths = [\"/etc/mon/\"]\n"), module)).unwrap_err().0;
        assert_eq!(ov, "envs.toml: env \"cmod\": its module file overlaps env \"web1-shop\"'s /etc/mon/");
        // The old key names are refused outright.
        for (old, new) in [("program = ", "mon = "), ("unit = \"mon.service\"\n", "unit = \"mon.service\"\nmon_env = \"x\"\n")] {
            let e = Settings::parse(&format!("host = \"web1\"\n{}", module.replace(old, new))).unwrap_err().0;
            assert!(e.contains("unknown field"), "{e}");
        }
        // Each new key is required (env_only aside) and its bad values refused.
        for k in ["unit", "release_dir", "pass_metric"] {
            let gone: String = module.lines().filter(|l| !l.starts_with(&format!("{k} = "))).map(|l| format!("{l}\n")).collect();
            let e = Settings::parse(&format!("host = \"web1\"\n{gone}")).unwrap_err().0;
            assert!(e.contains(&format!("missing field `{k}`")), "{k}: {e}");
        }
        let set = |k: &str, v: &str| {
            let m = module.replace("pass_metric = ", &format!("{k} = {v}\npass_metric = "));
            Settings::parse(&format!(
                "host = \"web1\"\n{}",
                m.lines().filter(|l| !l.starts_with(&format!("{k} = ")) || l.ends_with(v)).map(|l| format!("{l}\n")).collect::<String>()
            ))
        };
        for u in [
            "\"mon\"",
            "\"mon.timer\"",
            "\"mon@x.service\"",
            "\"Mon.service\"",
            "\".service\"",
            "\"-mon.service\"",
            "\"a b.service\"",
            "\"m/n.service\"",
            &format!("\"{}.service\"", "m".repeat(57)),
        ] {
            let e = set("unit", u).unwrap_err().0;
            assert!(e.contains("module: unit"), "{u}: {e}");
        }
        for r in ["\"\"", "\"..\"", "\"a/b\"", "\"Mon\"", "\"-mon\"", &format!("\"{}\"", "m".repeat(65))] {
            let e = set("release_dir", r).unwrap_err().0;
            assert!(e.contains("module: release_dir"), "{r}: {e}");
        }
        for p in ["\"\"", "\"1mon\"", "\"mon-pass\"", "\"mon pass\"", "\"mon{a=1}\"", &format!("\"{}\"", "m".repeat(129))] {
            let e = set("pass_metric", p).unwrap_err().0;
            assert!(e.contains("module: pass_metric"), "{p}: {e}");
        }
        set("pass_metric", "\"mon:last_pass_Seconds\"").unwrap_or_else(|e| panic!("{e}"));
        for k in ["[\"\"]", "[\"mon_bind\"]", "[\"1MON\"]", "[\"MON-BIND\"]", "[\"MON BIND\"]", &format!("[\"{}\"]", "M".repeat(65))] {
            let e = set("env_only", k).unwrap_err().0;
            assert!(e.contains("module: env_only"), "{k}: {e}");
        }
        set("env_only", "[\"MON_BIND\", \"_MON_DATA_DIR\"]").unwrap_or_else(|e| panic!("{e}"));
    }

    /// Challenger round 1 on the generic module env (22 Dec).
    #[test]
    fn generic_module_env_review_round_1() {
        let key = crate::passkey::testkit::pinned(&crate::passkey::testkit::key(7));
        let module = |stem: &str| {
            format!(
                "[env.cmod]\napp = \"cmod\"\napp_dir = \"/services/cmod\"\ngated = true\npasskeys = [\"{key}\"]\norigin = \"https://greenshank.example.com\"\nunits = [\"{stem}.service\"]\n[env.cmod.module]\nservice = \"x\"\nmodules_dir = \"/etc/{stem}/modules.d\"\nprogram = \"/usr/local/bin/{stem}\"\nunit = \"{stem}.service\"\nrelease_dir = \"mon\"\nconfig = \"/etc/{stem}/{stem}.toml\"\nhealth = \"http://127.0.0.1:8787/healthz\"\npass_metric = \"mon_last_pass_timestamp_seconds\"\nenv_only = []\n"
            )
        };
        let parse = |t: &str| Settings::parse(&format!("host = \"web1\"\n{t}")).map(|_| ());
        let refused = |t: &str, want: &str| {
            let e = parse(t).expect_err(want).0;
            assert!(e.contains(want), "want {want:?}: {e}");
        };
        let m = module("mon");
        parse(&m).unwrap_or_else(|e| panic!("{e}"));
        // 7. A 56-character stem is the longest.
        let long = "m".repeat(56);
        parse(&module(&long)).unwrap_or_else(|e| panic!("{e}"));
        refused(&module(&"m".repeat(57)), "module: unit");
        // 1. Folders root runs every file of (logrotate.d, bash_completion.d, conf.d): no dot in
        // the stem; the program named as its unit; strictly below /etc/<stem>/.
        for stem in ["logrotate.d", "bash_completion.d", "a.b"] {
            refused(&module(stem), "module: unit");
        }
        refused(&m.replace("program = \"/usr/local/bin/mon\"", "program = \"/usr/local/bin/other\""), "module: program");
        refused(&m.replace("modules_dir = \"/etc/mon/modules.d\"", "modules_dir = \"/etc/mon\""), "module: modules_dir");
        // 2. The module file and the config never overlap.
        refused(&m.replace("config = \"/etc/mon/mon.toml\"", "config = \"/etc/mon/modules.d/x.toml\""), "module: config");
        refused(&m.replace("config = \"/etc/mon/mon.toml\"", "config = \"/etc/mon/modules.d/sub/c.toml\""), "module: config");
        // 5. env_only is written out, even empty.
        refused(&m.replace("env_only = []\n", ""), "missing field `env_only`");
        // 3. An ordinary env listing the module env's unit must be its program_env.
        let other = "[env.host-mon]\napp = \"mon\"\napp_dir = \"/services/mon\"\napp_user = \"monsvc\"\ngated = false\nunits = [\"mon.service\"]\n";
        refused(&format!("{other}{m}"), "module env \"cmod\" must name it as program_env");
        // 6. The journal reader: never Greenshank's own account, and its unit never a module env's.
        let reader = |r: &str| {
            format!(
                "[env.logs-collector]\napp = \"logship\"\napp_dir = \"/services/logs-collector\"\ngated = true\npasskeys = [\"{key}\"]\norigin = \"https://greenshank.example.com\"\napp_user = \"{r}\"\njournal_reader = \"{r}\"\nunits = [\"{r}.service\"]\n"
            )
        };
        parse(&reader("logship")).unwrap_or_else(|e| panic!("{e}"));
        for own in crate::privileged::OWN_ACCOUNTS {
            refused(&reader(own), "journal_reader");
        }
        refused(&format!("{}{}", reader("logship"), module("logship")), "journal reader's unit");
    }

    /// Round 1's point 4: a module env's unit is exempt from another env's file_prefix only
    /// when that env is its program_env.
    #[test]
    fn a_module_units_prefix_exemption_is_only_for_its_program_env() {
        let key = crate::passkey::testkit::pinned(&crate::passkey::testkit::key(7));
        let module = format!(
            "[env.cmod]\napp = \"cmod\"\napp_dir = \"/services/cmod\"\nunits = [\"mon.service\"]\ngated = true\npasskeys = [\"{key}\"]\norigin = \"https://greenshank.example.com\"\n[env.cmod.module]\nservice = \"auth\"\nmodules_dir = \"/etc/mon/modules.d\"\nprogram = \"/usr/local/bin/mon\"\nunit = \"mon.service\"\nrelease_dir = \"mon\"\nconfig = \"/etc/mon/mon.toml\"\nhealth = \"http://127.0.0.1:8787/healthz\"\npass_metric = \"mon_last_pass_timestamp_seconds\"\nenv_only = []\n"
        );
        // Env auth has file_prefix mon- but deploys mon-web.service, not mon.service.
        let base = kinds("", "")
            .replace("secret_paths = [\"/etc/signin/\"]\n", "")
            .replace("signin", "mon")
            .replace("tmpfiles_dirs = [\"/etc/mon\"]", "tmpfiles_dirs = [\"/var/lib/mon\"]");
        let base = base.replace("units = [\"mon.service\"]", "units = [\"mon-web.service\"]");
        Settings::parse(&base).unwrap_or_else(|e| panic!("the base must parse: {e}"));
        let e = Settings::parse(&format!("{base}{module}")).map(|_| ()).unwrap_err().0;
        assert!(e.contains("file_prefix"), "{e}");
    }

    /// With program_env, the program's own env deploys the unit and the program is its
    /// `<app_dir>/current/bin/<name>`; no other env may list the unit.
    #[test]
    fn a_module_env_names_its_programs_env() {
        let key = crate::passkey::testkit::pinned(&crate::passkey::testkit::key(7));
        let module = format!(
            "[env.cmod]\napp = \"cmod\"\napp_dir = \"/services/cmod\"\ngated = true\npasskeys = [\"{key}\"]\norigin = \"https://greenshank.example.com\"\nunits = [\"mon.service\"]\n[env.cmod.module]\nservice = \"x\"\nmodules_dir = \"/etc/mon/modules.d\"\nprogram = \"/services/mon/current/bin/mon\"\nprogram_env = \"host-mon\"\nunit = \"mon.service\"\nrelease_dir = \"mon\"\nconfig = \"/etc/mon/mon.toml\"\nhealth = \"http://127.0.0.1:8787/healthz\"\npass_metric = \"mon_last_pass_timestamp_seconds\"\nenv_only = []\n"
        );
        let prog = "[env.host-mon]\napp = \"mon\"\napp_dir = \"/services/mon\"\napp_user = \"monsvc\"\ngated = false\nunits = [\"mon.service\"]\n";
        let parse = |m: &str, p: &str| Settings::parse(&format!("host = \"web1\"\n{p}{m}")).map(|_| ());
        parse(&module, prog).unwrap_or_else(|e| panic!("{e}"));
        // The program is named as its unit.
        assert!(parse(&module.replace("current/bin/mon\"", "current/bin/mon-2\""), prog).unwrap_err().0.contains("program must be named mon"));
        for bad in ["/services/mon/current/bin/sub/mon", "/services/mon/current/mon", "/services/mon/releases/v1/bin/mon", "/usr/local/bin/mon", "/services/other/current/bin/mon"]
        {
            let e = parse(&module.replace("/services/mon/current/bin/mon", bad), prog).unwrap_err().0;
            assert_eq!(e, "envs.toml: env \"cmod\": module: with program_env, program must be /services/mon/current/bin/<name>", "{bad}");
        }
        let e = parse(&module, &prog.replace("units = [\"mon.service\"]", "units = [\"other.service\"]")).unwrap_err().0;
        assert_eq!(e, "envs.toml: env \"cmod\": module: program_env \"host-mon\" must be the env that deploys mon.service");
        // A third env listing mon.service, while the module env names host-mon.
        let third = "[env.mon-two]\napp = \"montwo\"\napp_dir = \"/services/montwo\"\napp_user = \"montwo\"\ngated = false\nunits = [\"mon.service\"]\n";
        let e = parse(&module, &format!("{prog}{third}")).unwrap_err().0;
        assert!(e.contains("env \"mon-two\" lists mon.service, so module env \"cmod\" must name it as program_env"), "{e}");
    }

    #[test]
    fn durations() {
        assert_eq!(duration_secs("90s"), Some(90));
        assert_eq!(duration_secs("20m"), Some(1200));
        assert_eq!(duration_secs("3h"), Some(10800));
        for bad in ["", "s", "0s", "4h", "181m", "-5m", "+5m", "5 m", "5d", "1.5h"] {
            assert_eq!(duration_secs(bad), None, "{bad:?}");
        }
    }

    /// A credentials folder is a plain folder two deep at least, outside every env's app
    /// folder, state and secrets, and nothing Greenshank never writes.
    #[test]
    fn credentials_folders_stay_out_of_apps_state_and_secrets() {
        let env = |creds: &str| {
            format!(
                "host = \"h\"\n[env.c]\napp = \"mon\"\napp_dir = \"/services/mon\"\napp_user = \"mon\"\ngated = false\ncredentials = [{creds}]\n[env.o]\napp = \"other\"\napp_dir = \"/services/other\"\napp_user = \"other\"\ngated = false\nsecret_paths = [\"/etc/other/\"]\n"
            )
        };
        assert!(Settings::parse(&env("\"/etc/mon/secrets/\"")).is_ok(), "{:?}", Settings::parse(&env("\"/etc/mon/secrets/\"")).err());
        for bad in [
            "\"/etc/\"",
            "\"/etc\"",
            "\"etc/mon/\"",
            "\"/etc/mon/../shadow/\"",
            "\"/services/mon/secrets/\"",
            "\"/services/other/\"",
            "\"/etc/other/x/\"",
            "\"/services/\"",
            "\"/var/lib/\"",
            "\"/var/lib/systemd/\"",
            "\"/etc/credstore/\"",
            "\"/etc/ssl/private/\"",
            "\"/home/agent/\"",
        ] {
            assert!(Settings::parse(&env(bad)).is_err(), "credentials = [{bad}] passed");
        }
        // Its own secrets folder may be its credentials folder.
        let own = env("\"/etc/mon/secrets/\"").replace("credentials = [", "secret_paths = [\"/etc/mon/secrets/\"]\ncredentials = [");
        assert!(Settings::parse(&own).is_ok(), "{:?}", Settings::parse(&own).err());
        // Another env may not name a folder holding this one's credentials.
        let both = format!("{}credentials = [\"/etc/mon/\"]\n", env("\"/etc/mon/secrets/\""));
        assert!(Settings::parse(&both).is_err(), "an enclosing credentials folder passed");
    }
}
