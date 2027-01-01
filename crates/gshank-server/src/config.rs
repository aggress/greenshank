//! `/services/greenshank/server.toml`: where things live and who may do what. Root-owned
//! and written by the approver; agents can't give themselves a role.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::Deserialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// The approver: everything the CLI offers. (Gated approvals still need their passkey.)
    Owner,
    /// Agent sessions: checks, builds, and deploy requests that wait for approval.
    Agent,
    /// meshd (mesh-table-approval.md §1): only the `/v1/mesh/*` routes, nothing else.
    Mesh,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub socket: PathBuf,
    pub db: PathBuf,
    /// Built artifacts, one file per fingerprint: `<artifacts>/<blake3 hex>.tar.zst`.
    pub artifacts: PathBuf,
    /// How the server reaches targets' receivers.
    pub ssh: Option<SshConfig>,
    /// Where release builds work; without it (and without `build_host`), builds are refused.
    pub build: Option<BuildConfig>,
    /// Release builds on another machine, over ssh: instead of `build`, never with it.
    pub build_host: Option<BuildHostConfig>,
    /// The node_exporter textfile for Greenshank's own metrics; none if absent.
    pub metrics: Option<PathBuf>,
    /// The agent sessions' Linux user, for the P1 facts in the metrics (default "agent").
    pub agent_user: Option<String>,
    /// The web UI's socket, behind nginx and the shared sign-in; none if absent.
    pub web: Option<WebConfig>,
    /// Linux user name → role (and, for a project's own user, its projects). Anyone not
    /// listed is refused.
    pub users: BTreeMap<String, User>,
    /// The identity mesh's peer-table approvals; required by a `mesh` user.
    pub mesh: Option<MeshConfig>,
    /// Root-step grants (docs/root-step-hosts.md §3): account → project → hosts on which an
    /// account limited to projects may ask for that project's root steps. Keyed by project, so
    /// a grant can't spill onto the account's other projects. Unscoped agents need none.
    #[serde(default)]
    pub root_steps: BTreeMap<String, BTreeMap<String, Vec<String>>>,
    /// `[build_reads]`: the one account that may save other projects' RELEASE builds,
    /// and the projects whose owners let it, each named on its own. None, or no projects: nobody.
    /// Taking a project out of the list revokes it at the next start.
    #[serde(default)]
    pub build_reads: Option<BuildReads>,
}

/// `[build_reads]`: `reader` (one agent account; Greenshank's own, for its rehearsal rigs) and
/// `projects` (empty by default: no project's builds are read).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildReads {
    pub reader: String,
    #[serde(default)]
    pub projects: Vec<String>,
}

/// `[mesh]` (mesh-table-approval.md §2): the same keys, origin and range every mesh host pins.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshConfig {
    /// The passkeys allowed to approve a table: `es256:<key>` or `es256:<key>;until=<n>;at=<h>`.
    pub keys: Vec<String>,
    /// The server's web origin, which each approval's clientDataJSON must carry.
    pub origin: String,
    /// The mesh's address range, `<net>/<prefix>`, which the table parser checks.
    pub network: String,
    /// The latest approved seq, written on every raise, outside the backup set (§6): a server
    /// that starts with this file missing or disagreeing with its database holds mesh requests.
    pub seq_file: PathBuf,
}

/// One `[users]` entry: `"owner"`, `"agent"`, or `{ role = "agent", projects = ["mon"] }`,
/// an agent that may build and deploy only those projects and do nothing else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    pub role: Role,
    /// `None`: every project. `Some`: only these, and only builds and deploys (api.rs).
    pub projects: Option<BTreeSet<String>>,
}

impl From<Role> for User {
    fn from(role: Role) -> User {
        User { role, projects: None }
    }
}

impl<'de> Deserialize<'de> for User {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<User, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Scoped {
            role: Role,
            projects: BTreeSet<String>,
        }
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = User;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a role (\"owner\", \"agent\" or \"mesh\") or { role = \"agent\", projects = [...] }")
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> std::result::Result<User, E> {
                use serde::de::IntoDeserializer;
                Role::deserialize(v.into_deserializer()).map(User::from)
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(self, m: A) -> std::result::Result<User, A::Error> {
                let t = Scoped::deserialize(serde::de::value::MapAccessDeserializer::new(m))?;
                Ok(User { role: t.role, projects: Some(t.projects) })
            }
        }
        d.deserialize_any(V)
    }
}

/// The web UI (design §4.8).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebConfig {
    /// `/run/gshank/web.sock` (G2): mode 0660, group `socket_group`.
    pub socket: PathBuf,
    /// The group holding only nginx's worker user (G2), e.g. `gshank-web`.
    pub socket_group: Option<String>,
    /// Exactly `https://greenshank.example.com`: passkeys and the same-origin check use it.
    pub origin: String,
    /// The one sign-in user (Authelia's `Remote-User`) allowed in (G3).
    pub approver: String,
    /// A list of apps for a theme kit's switcher, served at `/theme/apps.js`, read on each
    /// request. Linked only beside a theme kit; unset, no list and no switcher.
    #[serde(default)]
    pub house_apps: Option<PathBuf>,
    /// A theme kit, read once at start: an absolute folder holding `kit.css`, `kit-theme.js`,
    /// `kit.js`, `fonts/` and `birds/` (with `greenshank.svg`), served under `/theme/`. Unset,
    /// the built-in plain look (docs/open-source-untie.md, "The theme kit at runtime").
    #[serde(default)]
    pub theme_dir: Option<PathBuf>,
    /// A shared kit's folder, such as `/srv/ui-kit-v3`: its
    /// `current/kit/` is served under `/theme/` in place of `theme_dir`'s, and followed on each
    /// request, so a new kit needs no restart. A set that fails its sums is not used; the kit
    /// before it stays, else `theme_dir`'s. Unset, `theme_dir` alone.
    #[serde(default)]
    pub house_kit: Option<PathBuf>,
    /// The shared kit's own file names, as its `SHA256SUMS` lists them: its stylesheet, its
    /// before-paint theme script and its shell script, served as `/theme/kit.css`,
    /// `/theme/kit-theme.js` and `/theme/kit.js`. Only `house_kit` uses them: `theme_dir` is
    /// filled under the served names. Unset, the served names.
    #[serde(default)]
    pub theme_names: ThemeNames,
    /// Projects whose release replaces a tool every agent session runs (a notes CLI, say,
    /// or gshank itself): their approval pages carry that flag. Unset, none do.
    #[serde(default)]
    pub every_session_projects: Vec<String>,
}

/// `[web] theme_names = { css = "…", before_paint = "…", js = "…" }`; a key left out keeps
/// its default.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ThemeNames {
    pub css: String,
    pub before_paint: String,
    pub js: String,
}

impl Default for ThemeNames {
    fn default() -> Self {
        ThemeNames { css: "kit.css".into(), before_paint: "kit-theme.js".into(), js: "kit.js".into() }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildConfig {
    pub mirrors: PathBuf,
    /// One folder per operation, `<builds>/<tag>` (docs/build-disk.md §3): the only part of
    /// /services/greenshank a job sees.
    pub builds: PathBuf,
    /// Finished steps, `<steps>/<tag>/<step>`: the server's alone.
    pub steps: PathBuf,
    pub cargo_home: PathBuf,
    /// Root-owned folder holding the real `cargo` and `rustc` (e.g.
    /// `/opt/rust/rustup/toolchains/1.98.1-x86_64-unknown-linux-gnu/bin`), never rustup's
    /// stand-ins: [`check_toolchain`].
    pub toolchain: PathBuf,
    /// Root-owned folder the units' `ExecStopPost=+` writes each job's result to.
    pub results: PathBuf,
    /// Look for new release tags this often (minutes); off when absent.
    #[serde(default)]
    pub poll_minutes: Option<u64>,
    /// `cargo deny` on every release build: the root-owned `cargo-deny` program and
    /// the owner's policy (root-owned; the repo's own deny.toml is never used). Both or neither.
    #[serde(default)]
    pub cargo_deny: Option<PathBuf>,
    #[serde(default)]
    pub deny_config: Option<PathBuf>,
    /// The root-owned `cargo-nextest` program: a project's `test = "nextest"` check step
    /// with args runs through it, offline, in the release build. Absent, such a step is
    /// recorded `not run`.
    #[serde(default)]
    pub cargo_nextest: Option<PathBuf>,
    /// The hosts a release may fetch third-party files from (deploy-model §2). Empty
    /// means fetching is off: a release that asks to fetch fails with a clear message.
    #[serde(default)]
    pub fetch_hosts: Vec<String>,
    /// The largest fetched file, in MiB (default 200).
    #[serde(default = "default_fetch_max_mb")]
    pub fetch_max_mb: u64,
    /// Name of an upstream signing key → the absolute path of the GPG public keyring
    /// (`.gpg`, binary) holding it, root-owned. A `[[release.fetch]]` entry's
    /// `signed_by` must name a key here; a key never comes from the repo.
    #[serde(default)]
    pub fetch_keys: BTreeMap<String, PathBuf>,
    /// The folder (gshank-fetch's, 0700) holding one read-only GitHub deploy key per private
    /// repo, named after its project (`<repo_keys>/<project>`), and the pinned host keys in
    /// `<repo_keys>/known_hosts`. Used only for repos fetched over ssh; the build user
    /// can't see it.
    #[serde(default)]
    pub repo_keys: Option<PathBuf>,
    /// The `cargo-zigbuild` program, for aarch64 releases. Both with `zig`, or neither.
    #[serde(default)]
    pub zigbuild: Option<PathBuf>,
    /// The `zig` program, for aarch64 releases. Both with `zigbuild`, or neither.
    #[serde(default)]
    pub zig: Option<PathBuf>,
    /// The `cargo-xwin` program, for Windows releases (docs/windows-builds.md). Both
    /// with `xwin_cache`, or neither.
    #[serde(default)]
    pub xwin: Option<PathBuf>,
    /// Microsoft's libraries for cargo-xwin, a complete root-owned copy: the build's
    /// `XWIN_CACHE_DIR`, so nothing is downloaded.
    #[serde(default)]
    pub xwin_cache: Option<PathBuf>,
    /// The `zig` program put on a Windows build's PATH (app4's needs 0.17), if any.
    #[serde(default)]
    pub win_zig: Option<PathBuf>,
    /// `"unit"` runs a release build's compile and test steps in
    /// `gshank-build-heavy@`, which waits for a 20G memory lease before it starts; `"off"`,
    /// the default, runs every step in `gshank-build@` as before. An older server refuses
    /// this key, so remove the line before rolling back.
    #[serde(default)]
    pub memory_lease: MemoryLease,
}

/// `[build] memory_lease`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MemoryLease {
    #[default]
    Off,
    Unit,
}

/// The lease setting of a server's config: off without a `[build]` section.
pub fn memory_lease(c: &Config) -> MemoryLease {
    c.build.as_ref().map(|b| b.memory_lease).unwrap_or_default()
}

/// The machine that builds releases for this server. The key logs in as `user`, whose key line forces `gshank build-bridge`; the host
/// key is pinned in `known_hosts` under `alias`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildHostConfig {
    /// An IPv4 address or DNS name, e.g. `192.0.2.17`.
    pub address: String,
    /// The name its host key is pinned under, e.g. `build1`.
    pub alias: String,
    pub user: String,
    pub key: PathBuf,
    pub known_hosts: PathBuf,
    /// Its sshd's port; 22 when absent (the build host's mesh sshd listens on its own port).
    #[serde(default)]
    pub port: Option<u16>,
    /// Look for new release tags this often (minutes); off when absent.
    #[serde(default)]
    pub poll_minutes: Option<u64>,
    /// The public half of the build host's build-line key, as its installer prints it
    /// (`ed25519:<base64url>`; docs/cedar-signer-receiver.md §1b). Set, each build asks for
    /// root's signed line with each env's last-deployed commit, and the server keeps the line
    /// with the build, checked against this key. Absent, builds ask for none (a build host
    /// older than the line refuses the ask). An older server refuses this key, so remove the
    /// line before rolling back.
    #[serde(default)]
    pub line_key: Option<String>,
}

impl BuildHostConfig {
    /// `line_key` as the raw 32-byte public key.
    pub fn line_key(&self) -> Result<Option<Vec<u8>>> {
        use base64::Engine;
        let Some(k) = &self.line_key else { return Ok(None) };
        let raw = k
            .strip_prefix("ed25519:")
            .and_then(|b| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(b).ok())
            .filter(|r| r.len() == 32)
            .ok_or_else(|| anyhow::anyhow!("server.toml: [build_host] line_key must be ed25519:<base64url of 32 bytes>, as the build host's installer prints it"))?;
        Ok(Some(raw))
    }
}

fn default_fetch_max_mb() -> u64 {
    200
}

/// A fetch host: the same plain-DNS-name rule as `gshank_core::config::dns_name_ok` —
/// not an IP in any spelling, not local.
pub fn fetch_host_ok(h: &str) -> bool {
    gshank_core::config::dns_name_ok(h).is_ok()
}

/// `cargo deny` needs both settings, each an absolute path to an existing file. A missing
/// policy would make cargo deny quietly use its own looser defaults, and a relative one would
/// be found inside the repo being checked.
/// `cargo_nextest`, when set, must be the absolute path of an existing file too.
pub fn check_deny(b: &BuildConfig) -> anyhow::Result<()> {
    if let Some(p) = &b.cargo_nextest
        && (!p.is_absolute() || !p.is_file())
    {
        anyhow::bail!("[build] cargo_nextest must be the absolute path of an existing file: {}", p.display());
    }
    match (&b.cargo_deny, &b.deny_config) {
        (None, None) => Ok(()),
        (Some(prog), Some(policy)) => {
            for (what, p) in [("cargo_deny", prog), ("deny_config", policy)] {
                if !p.is_absolute() || !p.is_file() {
                    anyhow::bail!("[build] {what} must be the absolute path of an existing file: {}", p.display());
                }
            }
            Ok(())
        }
        _ => anyhow::bail!("[build] needs both cargo_deny and deny_config, or neither"),
    }
}

/// `toolchain` must hold the real `cargo`, not rustup's stand-in: the stand-in obeys a
/// `rust-toolchain.toml` in the folder it runs in or any above, so a repo (or a build that
/// left one in its `work/`) could make the fetch user, who has the network and the deploy keys,
/// run a program of its choosing.
pub fn check_toolchain(b: &BuildConfig) -> anyhow::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let stand_ins = || {
        anyhow::anyhow!(
            "[build] toolchain {} holds rustup's stand-in programs; point it at the toolchain itself, for example /opt/rust/rustup/toolchains/1.98.1-x86_64-unknown-linux-gnu/bin",
            b.toolchain.display()
        )
    };
    // A real toolchain has its libraries beside bin/; rustup's stand-ins' folder doesn't.
    if !b.toolchain.join("../lib/rustlib").is_dir() {
        return Err(stand_ins());
    }
    let rustup = std::fs::metadata(b.toolchain.join("rustup")).ok().map(|m| (m.dev(), m.ino()));
    for prog in ["cargo", "rustc"] {
        let p = b.toolchain.join(prog);
        let real = std::fs::canonicalize(&p).map_err(|e| anyhow::anyhow!("[build] toolchain: no {prog} at {}: {e}", p.display()))?;
        let m = std::fs::metadata(&real)?;
        // Linked to rustup by name, or as the same file (a hard link).
        if real.file_name().is_some_and(|n| n == "rustup") || rustup == Some((m.dev(), m.ino())) {
            return Err(stand_ins());
        }
    }
    // Microsoft's libraries for Windows releases: root's, and complete (cargo-xwin's
    // DONE marker), so no build can change them or make cargo-xwin download.
    // The Windows tools run in every Windows build: root's, in root's folders.
    for t in [&b.xwin, &b.win_zig].into_iter().flatten() {
        use std::os::unix::fs::MetadataExt;
        let parent = t.parent().ok_or_else(|| anyhow::anyhow!("[build] {} has no folder", t.display()))?;
        crate::build::check_root_folder(parent).map_err(|e| anyhow::anyhow!("[build] {}: {e:#}", t.display()))?;
        let m = std::fs::symlink_metadata(t).map_err(|e| anyhow::anyhow!("[build] {}: {e}", t.display()))?;
        if !m.is_file() || m.uid() != 0 || m.mode() & 0o022 != 0 {
            anyhow::bail!("[build] {} must be a file of root's, writable only by root", t.display());
        }
    }
    if let Some(c) = &b.xwin_cache {
        crate::build::check_root_folder(c).map_err(|e| anyhow::anyhow!("[build] xwin_cache: {e:#}"))?;
        if !c.join("xwin/DONE").is_file() {
            anyhow::bail!("[build] xwin_cache {} has no xwin/DONE: it isn't a complete copy", c.display());
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshConfig {
    /// The one key each target's receiver accepts (locked to a forced command there).
    pub key: PathBuf,
    /// Pinned host keys of the targets; nothing else is trusted.
    pub known_hosts: PathBuf,
    /// The receiver's user on each target.
    pub user: String,
    /// Where to reach a machine when its name alone won't do: name → "address" or
    /// "address:port". Host keys stay pinned by the machine's name.
    #[serde(default)]
    pub addresses: std::collections::BTreeMap<String, String>,
}

/// An `[ssh] addresses` value: "host" or "host:port" (a DNS name or IPv4 address, port
/// 1-65535), so a typo fails here rather than as an unreachable machine at deploy time.
/// IPv6 addresses aren't supported: deploy.rs splits the port off at the last colon.
fn address_ok(a: &str) -> bool {
    let host_ok = |h: &str| !h.is_empty() && h.bytes().all(|b: u8| b.is_ascii_alphanumeric() || b".-_".contains(&b));
    let port_ok = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u16>().is_ok_and(|n| n > 0);
    match a.split_once(':') {
        None => host_ok(a),
        Some((h, p)) => host_ok(h) && port_ok(p),
    }
}

impl Config {
    pub fn parse(text: &str) -> Result<Config> {
        let c: Config = toml::from_str(text).context("server.toml")?;
        if !c.socket.is_absolute() || !c.db.is_absolute() || !c.artifacts.is_absolute() {
            bail!("server.toml: socket, db and artifacts must be absolute paths");
        }
        for (name, u) in &c.users {
            let Some(ps) = &u.projects else { continue };
            if u.role != Role::Agent {
                bail!("server.toml: [users] {name}: only an agent can be limited to projects");
            }
            if ps.is_empty() {
                bail!("server.toml: [users] {name}: projects is empty; leave the user out instead");
            }
            for p in ps {
                // The same rule as a project's name (api.rs).
                if !crate::api::is_name(p, false) {
                    bail!("server.toml: [users] {name}: project {p:?} isn't a plain project name");
                }
            }
        }
        if !c.users.values().any(|u| u.role == Role::Owner) {
            bail!("server.toml: no user has the owner role");
        }
        for (name, grants) in &c.root_steps {
            let Some(ps) = c.users.get(name).filter(|u| u.role == Role::Agent).and_then(|u| u.projects.as_ref()) else {
                bail!("server.toml: [root_steps] {name}: only an agent limited to projects takes a grant (an owner or unscoped agent asks without one; a mesh user never)");
            };
            for (project, hosts) in grants {
                if !ps.contains(project) {
                    bail!("server.toml: [root_steps] {name}: {project} isn't one of its projects");
                }
                if hosts.is_empty() {
                    bail!("server.toml: [root_steps] {name}: {project} has no hosts; leave it out instead");
                }
                if let Some(h) = hosts.iter().find(|h| !crate::api::is_name(h, false)) {
                    bail!("server.toml: [root_steps] {name}: {project}: host {h:?} isn't a plain name");
                }
            }
        }
        // Builds the tag poller asks for count as a project's own releases: no account may
        // take its name.
        if c.users.contains_key("tag-poller") {
            bail!("server.toml: [users] can't name \"tag-poller\": it is the tag poller's own name");
        }
        if let Some(b) = &c.build_reads {
            if c.users.get(&b.reader).is_none_or(|u| u.role != Role::Agent) {
                bail!("server.toml: [build_reads] reader {:?} must be an agent account in [users] (never an owner or mesh)", b.reader);
            }
            // The shared `agent` account speaks for several projects: the grant is for Greenshank's
            // own account only.
            if b.reader == "agent" {
                bail!("server.toml: [build_reads] reader can't be the shared \"agent\" account: name Greenshank's own account");
            }
            // An account limited to projects can't reach a build of another at all (its routes are
            // scoped), so the grant would do nothing; say so instead of letting it look switched on.
            if c.users.get(&b.reader).is_some_and(|u| u.projects.is_some()) {
                bail!("server.toml: [build_reads] reader {:?} is limited to projects in [users]; the reader must be unscoped", b.reader);
            }
            if let Some(p) = b.projects.iter().find(|p| !crate::api::is_name(p, false)) {
                bail!("server.toml: [build_reads] project {p:?} isn't a plain project name");
            }
            if b.projects.iter().collect::<std::collections::BTreeSet<_>>().len() != b.projects.len() {
                bail!("server.toml: [build_reads] names a project twice");
            }
        }
        if c.users.values().any(|u| u.role == Role::Mesh) {
            let Some(m) = &c.mesh else { bail!("server.toml: a [users] entry has the mesh role, so [mesh] is required") };
            if c.web.as_ref().is_none_or(|w| w.origin != m.origin) {
                bail!("server.toml: [mesh] origin must equal [web] origin (approvals are made on the web page)");
            }
            if !m.seq_file.is_absolute() {
                bail!("server.toml: [mesh] seq_file must be an absolute path");
            }
            crate::mesh::MeshSettings::from_config(m).map_err(|e| anyhow::anyhow!("server.toml: {e}"))?;
        } else if c.mesh.is_some() {
            bail!("server.toml: [mesh] is set but no [users] entry has the mesh role");
        }
        if let Some(w) = &c.web {
            if !w.socket.is_absolute() {
                bail!("server.toml: [web] socket must be an absolute path");
            }
            if w.theme_dir.as_ref().is_some_and(|d| !d.is_absolute()) {
                bail!("server.toml: [web] theme_dir must be an absolute path");
            }
            if w.house_kit.as_ref().is_some_and(|d| !d.is_absolute()) {
                bail!("server.toml: [web] house_kit must be an absolute path");
            }
            let n = &w.theme_names;
            for (key, name) in [("css", &n.css), ("before_paint", &n.before_paint), ("js", &n.js)] {
                if !crate::web::house_path_ok(name) {
                    bail!(
                        "server.toml: [web] theme_names: {key} = {name:?} is not a path inside the kit's folder (A-Z a-z 0-9 . _ - /, relative, no part empty or starting with . or -)"
                    );
                }
            }
            if n.css == n.before_paint || n.css == n.js || n.before_paint == n.js {
                bail!("server.toml: [web] theme_names: css, before_paint and js must name three different files");
            }
            if w.approver.is_empty() || !c.users.get(&w.approver).is_some_and(|u| u.role == Role::Owner && u.projects.is_none()) {
                bail!("server.toml: [web] approver {:?} must name a [users] entry with the owner role", w.approver);
            }
        }
        if let Some(s) = &c.ssh {
            if !s.key.is_absolute() || !s.known_hosts.is_absolute() {
                bail!("server.toml: [ssh] key and known_hosts must be absolute paths");
            }
            for (name, addr) in &s.addresses {
                if name.is_empty() || !name.bytes().all(|b: u8| b.is_ascii_alphanumeric() || b"._-".contains(&b)) {
                    bail!("server.toml: [ssh] addresses: machine name {name:?} must be letters, digits, . _ -");
                }
                if !address_ok(addr) {
                    bail!("server.toml: [ssh] addresses: {name} = {addr:?} must be \"host\" or \"host:port\" (a name or IPv4 address; port 1-65535)");
                }
            }
        }
        if let Some(b) = &c.build {
            check_build(b).map_err(|e| anyhow::anyhow!("server.toml: {e}"))?;
        }
        if let Some(h) = &c.build_host {
            if c.build.is_some() {
                bail!("server.toml: [build] and [build_host] can't both be set: releases build in one place");
            }
            if !address_ok(&h.address) || h.address.contains(':') || h.address.starts_with('-') {
                bail!("server.toml: [build_host] address {:?} must be a name or IPv4 address", h.address);
            }
            if h.port == Some(0) {
                bail!("server.toml: [build_host] port must be 1-65535");
            }
            let plain = |x: &str| !x.is_empty() && x.len() <= 64 && x.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) && !x.starts_with('-');
            if !plain(&h.alias) || !plain(&h.user) {
                bail!("server.toml: [build_host] alias and user must be letters, digits, . _ - (not starting with -)");
            }
            // ssh splits `-o UserKnownHostsFile=…` on whitespace.
            let path_ok = |p: &Path| p.is_absolute() && p.to_str().is_some_and(|s| !s.chars().any(char::is_whitespace));
            if !path_ok(&h.key) || !path_ok(&h.known_hosts) {
                bail!("server.toml: [build_host] key and known_hosts must be absolute paths without spaces");
            }
            h.line_key()?;
        }
        Ok(c)
    }

    pub fn load(path: &Path) -> Result<Config> {
        Config::parse(&std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?)
    }
}

/// `[build]`'s own rules, shared by server.toml and the build host's build-host.toml.
pub fn check_build(b: &BuildConfig) -> Result<()> {
    let folders = [("mirrors", &b.mirrors), ("builds", &b.builds), ("steps", &b.steps), ("cargo_home", &b.cargo_home), ("toolchain", &b.toolchain), ("results", &b.results)];
    for (what, p) in folders {
        if !p.is_absolute() {
            bail!("[build] {what} must be an absolute path, not {:?}", p.display());
        }
    }
    for h in &b.fetch_hosts {
        if !fetch_host_ok(h) {
            bail!("[build] fetch host {h:?} is not a plain DNS name (no IPs, no localhost, no .local or .lan)");
        }
    }
    if b.fetch_max_mb == 0 {
        bail!("[build] fetch_max_mb must be at least 1");
    }
    for (name, path) in &b.fetch_keys {
        if name.is_empty() || name.len() > 64 || !name.bytes().all(|b: u8| b.is_ascii_alphanumeric() || b"._-".contains(&b)) {
            bail!("[build] fetch key name {name:?} must be 1-64 of letters, digits, . _ -");
        }
        if !path.is_absolute() {
            bail!("[build] fetch key {name} = {:?} must be the absolute path of a root-owned GPG keyring file", path.display());
        }
    }
    if let Some(k) = &b.repo_keys {
        // It goes into git's ssh command line, so plain path characters only.
        let plain = k.to_str().is_some_and(|s| s.bytes().all(|c| c.is_ascii_alphanumeric() || b"/._-".contains(&c)));
        if !k.is_absolute() || !plain {
            bail!("[build] repo_keys must be an absolute path of letters, digits, / . _ -, not {:?}", k.display());
        }
    }
    match (&b.zigbuild, &b.zig) {
        (Some(_), None) | (None, Some(_)) => bail!("[build] needs both zigbuild and zig, or neither"),
        (Some(zb), Some(z)) => {
            if !zb.is_absolute() || !z.is_absolute() {
                bail!("[build] zigbuild and zig must be absolute paths");
            }
        }
        (None, None) => {}
    }
    match (&b.xwin, &b.xwin_cache) {
        (Some(_), None) | (None, Some(_)) => bail!("[build] needs both xwin and xwin_cache, or neither"),
        (Some(x), Some(c)) if !x.is_absolute() || !c.is_absolute() => bail!("[build] xwin and xwin_cache must be absolute paths"),
        _ => {}
    }
    if b.win_zig.as_ref().is_some_and(|z| !z.is_absolute()) {
        bail!("[build] win_zig must be an absolute path");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build(prog: Option<&str>, policy: Option<&str>) -> BuildConfig {
        BuildConfig {
            mirrors: "/m".into(),
            builds: "/b".into(),
            steps: "/s".into(),
            cargo_home: "/c".into(),
            toolchain: "/t".into(),

            results: "/r".into(),
            poll_minutes: None,
            cargo_deny: prog.map(PathBuf::from),
            deny_config: policy.map(PathBuf::from),
            cargo_nextest: None,
            fetch_hosts: vec!["github.com".into()],
            fetch_max_mb: 200,
            fetch_keys: BTreeMap::new(),
            repo_keys: None,
            zigbuild: None,
            zig: None,
            xwin: None,
            xwin_cache: None,
            win_zig: None,
            memory_lease: MemoryLease::Off,
        }
    }

    #[test]
    fn fetch_hosts_are_plain_dns_names() {
        for good in ["github.com", "objects.githubusercontent.com", "Release-Assets.Example.Dev"] {
            assert!(fetch_host_ok(good), "{good}");
        }
        for bad in ["", "github", "-github.com", "github.com.", "github..com", "1.2.3.4", "2001:db8::1", "localhost", "sub.localhost", "x.local", "x.lan"] {
            assert!(!fetch_host_ok(bad), "{bad:?}");
        }
        assert!(!fetch_host_ok(&"a".repeat(254)), "too long");
    }

    #[test]
    fn a_build_line_key_is_an_ed25519_public_key() {
        let base = "socket = \"/s.sock\"\ndb = \"/s.db\"\nartifacts = \"/a\"\nusers = { alice = \"owner\" }\n";
        let h = "[build_host]\naddress = \"10.0.0.17\"\nalias = \"build1\"\nuser = \"gshank-bh\"\nkey = \"/k\"\nknown_hosts = \"/kh\"\n";
        let c = Config::parse(&format!("{base}{h}")).unwrap();
        assert_eq!(c.build_host.unwrap().line_key().unwrap(), None);
        let good = format!("ed25519:{}", base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, [7u8; 32]));
        let c = Config::parse(&format!("{base}{h}line_key = \"{good}\"\n")).unwrap();
        assert_eq!(c.build_host.unwrap().line_key().unwrap(), Some(vec![7u8; 32]));
        let short = format!("ed25519:{}", base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, [7u8; 31]));
        let padded = format!("{good}=");
        for bad in [short.as_str(), padded.as_str(), &good[8..], "ed25519:", "ssh-ed25519 AAAA"] {
            assert!(Config::parse(&format!("{base}{h}line_key = \"{bad}\"\n")).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_build_host_port_reaches_ssh() {
        let base = "socket = \"/s.sock\"\ndb = \"/s.db\"\nartifacts = \"/a\"\nusers = { alice = \"owner\" }\n";
        let h = "[build_host]\naddress = \"10.0.0.17\"\nalias = \"build1\"\nuser = \"gshank-bh\"\nkey = \"/k\"\nknown_hosts = \"/kh\"\n";
        let c = Config::parse(&format!("{base}{h}")).unwrap();
        let args = |c: &Config| -> String {
            let cmd = crate::buildhost::SshConnect(c.build_host.clone().unwrap()).command();
            cmd.get_args().map(|a| a.to_string_lossy().into_owned()).collect::<Vec<_>>().join(" ")
        };
        assert!(!args(&c).contains(" -p "), "no port: ssh's default");
        let c = Config::parse(&format!("{base}{h}port = 879\n")).unwrap();
        assert!(args(&c).contains("-p 879 -T -- gshank-bh@10.0.0.17 build-bridge"), "{}", args(&c));
        for bad in ["port = 0\n", "port = 70000\n", "port = \"879\"\n"] {
            assert!(Config::parse(&format!("{base}{h}{bad}")).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_config_with_bad_fetch_hosts_is_refused() {
        let base = "socket = \"/s.sock\"\ndb = \"/s.db\"\nartifacts = \"/a\"\nusers = { alice = \"owner\" }\n";
        let b = "[build]\nmirrors = \"/m\"\nbuilds = \"/b\"\nsteps = \"/s\"\ncargo_home = \"/c\"\ntoolchain = \"/t\"\nresults = \"/r\"\n";
        assert!(Config::parse(&format!("{base}{b}fetch_hosts = [\"github.com\", \"objects.githubusercontent.com\"]\n")).is_ok());
        let e = Config::parse(&format!("{base}{b}fetch_hosts = [\"1.2.3.4\"]\n")).unwrap_err().to_string();
        assert!(e.contains("fetch host"), "{e}");
        let e = Config::parse(&format!("{base}{b}fetch_hosts = [\"localhost\"]\n")).unwrap_err().to_string();
        assert!(e.contains("fetch host"), "{e}");
        let e = Config::parse(&format!("{base}{b}fetch_max_mb = 0\n")).unwrap_err().to_string();
        assert!(e.contains("fetch_max_mb"), "{e}");
        // Defaults: no fetch keys means fetching off, 200 MiB cap.
        let c = Config::parse(&format!("{base}{b}")).unwrap();
        assert!(c.build.as_ref().unwrap().fetch_hosts.is_empty());
        assert_eq!(c.build.as_ref().unwrap().fetch_max_mb, 200);
    }

    #[test]
    fn the_toolchain_must_be_the_real_one_not_rustups_stand_ins() {
        let base = "socket = \"/s.sock\"\ndb = \"/s.db\"\nartifacts = \"/a\"\nusers = { alice = \"owner\" }\n";
        let t = tempfile::tempdir().unwrap();
        let (real, proxies, hard) = (t.path().join("toolchain/bin"), t.path().join("cargo/bin"), t.path().join("hard/bin"));
        for d in [&real, &proxies, &hard] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::create_dir_all(t.path().join("toolchain/lib/rustlib")).unwrap();
        std::fs::create_dir_all(t.path().join("hard/lib/rustlib")).unwrap();
        std::fs::write(real.join("cargo"), "").unwrap();
        std::fs::write(real.join("rustc"), "").unwrap();
        std::fs::write(proxies.join("rustup"), "").unwrap();
        std::os::unix::fs::symlink("rustup", proxies.join("cargo")).unwrap();
        // Older rustup made hard links: same file, another name, and even a lib/rustlib beside it.
        std::fs::write(hard.join("rustup"), "").unwrap();
        std::fs::hard_link(hard.join("rustup"), hard.join("cargo")).unwrap();
        std::fs::hard_link(hard.join("rustup"), hard.join("rustc")).unwrap();
        let cfg = |tc: &std::path::Path| {
            Config::parse(&format!("{base}[build]\nmirrors = \"/m\"\nbuilds = \"/b\"\nsteps = \"/s\"\ncargo_home = \"/c\"\ntoolchain = \"{}\"\nresults = \"/r\"\n", tc.display()))
                .unwrap()
                .build
                .unwrap()
        };
        assert!(check_toolchain(&cfg(&real)).is_ok());
        for stand_ins in [&proxies, &hard] {
            let e = check_toolchain(&cfg(stand_ins)).unwrap_err().to_string();
            assert!(e.contains("stand-in"), "{}: {e}", stand_ins.display());
        }
        assert!(check_toolchain(&cfg(&t.path().join("none"))).is_err());
    }

    #[test]
    fn repo_keys_must_be_a_plain_absolute_path() {
        let base = "socket = \"/s.sock\"\ndb = \"/s.db\"\nartifacts = \"/a\"\nusers = { alice = \"owner\" }\n";
        let b = "[build]\nmirrors = \"/m\"\nbuilds = \"/b\"\nsteps = \"/s\"\ncargo_home = \"/c\"\ntoolchain = \"/t\"\nresults = \"/r\"\n";
        let c = Config::parse(&format!("{base}{b}repo_keys = \"/services/greenshank/repo-keys\"\n")).unwrap();
        assert_eq!(c.build.unwrap().repo_keys.unwrap(), PathBuf::from("/services/greenshank/repo-keys"));
        // It goes into an ssh command line: no spaces, quotes, $ or relative paths.
        for bad in ["repo-keys", "/a b", "/a'b", "/a$b", "/a;b", "/a\\\"b"] {
            let e = Config::parse(&format!("{base}{b}repo_keys = \"{bad}\"\n")).map(|_| ()).unwrap_err().to_string();
            assert!(e.contains("repo_keys") || e.contains("TOML"), "{bad}: {e}");
        }
    }

    #[test]
    fn web_socket_must_be_absolute() {
        let base = "socket = \"/s.sock\"\ndb = \"/s.db\"\nartifacts = \"/a\"\nusers = { alice = \"owner\" }\n";
        let e = Config::parse(&format!("{base}[web]\nsocket = \"web.sock\"\norigin = \"https://greenshank.example.com\"\napprover = \"alice\"\n")).unwrap_err().to_string();
        assert!(e.contains("[web] socket"), "{e}");
        assert!(Config::parse(&format!("{base}[web]\nsocket = \"/run/gshank/web.sock\"\norigin = \"https://greenshank.example.com\"\napprover = \"alice\"\n")).is_ok());
        let e = Config::parse(&format!("{base}[web]\nsocket = \"/run/gshank/web.sock\"\norigin = \"https://greenshank.example.com\"\napprover = \"alice\"\ntheme_dir = \"kit\"\n"))
            .unwrap_err()
            .to_string();
        assert!(e.contains("theme_dir must be an absolute path"), "{e}");
        let e = Config::parse(&format!(
            "{base}[web]\nsocket = \"/run/gshank/web.sock\"\norigin = \"https://greenshank.example.com\"\napprover = \"alice\"\nhouse_kit = \"ui-kit-v3\"\n"
        ))
        .unwrap_err()
        .to_string();
        assert!(e.contains("house_kit must be an absolute path"), "{e}");
    }

    #[test]
    fn theme_names_default_to_the_served_names_and_a_bad_one_refuses_the_start() {
        let base = "socket = \"/s.sock\"\ndb = \"/s.db\"\nartifacts = \"/a\"\nusers = { alice = \"owner\" }\n[web]\nsocket = \"/run/gshank/web.sock\"\norigin = \"https://greenshank.example.com\"\napprover = \"alice\"\n";
        let names = |more: &str| Config::parse(&format!("{base}{more}")).map(|c| c.web.unwrap().theme_names);
        let d = names("").unwrap();
        assert_eq!((d.css.as_str(), d.before_paint.as_str(), d.js.as_str()), ("kit.css", "kit-theme.js", "kit.js"));
        let n = names("theme_names = { css = \"site.css\", before_paint = \"site-theme.js\", js = \"ui/site.js\" }\n").unwrap();
        assert_eq!((n.css.as_str(), n.before_paint.as_str(), n.js.as_str()), ("site.css", "site-theme.js", "ui/site.js"));
        // A key left out keeps its default.
        assert_eq!(names("theme_names = { css = \"site.css\" }\n").unwrap().js, "kit.js");
        for (bad, want) in [
            ("css = \"../site.css\"", "css = \"../site.css\" is not a path inside the kit's folder"),
            ("css = \"/etc/site.css\"", "is not a path inside"),
            ("before_paint = \".hidden.js\"", "before_paint = \".hidden.js\" is not a path inside"),
            ("js = \"a//b.js\"", "js = \"a//b.js\" is not a path inside"),
            ("js = \"\"", "is not a path inside"),
            ("js = \"a b.js\"", "is not a path inside"),
            ("js = \"kit.css\"", "three different files"),
            ("colour = \"x.css\"", "unknown field"),
        ] {
            let e = format!("{:#}", names(&format!("theme_names = {{ {bad} }}\n")).unwrap_err());
            assert!(e.contains(want), "{bad}: {e}");
        }
    }

    #[test]
    fn build_reads_name_one_agent_and_plain_projects() {
        let g = |more: &str| {
            format!(
                "socket = \"/s.sock\"\ndb = \"/s.db\"\nartifacts = \"/a\"\n[users]\nalice = \"owner\"\nbob = \"agent\"\nagent = \"agent\"\nagent-mon = {{ role = \"agent\", projects = [\"mon\"] }}\n{more}"
            )
        };
        assert!(Config::parse(&g("")).unwrap().build_reads.is_none(), "none by default");
        let c = Config::parse(&g("[build_reads]\nreader = \"bob\"\n")).unwrap();
        assert!(c.build_reads.unwrap().projects.is_empty(), "no project unless named");
        let c = Config::parse(&g("[build_reads]\nreader = \"bob\"\nprojects = [\"web\"]\n")).unwrap();
        assert_eq!(c.build_reads.unwrap().projects, ["web"]);
        for (t, want) in [
            ("reader = \"alice\"", "must be an agent"),
            ("reader = \"nobody\"", "must be an agent"),
            ("reader = \"alice\"\nprojects = [\"web\"]", "never an owner"),
            ("reader = \"bob\"\nprojects = [\"a b\"]", "isn't a plain project name"),
            ("reader = \"bob\"\nprojects = [\"web\", \"web\"]", "twice"),
            ("reader = \"bob\"\nreaders = [\"x\"]", "unknown field"),
            ("reader = \"agent\"\nprojects = [\"web\"]", "can't be the shared"),
            ("reader = \"agent-mon\"\nprojects = [\"web\"]", "must be unscoped"),
        ] {
            let e = Config::parse(&g(&format!("[build_reads]\n{t}\n"))).map(|_| ()).unwrap_err();
            assert!(format!("{e:#}").contains(want), "{t}: {e:#}");
        }
        // The tag poller's name counts as a project's own release: no account may take it.
        let e = Config::parse("socket = \"/s.sock\"\ndb = \"/s.db\"\nartifacts = \"/a\"\n[users]\nalice = \"owner\"\ntag-poller = \"agent\"\n").map(|_| ()).unwrap_err();
        assert!(format!("{e:#}").contains("can't name \"tag-poller\""), "{e:#}");
    }

    #[test]
    fn root_step_grants_are_per_account_and_project() {
        let g = |more: &str| {
            format!(
                "socket = \"/s.sock\"\ndb = \"/s.db\"\nartifacts = \"/a\"\n[users]\nalice = \"owner\"\nagent = \"agent\"\nagent-auth = {{ role = \"agent\", projects = [\"auth\", \"app3\"] }}\n{more}"
            )
        };
        let c = Config::parse(&g("[root_steps]\nagent-auth = { auth = [\"build1\", \"hub1\"] }\n")).unwrap();
        assert_eq!(c.root_steps["agent-auth"]["auth"], ["build1", "hub1"]);
        assert!(!c.root_steps["agent-auth"].contains_key("app3"), "the account's other project gets nothing");
        assert!(Config::parse(&g("")).unwrap().root_steps.is_empty());
        for (t, want) in [
            ("agent-auth = { app32 = [\"build1\"] }", "isn't one of its projects"),
            ("agent-auth = { auth = [] }", "has no hosts"),
            ("agent-auth = { auth = [\"Build1\"] }", "isn't a plain name"),
            ("agent-auth = { auth = [\"a b\"] }", "isn't a plain name"),
            ("alice = { auth = [\"build1\"] }", "only an agent limited to projects"),
            ("agent = { auth = [\"build1\"] }", "only an agent limited to projects"),
            ("nobody = { auth = [\"build1\"] }", "only an agent limited to projects"),
            ("agent-auth = { auth = \"build1\" }", "invalid type"),
        ] {
            let e = Config::parse(&g(&format!("[root_steps]\n{t}\n"))).map(|_| ()).unwrap_err();
            assert!(format!("{e:#}").contains(want), "{t}: {e:#}");
        }
    }

    #[test]
    fn a_user_can_be_limited_to_projects_r113() {
        let g = |u: &str| format!("socket = \"/s.sock\"\ndb = \"/s.db\"\nartifacts = \"/a\"\n[users]\nalice = \"owner\"\n{u}\n");
        let c = Config::parse(&g("agent-mon = { role = \"agent\", projects = [\"mon\"] }")).unwrap();
        assert_eq!(c.users["agent-mon"], User { role: Role::Agent, projects: Some(BTreeSet::from(["mon".to_string()])) });
        assert_eq!(c.users["alice"], Role::Owner.into());
        for (u, want) in [
            ("x = { role = \"owner\", projects = [\"mon\"] }", "only an agent"),
            ("x = { role = \"agent\", projects = [] }", "projects is empty"),
            ("x = { role = \"agent\", projects = [\"Mon\"] }", "plain project name"),
            ("x = { role = \"agent\", projects = [\"../x\"] }", "plain project name"),
            ("x = { role = \"agent\" }", "missing field `projects`"),
            ("x = { projects = [\"mon\"] }", "missing field `role`"),
            ("x = { role = \"agent\", projects = [\"mon\"], envs = [] }", "unknown field"),
            ("x = { role = \"agent\", projects = \"mon\" }", "invalid type"),
        ] {
            let e = format!("{:#}", Config::parse(&g(u)).unwrap_err());
            assert!(e.contains(want), "{u}: {e}");
        }
    }

    #[test]
    fn web_approver_must_name_an_owner() {
        let base = "socket = \"/s.sock\"\ndb = \"/s.db\"\nartifacts = \"/a\"\nusers = { alice = \"owner\", agent = \"agent\" }\n";
        let web = |a: &str| format!("[web]\nsocket = \"/run/gshank/web.sock\"\norigin = \"https://greenshank.example.com\"\napprover = \"{a}\"\n");
        assert!(Config::parse(&format!("{base}{}", web(""))).unwrap_err().to_string().contains("[web] approver"));
        assert!(Config::parse(&format!("{base}{}", web("nobody"))).unwrap_err().to_string().contains("[web] approver"));
        let e = Config::parse(&format!("{base}{}", web("agent"))).unwrap_err().to_string();
        assert!(e.contains("[web] approver"), "{e}");
        assert!(Config::parse(&format!("{base}{}", web("alice"))).is_ok());
    }

    #[test]
    fn wrong_types_and_unknown_keys_are_refused_table_driven() {
        let g = "socket = \"/s.sock\"\ndb = \"/s.db\"\nartifacts = \"/a\"\nusers = { alice = \"owner\" }\n";
        let b = "[build]\nmirrors = \"/m\"\nbuilds = \"/b\"\nsteps = \"/s\"\ncargo_home = \"/c\"\ntoolchain = \"/t\"\nresults = \"/r\"\n";
        let w = "[web]\nsocket = \"/run/gshank/web.sock\"\norigin = \"https://greenshank.example.com\"\napprover = \"alice\"\n";
        let s = "[ssh]\nkey = \"/k\"\nknown_hosts = \"/kh\"\nuser = \"root\"\n";
        let rows: Vec<(String, &str)> = vec![
            // Unknown keys, at every level.
            (format!("{g}bogus = 1\n"), "unknown field"),
            (format!("{g}{s}mystery = 1\n"), "unknown field"),
            (format!("{g}{w}mystery = 1\n"), "unknown field"),
            (format!("{g}{b}mystery = 1\n"), "unknown field"),
            // Top-level keys with the wrong type.
            (g.replace("socket = \"/s.sock\"", "socket = 5"), "invalid type"),
            (g.replace("db = \"/s.db\"", "db = 5"), "invalid type"),
            (g.replace("artifacts = \"/a\"", "artifacts = 5"), "invalid type"),
            (g.replace("users = { alice = \"owner\" }", "users = \"alice\""), "invalid type"),
            (g.replace("users = { alice = \"owner\" }", "users = { alice = 5 }"), "invalid type"),
            (g.replace("users = { alice = \"owner\" }", "users = { alice = \"boss\" }"), "variant"),
            (format!("{g}metrics = 5\n"), "invalid type"),
            (format!("{g}agent_user = 5\n"), "invalid type"),
            (format!("{g}ssh = 5\n"), "invalid type"),
            (format!("{g}web = 5\n"), "invalid type"),
            (format!("{g}build = 5\n"), "invalid type"),
            // [ssh] keys.
            (s.replace("key = \"/k\"", "key = 5"), "invalid type"),
            (s.replace("known_hosts = \"/kh\"", "known_hosts = 5"), "invalid type"),
            (s.replace("user = \"root\"", "user = 5"), "invalid type"),
            (format!("{s}addresses = \"x\"\n"), "invalid type"),
            (format!("{s}addresses = {{ build1 = 5 }}\n"), "invalid type"),
            // [web] keys.
            (w.replace("socket = \"/run/gshank/web.sock\"", "socket = 5"), "invalid type"),
            (w.replace("origin = \"https://greenshank.example.com\"", "origin = 5"), "invalid type"),
            (w.replace("approver = \"alice\"", "approver = 5"), "invalid type"),
            (format!("{w}socket_group = 5\n"), "invalid type"),
            // [build] keys.
            (b.replace("mirrors = \"/m\"", "mirrors = 5"), "invalid type"),
            (b.replace("toolchain = \"/t\"", "toolchain = 5"), "invalid type"),
            (format!("{b}poll_minutes = \"soon\"\n"), "invalid type"),
            (format!("{b}fetch_max_mb = \"big\"\n"), "invalid type"),
            (format!("{b}fetch_hosts = \"github.com\"\n"), "invalid type"),
            (format!("{b}fetch_hosts = [5]\n"), "invalid type"),
            (format!("{b}fetch_keys = \"x\"\n"), "invalid type"),
            (format!("{b}fetch_keys = {{ up = 5 }}\n"), "invalid type"),
            (format!("{b}repo_keys = 5\n"), "invalid type"),
            (format!("{b}zigbuild = 5\n"), "invalid type"),
            (format!("{b}zig = 5\n"), "invalid type"),
        ];
        for (doc, want) in rows {
            let e = Config::parse(&doc).unwrap_err();
            let e = format!("{e:#}", e = e);
            assert!(e.contains(want), "{doc}: {e}");
        }
    }

    #[test]
    fn the_memory_lease_is_off_unless_set_to_unit() {
        let g = "socket = \"/s.sock\"\ndb = \"/s.db\"\nartifacts = \"/a\"\nusers = { alice = \"owner\" }\n";
        let b = "[build]\nmirrors = \"/m\"\nbuilds = \"/b\"\nsteps = \"/s\"\ncargo_home = \"/c\"\ntoolchain = \"/t\"\nresults = \"/r\"\n";
        assert_eq!(memory_lease(&Config::parse(g).unwrap()), MemoryLease::Off, "no [build]: off");
        assert_eq!(memory_lease(&Config::parse(&format!("{g}{b}")).unwrap()), MemoryLease::Off, "absent: off");
        assert_eq!(memory_lease(&Config::parse(&format!("{g}{b}memory_lease = \"off\"\n")).unwrap()), MemoryLease::Off);
        assert_eq!(memory_lease(&Config::parse(&format!("{g}{b}memory_lease = \"unit\"\n")).unwrap()), MemoryLease::Unit);
        for bad in ["\"memlease\"", "\"Unit\"", "\"on\"", "true", "1"] {
            let e = format!("{:#}", Config::parse(&format!("{g}{b}memory_lease = {bad}\n")).unwrap_err());
            assert!(e.contains("memory_lease = "), "{bad}: {e}");
        }
        // The build host's file takes the same key in its [build].
        let host = format!("artifacts = \"/a\"\nprojects = {{}}\n{b}memory_lease = \"unit\"\n");
        assert_eq!(crate::buildhost::HostConfig::parse(&host).unwrap().build.memory_lease, MemoryLease::Unit);
        let host = format!("artifacts = \"/a\"\nprojects = {{}}\n{b}");
        assert_eq!(crate::buildhost::HostConfig::parse(&host).unwrap().build.memory_lease, MemoryLease::Off);
    }

    #[test]
    fn cargo_deny_needs_two_real_absolute_files() {
        assert!(check_deny(&build(None, None)).is_ok());
        assert!(check_deny(&build(Some("/bin/sh"), Some("/etc/hostname"))).is_ok());
        assert!(check_deny(&build(Some("/bin/sh"), None)).is_err(), "both or neither");
        assert!(check_deny(&build(Some("/bin/sh"), Some("/nonexistent/deny.toml"))).is_err(), "a missing policy");
        assert!(check_deny(&build(Some("/bin/sh"), Some("deny.toml"))).is_err(), "relative: would be the repo's");
        let mut b = build(None, None);
        b.cargo_nextest = Some("/bin/sh".into());
        assert!(check_deny(&b).is_ok());
        b.cargo_nextest = Some("cargo-nextest".into());
        assert!(check_deny(&b).is_err(), "cargo_nextest: relative");
        b.cargo_nextest = Some("/nonexistent/cargo-nextest".into());
        assert!(check_deny(&b).is_err(), "cargo_nextest: missing");
    }
}
