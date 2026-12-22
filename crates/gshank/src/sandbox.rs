//! The bwrap sandbox for a check's steps and its fetch (`docs/check-sandbox.md`).
//! This module only plans: what to mount, which flags, which environment. Opening the bind
//! sources as descriptors and spawning bwrap happen in the runner.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Where the run's own pieces are, outside the sandbox.
#[derive(Debug, Clone)]
pub struct RunPaths {
    /// The account's home: an empty tmpfs inside, and `$HOME` there.
    pub home: PathBuf,
    pub worktree: PathBuf,
    pub target: PathBuf,
    /// The run's own `tmp/`, mounted as `/tmp`.
    pub tmp: PathBuf,
    /// The run's own `vendor/`, mounted at [`VENDOR`].
    pub vendor: PathBuf,
    /// The run's own `cargo-home/` (only `config.toml`), mounted at [`CARGO_HOME`].
    pub cargo_home: PathBuf,
    /// gshank's crate cache (`<home>/.crates/`), seen only by the fetch.
    pub crates: PathBuf,
    pub nextest_toml: PathBuf,
    /// `$RUSTUP_HOME/toolchains/<name>`.
    pub toolchain: PathBuf,
    /// The real `cargo-nextest` binary.
    pub cargo_nextest: PathBuf,
    /// The run's own gitconfig for tests (name and email; written with `create_new` in the
    /// run dir), passed as `GIT_CONFIG_GLOBAL`.
    pub gitconfig: PathBuf,
    /// With a `deny` step: the real `cargo-deny`, bound as one file.
    pub cargo_deny: Option<PathBuf>,
    /// With a `deny` step: each `<crates>/advisory-dbs/advisory-db-*` folder, bound
    /// read-only under [`ADVISORY_DBS`] on a tmpfs (cargo-deny takes `db.lock` there).
    pub advisory_dbs: Vec<PathBuf>,
}

/// Inside paths that never change between runs, so cargo doesn't rebuild every crate.
pub const VENDOR: &str = "/run/gshank/vendor";
pub const CARGO_HOME: &str = "/run/gshank/cargo-home";
/// Where a step's cargo-deny finds the advisory databases (`$CARGO_HOME/advisory-dbs`).
pub const ADVISORY_DBS: &str = "/run/gshank/cargo-home/advisory-dbs";

/// One project's entry in `~/.config/gshank/sandbox.toml`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Policy {
    pub network: bool,
    /// Read-only extras: absolute, plain, root-owned, under `/opt` or `/usr/local/share`
    /// (or the named exceptions; see [`policy_for`]).
    pub read: Vec<PathBuf>,
    pub env: BTreeMap<String, String>,
    /// `false` for a project not yet supported (works like `--no-sandbox`).
    pub sandbox: bool,
}

/// One mount, in order: later ones sit on top of earlier ones.
#[derive(Debug, Clone, PartialEq)]
pub enum Mount {
    Ro { src: PathBuf, dst: PathBuf },
    Rw { src: PathBuf, dst: PathBuf },
    Tmpfs(PathBuf),
    Proc,
    Dev,
    Symlink { target: String, link: PathBuf },
}

/// What bwrap is told: flags, mounts in order, and the environment (`--setenv`, in order).
#[derive(Debug, Clone, PartialEq)]
pub struct Plan {
    pub flags: Vec<String>,
    pub mounts: Vec<Mount>,
    pub env: Vec<(String, String)>,
    pub chdir: PathBuf,
}

/// The step sandbox. `allow_env` is the runner's allowlisted environment, `toml_env` is
/// `gshank.toml`'s `env`; `commit` is the snapshot commit.
/// The policy's own `env` (agent-owned) goes after `gshank.toml`'s and before gshank's own.
pub fn step_plan(p: &RunPaths, pol: &Policy, allow_env: &[(String, String)], toml_env: &BTreeMap<String, String>, commit: &str) -> Plan {
    let mut mounts = system_mounts(&p.home);
    mounts.push(Mount::Rw { src: p.tmp.clone(), dst: "/tmp".into() });
    if pol.network {
        mounts.push(same_ro(STUB_RESOLV));
    }
    mounts.push(same_ro(&p.toolchain));
    mounts.push(same_ro(&p.cargo_nextest));
    mounts.push(Mount::Ro { src: p.cargo_home.clone(), dst: CARGO_HOME.into() });
    if let Some(deny) = &p.cargo_deny {
        mounts.push(Mount::Tmpfs(ADVISORY_DBS.into()));
        for db in &p.advisory_dbs {
            let name = db.file_name().map(PathBuf::from).unwrap_or_default();
            mounts.push(Mount::Ro { src: db.clone(), dst: Path::new(ADVISORY_DBS).join(name) });
        }
        mounts.push(same_ro(deny));
    }
    mounts.push(Mount::Ro { src: p.vendor.clone(), dst: VENDOR.into() });
    mounts.push(Mount::Rw { src: p.target.clone(), dst: p.target.clone() });
    mounts.push(Mount::Rw { src: p.worktree.clone(), dst: p.worktree.clone() });
    mounts.push(same_ro(&p.nextest_toml));
    mounts.push(same_ro(&p.gitconfig));
    mounts.extend(pol.read.iter().map(same_ro));

    let mut env: Vec<(String, String)> = allow_env.to_vec();
    env.extend(toml_env.iter().map(|(k, v)| (k.clone(), v.clone())));
    env.extend(pol.env.iter().map(|(k, v)| (k.clone(), v.clone())));
    let own = [
        ("HOME", p.home.display().to_string()),
        ("TMPDIR", "/tmp".to_string()),
        ("CARGO_HOME", CARGO_HOME.to_string()),
        ("CARGO_TARGET_DIR", p.target.display().to_string()),
        ("CARGO_NET_OFFLINE", "true".to_string()),
        ("GIT_CONFIG_GLOBAL", p.gitconfig.display().to_string()),
        ("GSHANK_COMMIT", commit.to_string()),
        ("GSHANK_RELEASE", "check".to_string()),
        ("GSHANK_SANDBOXED", "1".to_string()),
        ("PATH", path_for(&p.toolchain)),
    ];
    env.extend(own.into_iter().map(|(k, v)| (k.to_string(), v)));

    let mut flags = base_flags();
    if pol.network {
        flags.push("--share-net".into());
    }
    Plan { flags, mounts, env, chdir: p.worktree.clone() }
}

/// The fetch sandbox, and the `cargo vendor` argv it runs (design, "The fetch, in detail"):
/// network on; the worktree and toolchain read-only; only `.crates/` and the run's `vendor/`
/// writable; `--chdir /` with `--manifest-path`, so cargo never reads the repo's own config.
/// The caller tries the argv with `--offline` first.
pub fn fetch_plan(p: &RunPaths) -> (Plan, Vec<String>) {
    let mut mounts = system_mounts(&p.home);
    mounts.push(Mount::Tmpfs("/tmp".into()));
    mounts.push(same_ro(STUB_RESOLV));
    mounts.push(same_ro(&p.toolchain));
    mounts.push(same_ro(&p.worktree));
    mounts.push(Mount::Rw { src: p.crates.clone(), dst: p.crates.clone() });
    mounts.push(Mount::Rw { src: p.vendor.clone(), dst: VENDOR.into() });
    let env = vec![
        ("HOME".to_string(), p.home.display().to_string()),
        ("TMPDIR".to_string(), "/tmp".to_string()),
        ("CARGO_HOME".to_string(), p.crates.display().to_string()),
        ("PATH".to_string(), path_for(&p.toolchain)),
    ];
    let mut flags = base_flags();
    flags.push("--share-net".into());
    let argv = vec![
        p.toolchain.join("bin/cargo").display().to_string(),
        "vendor".into(),
        "--locked".into(),
        "--manifest-path".into(),
        p.worktree.join("Cargo.toml").display().to_string(),
        "--config".into(),
        format!("build.rustc={}", toml_str(&p.toolchain.join("bin/rustc").display().to_string())),
        "--config".into(),
        "build.rustc-wrapper=''".into(),
        "--config".into(),
        "build.rustc-workspace-wrapper=''".into(),
        "--config".into(),
        "net.git-fetch-with-cli=false".into(),
        VENDOR.into(),
    ];
    (Plan { flags, mounts, env, chdir: "/".into() }, argv)
}

/// The dependency-graph sandbox (design, "Wiring", step 4): `cargo metadata` over the vendored
/// sources, network off, `--chdir /`, the toolchain, worktree and `vendor/` (at [`VENDOR`])
/// read-only, and no `CARGO_HOME` bind, so cargo reads no config but gshank's overrides.
/// Its output is checked outside with `check_manifest_paths(…, Some(VENDOR))`.
pub fn metadata_plan(p: &RunPaths) -> (Plan, Vec<String>) {
    let mut mounts = system_mounts(&p.home);
    mounts.push(Mount::Tmpfs("/tmp".into()));
    mounts.push(same_ro(&p.toolchain));
    mounts.push(same_ro(&p.worktree));
    mounts.push(Mount::Ro { src: p.vendor.clone(), dst: VENDOR.into() });
    let env = vec![("HOME".to_string(), p.home.display().to_string()), ("TMPDIR".to_string(), "/tmp".to_string()), ("PATH".to_string(), path_for(&p.toolchain))];
    let mut argv = vec![
        p.toolchain.join("bin/cargo").display().to_string(),
        "metadata".into(),
        "--frozen".into(),
        "--offline".into(),
        "--format-version".into(),
        "1".into(),
        "--manifest-path".into(),
        p.worktree.join("Cargo.toml").display().to_string(),
    ];
    for c in [
        "source.crates-io.replace-with=\"vendored-sources\"".to_string(),
        format!("source.vendored-sources.directory={}", toml_str(VENDOR)),
        format!("build.rustc={}", toml_str(&p.toolchain.join("bin/rustc").display().to_string())),
        "build.rustc-wrapper=''".into(),
        "build.rustc-workspace-wrapper=''".into(),
    ] {
        argv.extend(["--config".to_string(), c]);
    }
    (Plan { flags: base_flags(), mounts, env, chdir: "/".into() }, argv)
}

/// The advisory-database fetch (design, "Wiring", step 4), as the server does it: gshank's own
/// stub manifest and `deny.toml` (in `stub`, both read-only), never the worktree, so the
/// repo's `deny.toml` is never read. Network on; only `advisory_dbs` is writable.
pub fn deny_fetch_plan(home: &Path, stub: &Path, cargo_deny: &Path, advisory_dbs: &Path) -> (Plan, Vec<String>) {
    let mut mounts = system_mounts(home);
    mounts.push(Mount::Tmpfs("/tmp".into()));
    mounts.push(same_ro(STUB_RESOLV));
    mounts.push(same_ro(cargo_deny));
    mounts.push(same_ro(stub));
    mounts.push(Mount::Rw { src: advisory_dbs.to_path_buf(), dst: advisory_dbs.to_path_buf() });
    let env = vec![("HOME".to_string(), home.display().to_string()), ("TMPDIR".to_string(), "/tmp".to_string()), ("PATH".to_string(), "/usr/bin:/bin".to_string())];
    let mut flags = base_flags();
    flags.push("--share-net".into());
    let argv = vec![
        cargo_deny.display().to_string(),
        "--manifest-path".into(),
        stub.join("Cargo.toml").display().to_string(),
        "--config".into(),
        stub.join("deny.toml").display().to_string(),
        "fetch".into(),
        "db".into(),
    ];
    (Plan { flags, mounts, env, chdir: "/".into() }, argv)
}

const STUB_RESOLV: &str = "/run/systemd/resolve/stub-resolv.conf";

/// Both sandboxes' flags; `--share-net` is added by the caller when the network is on.
fn base_flags() -> Vec<String> {
    // `--clearenv` first: bwrap would otherwise hand its own environment to the child (an
    // inherited RUSTC_WRAPPER beats the fetch's `--config` overrides), whatever the runner does.
    ["--clearenv", "--unshare-all", "--unshare-user", "--disable-userns", "--die-with-parent", "--new-session", "--cap-drop", "ALL"].map(String::from).to_vec()
}

/// The system part both sandboxes share, in the design's order: read-only `/usr`, `/etc` and
/// `/sys`, the merged-usr links, new `/proc` and `/dev`, and empty `/run`, `/var/tmp` and
/// `home` (the account's home, empty inside: none of its files or sockets).
fn system_mounts(home: &Path) -> Vec<Mount> {
    let mut m: Vec<Mount> = ["/usr", "/etc", "/sys"].into_iter().map(same_ro).collect();
    for (link, target) in [("/bin", "/usr/bin"), ("/lib", "/usr/lib"), ("/lib64", "/usr/lib64"), ("/sbin", "/usr/sbin")] {
        m.push(Mount::Symlink { target: target.into(), link: link.into() });
    }
    m.extend([Mount::Proc, Mount::Dev]);
    m.extend([Path::new("/run"), Path::new("/var/tmp"), home].into_iter().map(|t| Mount::Tmpfs(t.into())));
    m
}

fn same_ro(p: impl AsRef<Path>) -> Mount {
    Mount::Ro { src: p.as_ref().to_path_buf(), dst: p.as_ref().to_path_buf() }
}

/// The toolchain's `bin` first; nothing under the home after it.
fn path_for(toolchain: &Path) -> String {
    format!("{}:/usr/local/bin:/usr/bin:/bin", toolchain.join("bin").display())
}

/// A TOML basic string, for a `--config` value, with `"` and `\` escaped (the paths are gshank's own).
fn toml_str(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

/// One entry of `sandbox.toml`, keyed by the repo's shared git folder.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPolicy {
    #[serde(default)]
    network: bool,
    #[serde(default)]
    read: Vec<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    #[serde(default = "sandbox_default")]
    sandbox: bool,
}

fn sandbox_default() -> bool {
    true
}

/// Parse `sandbox.toml` and return the entry for `repo_key` (the repo's shared git folder),
/// or the default (no network, no extras, sandboxed). Refuses a bad entry, naming it.
/// `home` is the account's home: any entry may list `<home>/.cache/ms-playwright` (browser
/// tests), and at most one entry may list `<home>/.duckdb/extensions`, kept to one repo by
/// choice (keyed by repo, never by the claimable project name); reading it exposes no secrets.
/// Every entry in the file is validated, so one bad entry poisons no one but the whole file.
pub fn policy_for(text: &str, repo_key: &Path, home: &Path) -> Result<Policy, String> {
    let doc: toml::Table = text.parse().map_err(|e| format!("sandbox.toml is not valid TOML: {e}"))?;
    let duckdb = home.join(".duckdb/extensions");
    let mut duckdb_owner: Option<&str> = None;
    let mut entries = BTreeMap::new();
    for (key, item) in &doc {
        let raw: RawPolicy = item.clone().try_into().map_err(|e: toml::de::Error| format!("sandbox.toml entry \"{key}\": {e}"))?;
        for r in &raw.read {
            let p = Path::new(r);
            let plain = p.is_absolute() && !p.components().any(|c| matches!(c, std::path::Component::ParentDir));
            // Under /opt or /usr/local/share, never the folder itself (/opt holds other tools, such as rust and zig).
            let allowed = plain
                && ((p.starts_with("/opt") && p != Path::new("/opt"))
                    || (p.starts_with("/usr/local/share") && p != Path::new("/usr/local/share"))
                    || p == home.join(".cache/ms-playwright")
                    || p == duckdb);
            if !allowed {
                return Err(format!(
                    "sandbox.toml entry \"{key}\": read path {r} must be absolute and plain, under /opt or /usr/local/share, or a named exception (~/.cache/ms-playwright; ~/.duckdb/extensions for one repo only)"
                ));
            }
        }
        if raw.read.iter().any(|r| Path::new(r) == duckdb) {
            if let Some(first) = duckdb_owner {
                return Err(format!("sandbox.toml entries \"{first}\" and \"{key}\" both list {}: it may belong to one repo only", duckdb.display()));
            }
            duckdb_owner = Some(key);
        }
        entries.insert(key.clone(), Policy { network: raw.network, read: raw.read.into_iter().map(PathBuf::from).collect(), env: raw.env, sandbox: raw.sandbox });
    }
    let key = repo_key.to_str().ok_or_else(|| format!("the repo key {} is not a valid path string", repo_key.display()))?;
    Ok(entries.remove(key).unwrap_or_else(|| Policy { sandbox: true, ..Default::default() }))
}

/// The repo's shared git folder, worked out from the files (never by asking git): a `.git`
/// folder without `commondir`, or a linked worktree's `gitdir:` chain that closes.
pub fn project_key(top: &Path) -> Result<PathBuf, String> {
    let dot = top.join(".git");
    let meta = std::fs::symlink_metadata(&dot).map_err(|e| format!("no .git in {}: {e}", top.display()))?;
    if meta.file_type().is_dir() {
        // A worktree's commondir would redirect git to another repo's folder; refuse it.
        if dot.join("commondir").exists() {
            return Err(format!("{}.git has a commondir: it is not a repo of its own", top.display()));
        }
        return dot.canonicalize().map_err(|e| format!("cannot resolve {}: {e}", dot.display()));
    }
    if !meta.file_type().is_file() {
        return Err(format!("{}.git is not a folder or a gitdir file", top.display()));
    }
    // A linked worktree: `.git` says `gitdir: G`, with `G/commondir` resolving to `C` and
    // `G/gitdir` pointing back at `top/.git`. The key is `C`.
    let text = std::fs::read_to_string(&dot).map_err(|e| format!("cannot read {}: {e}", dot.display()))?;
    let g = text.trim().strip_prefix("gitdir:").ok_or_else(|| format!("{} is not a gitdir file", dot.display()))?.trim();
    // Git writes a relative gitdir (worktree.useRelativePaths) relative to the worktree.
    let g = top.join(g);
    let worktrees = g.parent().filter(|p| p.file_name().is_some_and(|n| n == "worktrees")).ok_or_else(|| format!("the gitdir {} is not under a worktrees/ folder", g.display()))?;
    let c = worktrees.parent().filter(|c| !c.as_os_str().is_empty()).ok_or_else(|| format!("the gitdir {} has no repo folder above it", g.display()))?;
    let cand = |name: &str| -> Result<PathBuf, String> {
        let raw = std::fs::read_to_string(g.join(name)).map_err(|e| format!("{} has no {}: {e}", g.display(), name))?;
        let raw = PathBuf::from(raw.trim());
        let p = if raw.is_absolute() { raw } else { g.join(raw) };
        p.canonicalize().map_err(|e| format!("{} does not resolve ({}): {e}", name, p.display()))
    };
    let common = cand("commondir")?;
    if common != c.canonicalize().map_err(|e| format!("cannot resolve {}: {e}", c.display()))? {
        return Err(format!("{}'s commondir resolves to {}, not {}", g.display(), common.display(), c.display()));
    }
    let back = cand("gitdir")?;
    if back != dot.canonicalize().map_err(|e| format!("cannot resolve {}: {e}", dot.display()))? {
        return Err(format!("{}'s gitdir points at {}, not {}", g.display(), back.display(), dot.display()));
    }
    Ok(common)
}

/// The repo key of a run's `repo_path`, the same way at queue time and when the run starts:
/// a plain check's top folder (it holds `.git`) goes through [`project_key`], a `--commit`
/// check's git folder through [`git_dir_key`].
pub fn repo_key(repo_path: &Path) -> Result<PathBuf, String> {
    if std::fs::symlink_metadata(repo_path.join(".git")).is_ok() { project_key(repo_path) } else { git_dir_key(repo_path) }
}

/// The repo key for a git folder `g` (the `--commit` path and the hook, from `git rev-parse
/// --absolute-git-dir`, which doesn't follow `commondir`), by the same file rules as
/// [`project_key`]: with no `commondir`, `g` itself; otherwise `g` must be
/// `<C>/worktrees/<n>`, its `commondir` must resolve to `C`, and the worktree its `gitdir`
/// names must point back at `g`. The key is `C`.
pub fn git_dir_key(g: &Path) -> Result<PathBuf, String> {
    let g = g.canonicalize().map_err(|e| format!("cannot resolve {}: {e}", g.display()))?;
    let commondir = g.join("commondir");
    if std::fs::symlink_metadata(&commondir).is_err() {
        return Ok(g);
    }
    let worktrees =
        g.parent().filter(|p| p.file_name().is_some_and(|n| n == "worktrees")).ok_or_else(|| format!("{} has a commondir but is not under a worktrees/ folder", g.display()))?;
    let c = worktrees.parent().ok_or_else(|| format!("{} has no repo folder above it", g.display()))?;
    let resolve = |name: &str| -> Result<PathBuf, String> {
        let raw = std::fs::read_to_string(g.join(name)).map_err(|e| format!("{} has no {name}: {e}", g.display()))?;
        let raw = PathBuf::from(raw.trim());
        let p = if raw.is_absolute() { raw } else { g.join(raw) };
        p.canonicalize().map_err(|e| format!("{name} does not resolve ({}): {e}", p.display()))
    };
    let common = resolve("commondir")?;
    if common != c {
        return Err(format!("{}'s commondir resolves to {}, not {}", g.display(), common.display(), c.display()));
    }
    // `gitdir` names the worktree's `.git` file, which must say `gitdir: <g>`.
    let dot = resolve("gitdir")?;
    let text = std::fs::read_to_string(&dot).map_err(|e| format!("cannot read {}: {e}", dot.display()))?;
    let back = text.trim().strip_prefix("gitdir:").map(|t| t.trim()).ok_or_else(|| format!("{} is not a gitdir file", dot.display()))?;
    let back = dot.parent().map(|d| d.join(back)).unwrap_or_else(|| PathBuf::from(back));
    if back.canonicalize().ok().as_deref() != Some(g.as_path()) {
        return Err(format!("{} does not point back at {}", dot.display(), g.display()));
    }
    Ok(common)
}

#[cfg(test)]
mod tests {
    use super::*;

    // The store's layout (store.rs): GSHANK_HOME is /services/greenshank/local.
    const LOCAL: &str = "/services/greenshank/local";
    const RUN: &str = "/services/greenshank/local/runs/c-20261020-000000-0000";

    fn paths() -> RunPaths {
        RunPaths {
            home: PathBuf::from("/home/agent"),
            worktree: PathBuf::from(format!("{LOCAL}/greenshank/wt-c-20261020-000000-0000")),
            target: PathBuf::from(format!("{LOCAL}/greenshank/target")),
            tmp: PathBuf::from(format!("{RUN}/tmp")),
            vendor: PathBuf::from(format!("{RUN}/vendor")),
            cargo_home: PathBuf::from(format!("{RUN}/cargo-home")),
            crates: PathBuf::from(format!("{LOCAL}/.crates")),
            nextest_toml: PathBuf::from(format!("{RUN}/nextest.toml")),
            toolchain: PathBuf::from("/home/agent/.rustup/toolchains/1.98.1-x86_64-unknown-linux-gnu"),
            cargo_nextest: PathBuf::from("/home/agent/.cargo/bin/cargo-nextest"),
            gitconfig: PathBuf::from(format!("{RUN}/gitconfig")),
            cargo_deny: None,
            advisory_dbs: vec![],
        }
    }

    fn allow_env() -> Vec<(String, String)> {
        vec![("USER".into(), "agent".into()), ("LANG".into(), "en_US.UTF-8".into())]
    }

    fn env_first(allow: &[(String, String)], toml: &BTreeMap<String, String>) -> Plan {
        step_plan(&paths(), &Policy::default(), allow, toml, "abc123")
    }

    fn dst(m: &Mount) -> &Path {
        match m {
            Mount::Ro { dst, .. } | Mount::Rw { dst, .. } | Mount::Tmpfs(dst) | Mount::Symlink { link: dst, .. } => dst,
            Mount::Proc => Path::new("/proc"),
            Mount::Dev => Path::new("/dev"),
        }
    }

    fn src(m: &Mount) -> Option<&Path> {
        match m {
            Mount::Ro { src, .. } | Mount::Rw { src, .. } => Some(src),
            Mount::Symlink { target, .. } => Some(Path::new(target)),
            _ => None,
        }
    }

    fn index_of(mounts: &[Mount], f: impl Fn(&Mount) -> bool) -> Option<usize> {
        mounts.iter().position(f)
    }

    fn count_of(mounts: &[Mount], mut f: impl FnMut(&Mount) -> bool) -> usize {
        mounts.iter().filter(|m| f(m)).count()
    }

    fn in_order(mounts: &[Mount], expected: &[&Path]) {
        let mut last = None;
        for want in expected {
            let pos = index_of(mounts, |m| dst(m) == *want).unwrap_or_else(|| panic!("missing mount for {} (mounts: {:?})", want.display(), mounts));
            if let Some(last) = last {
                assert!(pos > last, "mount for {} out of order: {:?}", want.display(), mounts);
            }
            last = Some(pos);
        }
    }

    #[test]
    fn step_plan_flags_follow_the_design() {
        let p = env_first(&allow_env(), &BTreeMap::new());
        assert_eq!(p.flags, ["--clearenv", "--unshare-all", "--unshare-user", "--disable-userns", "--die-with-parent", "--new-session", "--cap-drop", "ALL"]);
        assert_eq!(p.chdir, paths().worktree);
    }

    #[test]
    fn step_plan_share_net_only_with_network() {
        let off = env_first(&allow_env(), &BTreeMap::new());
        assert!(!off.flags.iter().any(|f| f == "--share-net"));
        let pol = Policy { network: true, ..Default::default() };
        let p = step_plan(&paths(), &pol, &allow_env(), &BTreeMap::new(), "abc123");
        assert!(p.flags.iter().any(|f| f == "--share-net"));
    }

    #[test]
    fn step_plan_mounts_match_the_table_in_order() {
        let p = env_first(&allow_env(), &BTreeMap::new());
        let v = paths();
        let expected: Vec<&Path> = vec![
            Path::new("/usr"),
            Path::new("/etc"),
            Path::new("/sys"),
            Path::new("/bin"),
            Path::new("/lib"),
            Path::new("/lib64"),
            Path::new("/sbin"),
            Path::new("/proc"),
            Path::new("/dev"),
            Path::new("/run"),
            Path::new("/var/tmp"),
            Path::new("/home/agent"),
            Path::new("/tmp"),
            v.toolchain.as_path(),
            v.cargo_nextest.as_path(),
            Path::new(CARGO_HOME),
            Path::new(VENDOR),
            v.target.as_path(),
            v.worktree.as_path(),
            v.nextest_toml.as_path(),
            v.gitconfig.as_path(),
        ];
        in_order(&p.mounts, &expected);
        // The policy's read extras come last.
        let pol = Policy { read: vec!["/opt/ms-playwright".into()], ..Default::default() };
        let with = step_plan(&v, &pol, &allow_env(), &BTreeMap::new(), "abc123");
        assert_eq!(with.mounts.last(), Some(&Mount::Ro { src: "/opt/ms-playwright".into(), dst: "/opt/ms-playwright".into() }));
        for want in &expected {
            assert_eq!(count_of(&p.mounts, |m| dst(m) == *want), 1, "{} mounted more than once", want.display());
        }
    }

    #[test]
    fn with_a_deny_step_the_databases_sit_read_only_on_a_tmpfs_after_cargo_home() {
        let mut v = paths();
        assert!(!env_first(&allow_env(), &BTreeMap::new()).mounts.iter().any(|m| dst(m).starts_with(ADVISORY_DBS)), "no deny step, no database rows");
        let db = PathBuf::from(format!("{LOCAL}/.crates/advisory-dbs/advisory-db-3157b0e258782691"));
        v.cargo_deny = Some("/home/agent/.cargo/bin/cargo-deny".into());
        v.advisory_dbs = vec![db.clone()];
        let p = step_plan(&v, &Policy::default(), &allow_env(), &BTreeMap::new(), "abc123");
        let inside = Path::new(ADVISORY_DBS).join("advisory-db-3157b0e258782691");
        in_order(&p.mounts, &[Path::new(CARGO_HOME), Path::new(ADVISORY_DBS), &inside, Path::new("/home/agent/.cargo/bin/cargo-deny"), Path::new(VENDOR)]);
        assert!(p.mounts.contains(&Mount::Tmpfs(ADVISORY_DBS.into())));
        assert!(p.mounts.contains(&Mount::Ro { src: db, dst: inside }), "the database itself is read-only");
    }

    #[test]
    fn the_metadata_plan_is_offline_from_root_with_everything_read_only() {
        let v = paths();
        let (p, argv) = metadata_plan(&v);
        assert!(!p.flags.iter().any(|f| f == "--share-net"));
        assert_eq!(p.chdir, PathBuf::from("/"));
        assert!(p.mounts.iter().all(|m| !matches!(m, Mount::Rw { .. })), "nothing writable: {:?}", p.mounts);
        assert!(p.mounts.contains(&Mount::Ro { src: v.vendor.clone(), dst: VENDOR.into() }));
        assert!(p.mounts.contains(&Mount::Ro { src: v.worktree.clone(), dst: v.worktree.clone() }));
        assert!(!p.mounts.iter().any(|m| dst(m) == Path::new(CARGO_HOME) || src(m) == Some(v.crates.as_path())), "no cargo home, no crate cache");
        for want in ["--frozen", "--offline", "source.crates-io.replace-with=\"vendored-sources\"", "build.rustc-wrapper=''"] {
            assert!(argv.iter().any(|a| a == want), "{want} missing: {argv:?}");
        }
        assert!(argv.contains(&format!("source.vendored-sources.directory=\"{VENDOR}\"")));
    }

    #[test]
    fn the_database_fetch_sees_gshanks_stub_never_the_worktree() {
        let v = paths();
        let stub = PathBuf::from(format!("{RUN}/deny-stub"));
        let adv = PathBuf::from(format!("{LOCAL}/.crates/advisory-dbs"));
        let (p, argv) = deny_fetch_plan(Path::new("/home/agent"), &stub, Path::new("/home/agent/.cargo/bin/cargo-deny"), &adv);
        assert!(p.flags.iter().any(|f| f == "--share-net"));
        assert!(!p.mounts.iter().any(|m| src(m) == Some(v.worktree.as_path())), "the repo's deny.toml is never visible");
        let rw: Vec<&Mount> = p.mounts.iter().filter(|m| matches!(m, Mount::Rw { .. })).collect();
        assert_eq!(rw, [&Mount::Rw { src: adv.clone(), dst: adv }], "only the databases are writable");
        let at = |a: &str| argv.iter().position(|x| x == a).unwrap();
        assert_eq!(argv[at("--manifest-path") + 1], stub.join("Cargo.toml").display().to_string());
        assert_eq!(argv[at("--config") + 1], stub.join("deny.toml").display().to_string());
        assert_eq!(&argv[argv.len() - 2..], ["fetch", "db"]);
    }

    #[test]
    fn step_plan_system_links_point_at_usr() {
        let p = env_first(&allow_env(), &BTreeMap::new());
        for (link, target) in [("/bin", "/usr/bin"), ("/lib", "/usr/lib"), ("/lib64", "/usr/lib64"), ("/sbin", "/usr/sbin")] {
            let m = p.mounts.iter().find(|m| matches!(m, Mount::Symlink { link: l, .. } if l == Path::new(link))).unwrap_or_else(|| panic!("missing symlink for {link}"));
            match m {
                Mount::Symlink { target: t, .. } => assert_eq!(t, target),
                other => panic!("not a symlink: {other:?}"),
            }
        }
    }

    #[test]
    fn step_plan_home_agent_tmpfs_comes_before_mounts_under_home_agent() {
        let p = env_first(&allow_env(), &BTreeMap::new());
        let tmpfs = index_of(&p.mounts, |m| matches!(m, Mount::Tmpfs(t) if t == Path::new("/home/agent"))).expect("missing Tmpfs(\"/home/agent\")");
        for (pos, m) in p.mounts.iter().enumerate() {
            if let Some(s) = src(m).filter(|s| s.starts_with("/home/agent") && *s != Path::new("/home/agent")) {
                assert!(pos > tmpfs, "mount {s:?} (at {pos}) sits above the /home/agent tmpfs (at {tmpfs})");
            }
        }
    }

    #[test]
    fn step_plan_rw_and_ro_split() {
        let p = env_first(&allow_env(), &BTreeMap::new());
        let v = paths();
        for rw in [v.worktree.as_path(), v.target.as_path()] {
            let m = p.mounts.iter().find(|m| dst(m) == rw).unwrap();
            assert!(matches!(m, Mount::Rw { .. }), "{rw:?} should be read-write: {m:?}");
        }
        for ro in [Path::new(CARGO_HOME), Path::new(VENDOR), v.nextest_toml.as_path(), v.toolchain.as_path(), v.cargo_nextest.as_path()] {
            let m = p.mounts.iter().find(|m| dst(m) == ro).unwrap();
            assert!(matches!(m, Mount::Ro { .. }), "{ro:?} should be read-only: {m:?}");
        }
        // vendor and cargo-home sit at their fixed inside paths.
        assert_eq!(p.mounts.iter().find(|m| matches!(m, Mount::Ro { src, .. } if src == &v.vendor)).and_then(|m| dst(m).to_str()), Some(VENDOR));
        assert_eq!(p.mounts.iter().find(|m| matches!(m, Mount::Ro { src, .. } if src == &v.cargo_home)).and_then(|m| dst(m).to_str()), Some(CARGO_HOME));
    }

    #[test]
    fn step_plan_tmp_is_the_run_tmp() {
        let p = env_first(&allow_env(), &BTreeMap::new());
        let v = paths();
        let m = p.mounts.iter().find(|m| dst(m) == Path::new("/tmp")).unwrap_or_else(|| panic!("missing /tmp mount"));
        if !matches!(m, Mount::Rw { src, .. } if src == &v.tmp) {
            panic!("/tmp must be the run's tmp, read-write: {m:?}");
        }
    }

    #[test]
    fn step_plan_stub_resolv_only_with_network() {
        let off = env_first(&allow_env(), &BTreeMap::new());
        assert!(off.mounts.iter().filter(|m| dst(m).to_string_lossy().contains("stub-resolv.conf")).count() == 0, "stub-resolv.conf without network: {:?}", off.mounts);
        let pol = Policy { network: true, ..Default::default() };
        let on = step_plan(&paths(), &pol, &allow_env(), &BTreeMap::new(), "abc123");
        let m = on.mounts.iter().find(|m| dst(m) == Path::new("/run/systemd/resolve/stub-resolv.conf")).unwrap_or_else(|| panic!("missing stub-resolv.conf with network"));
        if !matches!(m, Mount::Ro { src, dst } if src == dst && src == Path::new("/run/systemd/resolve/stub-resolv.conf")) {
            panic!("{m:?}");
        }
    }

    #[test]
    fn step_plan_no_mount_source_under_home_agent() {
        let extra: PathBuf = "/opt/ms-playwright".into();
        let pol = Policy { read: vec![extra.clone()], ..Default::default() };
        let v = paths();
        let p = step_plan(&v, &pol, &allow_env(), &BTreeMap::new(), "abc123");
        for m in &p.mounts {
            if let Some(s) = src(m).filter(|s| s.starts_with("/home/agent") && *s != Path::new("/home/agent")) {
                // Only the toolchain and cargo-nextest come from agent's home (design table).
                let allowed = s == v.toolchain || s == v.cargo_nextest;
                assert!(allowed, "unexpected source under /home/agent: {s:?}");
            }
        }
    }

    #[test]
    fn step_plan_never_binds_dot_git_or_the_run_dir() {
        let p = env_first(&allow_env(), &BTreeMap::new());
        for m in &p.mounts {
            if let Some(s) = src(m) {
                assert!(!s.components().any(|c| c.as_os_str() == ".git"), ".git is bound: {s:?}");
                assert_ne!(s, Path::new(RUN), "the run dir itself is bound");
            }
        }
    }

    #[test]
    fn step_plan_env_is_allowlist_then_toml_then_gshanks() {
        let toml = BTreeMap::from([("EXTRA_VAR".to_string(), "yes".to_string())]);
        let p = step_plan(&paths(), &Policy::default(), &allow_env(), &toml, "abc123");
        let v = paths();
        let keys: Vec<&str> = p.env.iter().map(|(k, _)| k.as_str()).collect();
        for (k, want) in [
            ("HOME", "/home/agent"),
            ("TMPDIR", "/tmp"),
            ("CARGO_HOME", CARGO_HOME),
            ("CARGO_TARGET_DIR", v.target.to_str().unwrap()),
            ("CARGO_NET_OFFLINE", "true"),
            ("GIT_CONFIG_GLOBAL", v.gitconfig.to_str().unwrap()),
            ("GSHANK_COMMIT", "abc123"),
            ("GSHANK_RELEASE", "check"),
            ("GSHANK_SANDBOXED", "1"),
        ] {
            let pos = keys.iter().position(|key| *key == k).unwrap_or_else(|| panic!("missing {k}"));
            let val = &p.env[pos].1;
            if !want.is_empty() {
                assert_eq!(val, want, "wrong value for {k}");
            }
        }
        // allowlist entries come first, then gshank.toml's env.
        let extra = keys.iter().position(|k| *k == "EXTRA_VAR").unwrap();
        let home = keys.iter().position(|k| *k == "HOME").unwrap();
        let lang = keys.iter().position(|k| *k == "LANG").unwrap();
        assert!(lang < extra && extra < home, "order was {keys:?}");
    }

    #[test]
    fn step_plan_path_is_last_and_starts_with_toolchain_bin() {
        let p = env_first(&allow_env(), &BTreeMap::new());
        let v = paths();
        assert_eq!(p.env.last().unwrap().0, "PATH");
        let path = &p.env.last().unwrap().1;
        let first = path.split(':').next().unwrap();
        assert_eq!(first, v.toolchain.join("bin").to_str().unwrap());
    }

    #[test]
    fn step_plan_toml_env_cannot_override_gshanks_own() {
        let toml =
            BTreeMap::from([("PATH".to_string(), "/evil".to_string()), ("HOME".to_string(), "/evil/home".to_string()), ("CARGO_HOME".to_string(), "/evil/cargo".to_string())]);
        let p = step_plan(&paths(), &Policy::default(), &allow_env(), &toml, "abc123");
        let v = paths();
        let last_of = |key: &str| p.env.iter().rev().find(|(k, _)| k == key).unwrap().1.clone();
        assert_eq!(last_of("HOME"), "/home/agent");
        assert_eq!(last_of("CARGO_HOME"), CARGO_HOME);
        let path = last_of("PATH");
        assert_eq!(path.split(':').next().unwrap(), v.toolchain.join("bin").to_str().unwrap());
        assert_eq!(p.env.last().unwrap().0, "PATH");
    }

    #[test]
    fn step_plan_read_extras_are_mounted_read_only() {
        let extra = PathBuf::from("/opt/ms-playwright");
        let pol = Policy { read: vec![extra.clone()], ..Default::default() };
        let p = step_plan(&paths(), &pol, &allow_env(), &BTreeMap::new(), "abc123");
        let m = p.mounts.iter().find(|m| dst(m) == extra).unwrap_or_else(|| panic!("missing read extra"));
        if !matches!(m, Mount::Ro { src, .. } if src == &extra) {
            panic!("{m:?}");
        }
    }

    #[test]
    fn step_plan_policy_env_sits_between_toml_and_gshanks_own() {
        let toml = BTreeMap::from([("A_TOML".to_string(), "1".to_string())]);
        let pol = Policy {
            env: BTreeMap::from([("A_POLICY".to_string(), "1".to_string()), ("HOME".to_string(), "/evil".to_string()), ("PATH".to_string(), "/evil".to_string())]),
            ..Default::default()
        };
        let p = step_plan(&paths(), &pol, &allow_env(), &toml, "abc123");
        let at = |k: &str| p.env.iter().position(|(key, _)| key == k).unwrap();
        assert!(at("A_TOML") < at("A_POLICY"), "{:?}", p.env);
        let last_of = |key: &str| p.env.iter().rev().find(|(k, _)| k == key).unwrap().1.clone();
        assert_eq!(last_of("HOME"), "/home/agent", "gshank's own wins over the policy");
        assert!(!last_of("PATH").starts_with("/evil"));
    }

    #[test]
    fn policy_for_refuses_the_whole_of_opt() {
        for r in ["/opt", "/usr/local/share"] {
            let text = format!("[\"{SHOP_KEY}\"]\nread = [\"{r}\"]\n");
            assert!(pol(&text).is_err(), "{r} itself is refused");
        }
    }

    #[test]
    fn fetch_plan_flags_share_net_and_chdir_root() {
        let (p, _) = fetch_plan(&paths());
        assert!(p.flags.iter().any(|f| f == "--share-net"));
        assert_eq!(p.chdir, PathBuf::from("/"));
    }

    #[test]
    fn fetch_plan_mounts() {
        let (p, _) = fetch_plan(&paths());
        let v = paths();
        let wt = p.mounts.iter().find(|m| dst(m) == v.worktree.as_path()).unwrap_or_else(|| panic!("missing worktree"));
        if !matches!(wt, Mount::Ro { src, .. } if src == &v.worktree) {
            panic!("{wt:?}");
        }
        let crates = p.mounts.iter().find(|m| src(m) == Some(v.crates.as_path())).unwrap_or_else(|| panic!("missing crates"));
        if !matches!(crates, Mount::Rw { .. }) {
            panic!("{crates:?}");
        }
        let vendor = p.mounts.iter().find(|m| dst(m) == Path::new(VENDOR)).unwrap_or_else(|| panic!("missing vendor"));
        if !matches!(vendor, Mount::Rw { src, .. } if src == &v.vendor) {
            panic!("{vendor:?}");
        }
        assert!(p.mounts.iter().any(|m| matches!(m, Mount::Tmpfs(t) if t == Path::new("/home/agent"))));
        assert!(p.mounts.iter().any(|m| matches!(m, Mount::Ro { src, dst } if src == dst && dst == Path::new("/run/systemd/resolve/stub-resolv.conf"))));
        assert!(!p.mounts.iter().any(|m| src(m) == Some(v.target.as_path())), "the fetch must not see the target dir");
        // Nothing of the steps' own: no cargo-home, nextest.toml, run tmp, gitconfig or cargo-nextest.
        for not in [&v.cargo_home, &v.nextest_toml, &v.tmp, &v.gitconfig, &v.cargo_nextest] {
            assert!(!p.mounts.iter().any(|m| src(m) == Some(not.as_path())), "the fetch must not see {not:?}");
        }
        // The empties come first, so the binds under them sit on top.
        let home = index_of(&p.mounts, |m| matches!(m, Mount::Tmpfs(t) if t == Path::new("/home/agent"))).unwrap();
        let run = index_of(&p.mounts, |m| matches!(m, Mount::Tmpfs(t) if t == Path::new("/run"))).unwrap();
        assert!(home < index_of(&p.mounts, |m| dst(m) == v.toolchain.as_path()).unwrap());
        assert!(run < index_of(&p.mounts, |m| dst(m) == Path::new(VENDOR)).unwrap());
        assert!(run < index_of(&p.mounts, |m| dst(m) == Path::new("/run/systemd/resolve/stub-resolv.conf")).unwrap());
        assert_eq!(p.flags.first().map(String::as_str), Some("--clearenv"));
    }

    #[test]
    fn fetch_plan_argv() {
        let (_, argv) = fetch_plan(&paths());
        let v = paths();
        assert_eq!(argv.first().cloned(), Some(format!("{}/bin/cargo", v.toolchain.display())), "cargo by absolute path");
        // `--manifest-path` and its value are two items; the value is the worktree's Cargo.toml.
        let mp = argv.iter().position(|a| a == "--manifest-path").expect("--manifest-path");
        assert_eq!(argv[mp + 1], format!("{}/Cargo.toml", v.worktree.display()));
        assert_eq!(argv.last().map(String::as_str), Some(VENDOR), "vendor into the fixed inside path");
        let wants: Vec<String> = vec![
            "vendor".to_string(),
            "--locked".to_string(),
            "--config".to_string(),
            // A TOML value: the path is a quoted string.
            format!("build.rustc=\"{}/bin/rustc\"", v.toolchain.display()),
            "--config".to_string(),
            "build.rustc-wrapper=''".to_string(),
            "--config".to_string(),
            "build.rustc-workspace-wrapper=''".to_string(),
            "--config".to_string(),
            "net.git-fetch-with-cli=false".to_string(),
        ];
        for want in &wants {
            assert!(argv.iter().any(|a| a == want), "missing {want:?} in {argv:?}");
        }
        // each --config value is a single argv item, glued to --config by '='. '=' is in the value.
        for a in &argv {
            if a.starts_with("build.rustc") || a.starts_with("net.git-fetch-with-cli") {
                assert!(a.contains('='), "split --config item: {a:?}");
            }
        }
    }

    #[test]
    fn every_plan_uses_the_accounts_own_home_not_agents() {
        let mut v = paths();
        v.home = PathBuf::from("/home/web");
        v.toolchain = PathBuf::from("/home/web/.rustup/toolchains/stable");
        let home_of = |p: &Plan| {
            assert!(p.mounts.iter().any(|m| matches!(m, Mount::Tmpfs(t) if t == Path::new("/home/web"))), "no empty home");
            assert!(!p.mounts.iter().any(|m| matches!(m, Mount::Tmpfs(t) if t == Path::new("/home/agent"))), "agent's home is still there");
            p.env.iter().filter(|(k, _)| k == "HOME").map(|(_, v)| v.clone()).collect::<Vec<_>>()
        };
        let one = vec!["/home/web".to_string()];
        let step = step_plan(&v, &Policy::default(), &[], &BTreeMap::new(), "c");
        assert_eq!(home_of(&step), one);
        // The empty home comes first, so the toolchain bound under it sits on top.
        let h = index_of(&step.mounts, |m| matches!(m, Mount::Tmpfs(t) if t == Path::new("/home/web"))).unwrap();
        let tc = index_of(&step.mounts, |m| src(m) == Some(v.toolchain.as_path())).expect("no toolchain bind");
        assert!(h < tc, "home {h} after toolchain {tc}");
        assert_eq!(home_of(&fetch_plan(&v).0), one);
        assert_eq!(home_of(&metadata_plan(&v).0), one);
        assert_eq!(home_of(&deny_fetch_plan(&v.home, Path::new("/x/stub"), Path::new("/opt/cargo-deny"), Path::new("/x/adv")).0), one);
    }

    const HOME: &str = "/home/agent";
    const SHOP_KEY: &str = "/home/agent/shop/.git";

    fn pol(text: &str) -> Result<Policy, String> {
        policy_for(text, Path::new(SHOP_KEY), Path::new(HOME))
    }

    #[test]
    fn policy_for_no_entry_is_the_default() {
        let p = pol("").unwrap();
        assert_eq!(p, Policy { sandbox: true, ..Default::default() });
        let p = pol(&format!("[\"{HOME}/mon/.git\"]\nnetwork = true\n")).unwrap();
        assert_eq!(p, Policy { sandbox: true, ..Default::default() });
    }

    #[test]
    fn policy_for_parses_every_field() {
        let text = format!("[\"{SHOP_KEY}\"]\nnetwork = true\nread = [\"/opt/ms-playwright\"]\nenv = {{ PLAYWRIGHT_BROWSERS_PATH = \"/opt/ms-playwright\" }}\n");
        let p = pol(&text).unwrap();
        assert_eq!(
            p,
            Policy {
                network: true,
                read: vec![PathBuf::from("/opt/ms-playwright")],
                env: BTreeMap::from([("PLAYWRIGHT_BROWSERS_PATH".to_string(), "/opt/ms-playwright".to_string())]),
                sandbox: true,
            }
        );
        let text = format!("[\"{SHOP_KEY}\"]\nsandbox = false\n");
        assert!(!pol(&text).unwrap().sandbox);
    }

    #[test]
    fn policy_for_refuses_bad_read_paths() {
        for bad in ["rel/path", "/", "/home/someone/else", "/etc/passwd", "/opt/../etc"] {
            let text = format!("[\"{SHOP_KEY}\"]\nread = [\"{bad}\"]\n");
            assert!(pol(&text).is_err(), "{bad:?} accepted");
        }
    }

    #[test]
    fn policy_for_playwright_for_any_repo_duckdb_for_one_repo_only() {
        let other = format!("{HOME}/mon/.git");
        for extra in [format!("{HOME}/.cache/ms-playwright"), format!("{HOME}/.duckdb/extensions")] {
            for key in [SHOP_KEY, other.as_str()] {
                let text = format!("[\"{key}\"]\nread = [\"{extra}\"]\n");
                assert_eq!(policy_for(&text, Path::new(key), Path::new(HOME)).unwrap().read, vec![PathBuf::from(&extra)], "{extra:?} refused for {key}");
            }
        }
        // Two repos may share the browser cache, never the duckdb one.
        let both = |extra: &str| format!("[\"{SHOP_KEY}\"]\nread = [\"{extra}\"]\n[\"{other}\"]\nread = [\"{extra}\"]\n");
        assert!(pol(&both(&format!("{HOME}/.cache/ms-playwright"))).is_ok());
        let e = pol(&both(&format!("{HOME}/.duckdb/extensions"))).unwrap_err();
        assert!(e.contains("one repo only") && e.contains(SHOP_KEY) && e.contains(&other), "{e}");
        // Not some other folder under the home.
        for bad in [format!("{HOME}/.duckdb"), format!("{HOME}/.ssh"), format!("{HOME}/.duckdb/extensions/../../.ssh")] {
            assert!(pol(&format!("[\"{SHOP_KEY}\"]\nread = [\"{bad}\"]\n")).is_err(), "{bad:?} accepted");
        }
    }

    #[test]
    fn policy_for_refuses_unknown_fields_naming_the_entry() {
        let text = format!("[\"{SHOP_KEY}\"]\nsandbox = true\nfoo = 1\n");
        let err = pol(&text).expect_err("unknown field accepted");
        assert!(err.contains(SHOP_KEY), "error should name the entry: {err}");
    }

    #[test]
    fn policy_for_refuses_bad_toml() {
        assert!(pol("not toml [[").is_err());
    }

    fn write(path: &Path, what: impl AsRef<[u8]>) {
        std::fs::write(path, what).unwrap();
    }

    #[test]
    fn project_key_is_the_plain_git_folder() {
        let dir = tempfile::tempdir().unwrap();
        let git = dir.path().join(".git");
        std::fs::create_dir_all(git.join("refs")).unwrap();
        let key = project_key(dir.path()).unwrap();
        assert_eq!(key, git.canonicalize().unwrap());
    }

    #[test]
    fn project_key_refuses_a_commondir() {
        let dir = tempfile::tempdir().unwrap();
        let git = dir.path().join(".git");
        std::fs::create_dir_all(&git).unwrap();
        write(&git.join("commondir"), "/elsewhere\n");
        assert!(project_key(dir.path()).is_err());
    }

    /// A linked worktree: `top`'s `.git` is a file `gitdir: <C>/worktrees/n` whose `commondir`
    /// resolves to `C` and whose `gitdir` points back at `top/.git`. The key is `C`.
    fn worktree() -> (tempfile::TempDir, PathBuf, PathBuf, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo");
        let c = repo.join(".git");
        let g = c.join("worktrees").join("n");
        std::fs::create_dir_all(&g).unwrap();
        let top = dir.path().join("worktree");
        std::fs::create_dir_all(&top).unwrap();
        (dir, c, g, top)
    }

    #[test]
    fn project_key_follows_a_closed_worktree_chain() {
        let (_dir, c, g, top) = worktree();
        write(&c.join("HEAD"), "ref: refs/heads/main\n");
        write(&g.join("commondir"), format!("{}\n", c.display()));
        write(&g.join("gitdir"), format!("{}\n", top.join(".git").display()));
        write(&top.join(".git"), format!("gitdir: {}\n", g.display()));
        assert_eq!(project_key(&top).unwrap(), c.canonicalize().unwrap());
    }

    #[test]
    fn project_key_follows_a_relative_worktree_chain() {
        // As `worktree.useRelativePaths` writes it: `.git` relative to the worktree, the
        // others relative to the gitdir.
        let (_dir, c, g, top) = worktree();
        write(&g.join("commondir"), "../..\n");
        write(&g.join("gitdir"), "../../../../worktree/.git\n");
        write(&top.join(".git"), "gitdir: ../repo/.git/worktrees/n\n");
        assert_eq!(project_key(&top).unwrap(), c.canonicalize().unwrap());
    }

    fn git(dir: &Path, args: &[&str]) -> String {
        let o = std::process::Command::new("git").args(["-c", "user.name=t", "-c", "user.email=t@t", "-C"]).arg(dir).args(args).output().unwrap();
        assert!(o.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&o.stderr));
        String::from_utf8_lossy(&o.stdout).trim().to_string()
    }

    #[test]
    fn git_dir_key_is_the_repo_for_a_clone_a_bare_repo_and_a_linked_worktree() {
        let d = tempfile::tempdir().unwrap();
        let main = d.path().join("main");
        std::fs::create_dir_all(&main).unwrap();
        git(&main, &["init", "-q", "-b", "main"]);
        git(&main, &["commit", "-q", "--allow-empty", "-m", "x"]);
        let want = main.join(".git").canonicalize().unwrap();
        assert_eq!(git_dir_key(Path::new(&git(&main, &["rev-parse", "--absolute-git-dir"]))).unwrap(), want);
        let wt = d.path().join("wt");
        git(&main, &["worktree", "add", "-q", "--detach", wt.to_str().unwrap()]);
        let g = git(&wt, &["rev-parse", "--absolute-git-dir"]);
        assert!(g.contains("/worktrees/"), "{g}");
        assert_eq!(git_dir_key(Path::new(&g)).unwrap(), want, "a linked worktree shares the main clone's key");
        let bare = d.path().join("bare.git");
        git(d.path(), &["init", "-q", "--bare", bare.to_str().unwrap()]);
        assert_eq!(git_dir_key(&bare).unwrap(), bare.canonicalize().unwrap());
        // Both forms of a run's repo_path give the same key.
        assert_eq!(repo_key(&main).unwrap(), want);
        assert_eq!(repo_key(&main.join(".git")).unwrap(), want);
        assert_eq!(repo_key(&wt).unwrap(), want);
    }

    #[test]
    fn git_dir_key_refuses_a_commondir_that_does_not_close() {
        let d = tempfile::tempdir().unwrap();
        let (main, other) = (d.path().join("main"), d.path().join("other"));
        for r in [&main, &other] {
            std::fs::create_dir_all(r).unwrap();
            git(r, &["init", "-q", "-b", "main"]);
        }
        git(&main, &["commit", "-q", "--allow-empty", "-m", "x"]);
        // A planted commondir in a plain clone's git folder, pointing at another repo.
        write(&main.join(".git/commondir"), format!("{}\n", other.join(".git").display()));
        let e = git_dir_key(&main.join(".git")).unwrap_err();
        assert!(e.contains("not under a worktrees/"), "{e}");
        // A worktree folder whose commondir points elsewhere.
        std::fs::remove_file(main.join(".git/commondir")).unwrap();
        let wt = d.path().join("wt");
        git(&main, &["worktree", "add", "-q", "--detach", wt.to_str().unwrap()]);
        let g = PathBuf::from(git(&wt, &["rev-parse", "--absolute-git-dir"]));
        write(&g.join("commondir"), format!("{}\n", other.join(".git").display()));
        assert!(git_dir_key(&g).unwrap_err().contains("commondir resolves to"));
        // A worktree whose .git file no longer points back.
        write(&g.join("commondir"), "../..\n");
        write(&wt.join(".git"), format!("gitdir: {}\n", other.join(".git").display()));
        assert!(git_dir_key(&g).unwrap_err().contains("does not point back"));
    }

    #[test]
    fn project_key_refuses_each_broken_link() {
        // The gitdir is not under C/worktrees.
        let dir = tempfile::tempdir().unwrap();
        let stray = dir.path().join("stray/n");
        std::fs::create_dir_all(&stray).unwrap();
        let top = dir.path().join("top");
        std::fs::create_dir_all(&top).unwrap();
        write(&top.join(".git"), format!("gitdir: {}\n", stray.display()));
        assert!(project_key(&top).is_err());

        // commondir resolves somewhere else.
        let (_d, c, g, top) = worktree();
        let other = c.join("elsewhere");
        std::fs::create_dir_all(&other).unwrap();
        write(&g.join("commondir"), format!("{}\n", other.display()));
        write(&g.join("gitdir"), format!("{}\n", top.join(".git").display()));
        write(&top.join(".git"), format!("gitdir: {}\n", g.display()));
        assert!(project_key(&top).is_err());

        // gitdir does not point back at top/.git.
        let (_d, c, g, top) = worktree();
        write(&g.join("commondir"), format!("{}\n", c.display()));
        write(&g.join("gitdir"), "/elsewhere/.git\n");
        write(&top.join(".git"), format!("gitdir: {}\n", g.display()));
        assert!(project_key(&top).is_err());

        // the chain is missing gitdir altogether.
        let (_d, _c, g, top) = worktree();
        write(&top.join(".git"), format!("gitdir: {}\n", g.display()));
        assert!(project_key(&top).is_err());
    }

    #[test]
    fn project_key_refuses_without_dot_git() {
        let dir = tempfile::tempdir().unwrap();
        assert!(project_key(dir.path()).is_err());
    }

    #[test]
    fn repo_key_of_a_bare_repo_is_the_folder_itself() {
        let d = tempfile::tempdir().unwrap();
        let bare = d.path().join("bare.git");
        git(d.path(), &["init", "-q", "--bare", bare.to_str().unwrap()]);
        assert_eq!(repo_key(&bare).unwrap(), bare.canonicalize().unwrap(), "a folder with no .git of its own is a git folder");
    }

    #[test]
    fn policy_for_refuses_a_repo_key_that_is_not_a_path_string() {
        use std::os::unix::ffi::OsStrExt;
        let key = Path::new(std::ffi::OsStr::from_bytes(b"/home/agent/\xff/.git"));
        let e = policy_for("", key, Path::new(HOME)).unwrap_err();
        assert!(e.contains("not a valid path string"), "{e}");
    }

    #[test]
    fn policy_for_exceptions_are_exact_paths_and_traversal_out_is_refused() {
        // The playwright exception is the exact folder, not anything under it.
        let text = format!("[\"{SHOP_KEY}\"]\nread = [\"{HOME}/.cache/ms-playwright/browsers\"]\n");
        assert!(pol(&text).is_err(), "a subfolder of the exception is not the exception");
        // A parent out of either allowed root.
        for bad in ["/usr/local/share/../etc", "/opt/x/../../etc"] {
            let text = format!("[\"{SHOP_KEY}\"]\nread = [\"{bad}\"]\n");
            assert!(pol(&text).is_err(), "{bad:?} accepted");
        }
    }

    #[test]
    fn the_metadata_argv_points_cargo_at_the_vendored_sources_with_quoted_paths() {
        let v = paths();
        let (_, argv) = metadata_plan(&v);
        assert_eq!(argv[0], format!("{}/bin/cargo", v.toolchain.display()), "cargo by absolute path");
        assert_eq!(&argv[1..5], &["metadata", "--frozen", "--offline", "--format-version"], "{argv:?}");
        let mp = argv.iter().position(|a| a == "--manifest-path").unwrap();
        assert_eq!(&argv[mp + 1], &format!("{}/Cargo.toml", v.worktree.display()));
        // Every --config value is one argv item, and sits right after its --config.
        for c in [
            "source.crates-io.replace-with=\"vendored-sources\"".to_string(),
            format!("source.vendored-sources.directory=\"{VENDOR}\""),
            format!("build.rustc=\"{}/bin/rustc\"", v.toolchain.display()),
            "build.rustc-wrapper=''".to_string(),
            "build.rustc-workspace-wrapper=''".to_string(),
        ] {
            let i = argv.iter().position(|a| *a == c).unwrap_or_else(|| panic!("{c:?} missing in {argv:?}"));
            assert_eq!(&argv[i - 1], "--config", "{c:?} not after a --config");
        }
    }

    #[test]
    fn the_deny_fetch_argv_runs_deny_and_its_environment_is_minimal() {
        let v = paths();
        let stub = PathBuf::from(format!("{RUN}/deny-stub"));
        let adv = PathBuf::from(format!("{LOCAL}/.crates/advisory-dbs"));
        let (p, argv) = deny_fetch_plan(Path::new("/home/agent"), &stub, Path::new("/opt/cargo-deny"), &adv);
        assert_eq!(argv[0], "/opt/cargo-deny", "cargo-deny by absolute path, not cargo");
        assert_eq!(&argv[argv.len() - 2..], ["fetch", "db"]);
        let mp = argv.iter().position(|a| a == "--manifest-path").unwrap();
        assert_eq!(&argv[mp + 1], &format!("{}/Cargo.toml", stub.display()));
        // HOME, TMPDIR and PATH only: no cargo home, nothing of the repo's environment.
        let env: Vec<(&str, &str)> = p.env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        assert_eq!(env, [("HOME", "/home/agent"), ("TMPDIR", "/tmp"), ("PATH", "/usr/bin:/bin")]);
        // /tmp is empty for it, and the stub and the binary are read-only binds.
        assert!(p.mounts.contains(&Mount::Tmpfs("/tmp".into())));
        assert!(p.mounts.contains(&Mount::Ro { src: stub.clone(), dst: stub }));
        let _ = v;
    }
}
