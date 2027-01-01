//! `gshank.toml`: build facts only. Policy, gating and targets never come from a repo.
//!
//! ```toml
//! [project]
//! name = "notes"
//!
//! [build]
//! steps = [
//!   { cargo = "build", args = ["--release"] },
//!   { test = "nextest" },
//!   { run = "scripts/extra-check.sh", timeout = 300 },
//! ]
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

/// Default per-step timeout in seconds.
pub const DEFAULT_TIMEOUT_S: u64 = 900;

/// Cargo subcommands a `cargo` step may run. `test` is left out on purpose: tests
/// run through the built-in nextest step, which gives per-test results.
pub const CARGO_SUBCOMMANDS: &[&str] = &["build", "check", "clippy", "doc"];

#[derive(Debug, Clone, PartialEq)]
pub struct Config {
    pub project_name: Option<String>,
    pub release_tags: Option<String>,
    /// `[project] heavy = true`: this project's checks take the machine-wide heavy
    /// lock (root's `/var/lib/machine-lock/heavy`) so they never collide with the Windows VM.
    pub heavy: bool,
    pub steps: Vec<Step>,
    pub release: Release,
    pub deploy: Deploy,
}

/// What a release ships (`[release]`): binaries built with `cargo build --release`, repo
/// paths copied as they are, and third-party files fetched from the internet (deploy-model
/// §2 "Fetched"). `deploy/` is always included when it exists.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Release {
    pub binaries: Vec<String>,
    pub include: Vec<String>,
    pub fetch: Vec<FetchEntry>,
    /// Root files (`[[root]]` in gshank.toml, docs/apply-root.md): installed only through
    /// `gshank-apply-root` on the machine, after the approver approves.
    pub root: Vec<RootSpec>,
    /// What the build is for (`[release] target`): the build host's own when absent.
    pub target: Option<String>,
    /// A Windows release's own build and test commands (docs/windows-builds.md):
    /// argv lists run from a writable copy of the tree. Empty for every other target.
    pub build: Vec<String>,
    pub test: Vec<String>,
}

/// The build targets a release may name (`[release] target`): the build host's own, and mon1's
/// (aarch64, Debian 12's glibc 2.36), in cargo-zigbuild's triple-with-version form.
pub const TARGET_X86_64: &str = "x86_64-unknown-linux-gnu";
pub const TARGET_AARCH64: &str = "aarch64-unknown-linux-gnu.2.36";
/// Windows: built by the project's own `[release] build` command through cargo-xwin.
pub const TARGET_WINDOWS: &str = "x86_64-pc-windows-msvc";
pub const RELEASE_TARGETS: &[&str] = &[TARGET_X86_64, TARGET_AARCH64, TARGET_WINDOWS];

/// The most entries in a `[release] build` or `test` command, and the longest entry.
pub const ARGV_MAX: usize = 32;
pub const ARGV_ITEM_MAX: usize = 256;

/// A `[release] build` or `test` command: 1 to ARGV_MAX entries of 1 to ARGV_ITEM_MAX
/// printable ASCII characters. The program is a bare name (looked up on the build's PATH)
/// or a path inside the tree: relative, with no `..` and no `.` component.
fn check_argv(what: &str, argv: &[String]) -> Result<()> {
    let Some(prog) = argv.first() else { bail!("[release] {what} is empty") };
    if argv.len() > ARGV_MAX {
        bail!("[release] {what} has more than {ARGV_MAX} entries");
    }
    for a in argv {
        if a.is_empty() || a.len() > ARGV_ITEM_MAX || !a.bytes().all(|b| (0x20..0x7f).contains(&b)) {
            bail!("[release] {what}: each entry is 1 to {ARGV_ITEM_MAX} printable ASCII characters");
        }
    }
    if prog.starts_with('/') || prog.split('/').any(|c| c.is_empty() || c == "." || c == "..") {
        bail!("[release] {what}: the program {prog:?} must be a bare name or a relative path inside the tree, with no '.' or '..'");
    }
    Ok(())
}

/// `[release] target`: only the listed values are allowed. Checked when parsing
/// `gshank.toml` and again when the server reads `release.json` back.
pub fn check_target(t: &str) -> Result<()> {
    if !RELEASE_TARGETS.contains(&t) {
        bail!("[release] target = {t:?} is not allowed; the allowed targets are {RELEASE_TARGETS:?}");
    }
    Ok(())
}

/// One `[[root]]` entry: a repo file (`src`) and where root installs it on the machine
/// (`dest`). The machine's envs.toml decides whether `dest` is allowed; here only its shape
/// is checked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootSpec {
    pub src: String,
    pub dest: String,
}

/// The most `[[root]]` entries a release may have.
pub const ROOT_MAX_ENTRIES: usize = 32;

impl Release {
    /// The `[[root]]` list's shape: at most `ROOT_MAX_ENTRIES`; each `src` a plain
    /// repo-relative path (parts not empty, not `.` or `..`, no leading `-`, no NUL or
    /// newline, at most 200 bytes in all); each `dest` absolute, made of plain parts of
    /// letters, digits, `.`, `_`, `-` and `@` (no `.` or `..` part, no empty part, no trailing `/`), at
    /// most 200 bytes; no `dest` twice. An error names the entry (1-based) and what is
    /// wrong.
    pub fn check_root(&self) -> Result<()> {
        if self.root.len() > ROOT_MAX_ENTRIES {
            bail!("[[root]] has at most {ROOT_MAX_ENTRIES} entries");
        }
        let mut seen = BTreeSet::new();
        for (i, r) in self.root.iter().enumerate() {
            let n = i + 1;
            check_root_src(&r.src, n)?;
            check_root_dest(&r.dest, n)?;
            if !seen.insert(&r.dest) {
                bail!("[[root]] entry {n}: two entries install to the same place, {}", r.dest);
            }
        }
        Ok(())
    }
}

/// A root file's `src`: a plain repo-relative path (parts not empty, not `.` or `..`, no
/// leading `-`, no NUL or newline), at most 200 bytes in all.
fn check_root_src(src: &str, n: usize) -> Result<()> {
    if src.len() > 200 {
        bail!("[[root]] entry {n} src is longer than 200 bytes");
    }
    if src.bytes().any(|b| b == 0 || b == b'\n') {
        bail!("[[root]] entry {n} src = {src:?} may not contain a NUL or newline");
    }
    if src.is_empty() || src.starts_with('/') || src.starts_with(':') || src.split('/').any(|p| p.is_empty() || p == "." || p == ".." || p.starts_with('-')) {
        bail!("[[root]] entry {n} src = {src:?} must be a plain repo-relative path");
    }
    Ok(())
}

/// A root file's `dest`: absolute, made of plain parts of letters, digits, `.`, `_`, `-`
/// and `@`, no `.` or `..` part, no empty part, no trailing `/`, at most 200 bytes.
fn check_root_dest(dest: &str, n: usize) -> Result<()> {
    if dest.len() > 200 {
        bail!("[[root]] entry {n} dest is longer than 200 bytes");
    }
    if !dest.starts_with('/') {
        bail!("[[root]] entry {n} dest = {dest:?} must be an absolute path");
    }
    if dest.ends_with('/') {
        bail!("[[root]] entry {n} dest = {dest:?} must not end with /");
    }
    for part in dest[1..].split('/') {
        if part.is_empty() || part == "." || part == ".." || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-@".contains(&b)) {
            bail!("[[root]] entry {n} dest = {dest:?} must be an absolute path of plain parts (letters, digits, . _ - @)");
        }
    }
    Ok(())
}

/// One `[[release.fetch]]` entry: a third-party file the release needs, pinned by its
/// sha256. The server downloads it after the build (into a folder it chose) and the package
/// step places it at `to` inside the release. When upstream signs its checksums, the
/// `checksums_url`, `checksums_sig_url` and `signed_by` fields (all three or none) ask the
/// server to check that signature, against a key named by `signed_by` in the server's own
/// settings — never a key in the repo.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FetchEntry {
    pub url: String,
    pub sha256: String,
    pub to: String,
    /// Upstream's checksums file, e.g. `…/authelia-v4.39.0-checksums.sha256`. All three
    /// signature fields, or none.
    pub checksums_url: Option<String>,
    /// The detached signature of the checksums file.
    pub checksums_sig_url: Option<String>,
    /// The name of the key in the server's `[build] fetch_keys` that signed it.
    pub signed_by: Option<String>,
    /// The download is gzip: it is unpacked (capped like the download) and the result must
    /// have this sha256; the unpacked file is what ships at `to`. `sha256` stays
    /// the download's own, as upstream (and its signed checksums) give it.
    #[serde(default)]
    pub gunzip_sha256: Option<String>,
    /// `"build"`: downloaded before the build, into the folder named by the build's
    /// `DOWNLOADS`, under `to` (a bare file name); it doesn't ship. Absent: after the build,
    /// into the release at `to`, as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<String>,
}

impl FetchEntry {
    pub fn at_build(&self) -> bool {
        self.when.as_deref() == Some("build")
    }
}

/// One file in a stored release: its path in the artifact, sha256 and size, so a pin
/// or a root copy needs no read of the store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileHash {
    pub path: String,
    pub sha256: String,
    pub size: u64,
}

/// What a release actually fetched, stored with the build for the approval page:
/// where the file went, where it came from, and its size.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchRecord {
    pub to: String,
    pub url: String,
    pub sha256: String,
    /// The file's size in bytes.
    pub size: u64,
    /// The `signed_by` key name, when the server checked upstream's signature for it
    /// (records written before signature checks have none).
    #[serde(default)]
    pub signed_by: Option<String>,
    /// For a gzip download, the downloaded file's sha256; `sha256` is then the unpacked
    /// file's, the one that ships.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packed_sha256: Option<String>,
}

/// The most `[[release.fetch]]` entries a release may declare, and the longest URL.
pub const FETCH_MAX_ENTRIES: usize = 20;
pub const FETCH_URL_MAX: usize = 512;

/// What a release tells the approver (`[deploy]`): that it changes stored data, and what a
/// rollback would lose, plus the notes the approver must know (deploy-model §6 red flags).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Deploy {
    /// One line, at most 200 chars. Present means this release migrates stored data, and the
    /// text says what a rollback would lose.
    pub migrations: Option<String>,
    /// At most 5 lines, 200 chars each.
    pub notes: Vec<String>,
}

/// The most chars a `[deploy]` line may hold, and the most notes.
pub const DEPLOY_LINE_MAX: usize = 200;
pub const DEPLOY_NOTES_MAX: usize = 5;

/// One `[deploy]` line: not empty, one line, no control characters, at most 200 chars.
fn deploy_line_ok(what: &str, s: &str) -> Result<()> {
    if s.is_empty() {
        bail!("[deploy] {what} is empty; give it a line of text or remove it");
    }
    if s.chars().any(|c| c.is_control()) {
        bail!("[deploy] {what} must be one line with no control characters");
    }
    // Invisible format characters (zero-width spaces, direction reorders, …) pass through a
    // terminal, an agent and the web page and can hide the rest of the line: refused.
    if s.chars().any(crate::text::is_invisible) {
        bail!("[deploy] {what} contains invisible format characters (zero-width spaces, reorders, …)");
    }
    if s.chars().count() > DEPLOY_LINE_MAX {
        bail!("[deploy] {what} is longer than {DEPLOY_LINE_MAX} characters");
    }
    Ok(())
}

impl Release {
    /// Check the fetch list against the rest of the release. Used when parsing
    /// `gshank.toml` and again when the server reads `release.json` back (which the export
    /// job's user wrote) — before anything is downloaded — so the list the server acts on is
    /// checked the same way gshank.toml is.
    /// `[release] build` and `test`: required (build) and allowed only for Windows.
    pub fn check_commands(&self) -> Result<()> {
        if self.target.as_deref() == Some(TARGET_WINDOWS) {
            check_argv("build", &self.build)?;
            if !self.test.is_empty() {
                check_argv("test", &self.test)?;
            }
        } else if !self.build.is_empty() || !self.test.is_empty() {
            bail!("[release] build and test are only for target = \"{TARGET_WINDOWS}\"");
        }
        Ok(())
    }

    pub fn check_fetch(&self) -> Result<()> {
        if self.fetch.len() > FETCH_MAX_ENTRIES {
            bail!("[release] fetch has at most {FETCH_MAX_ENTRIES} entries");
        }
        let mut seen = BTreeSet::new();
        for e in &self.fetch {
            check_fetch_url(&e.url)?;
            check_fetch_signature(e)?;
            let hex64 = |s: &str| s.len() == 64 && s.bytes().all(|b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
            if !hex64(&e.sha256) {
                bail!("[release] fetch {url}: sha256 must be 64 lowercase hex characters", url = e.url);
            }
            if e.gunzip_sha256.as_deref().is_some_and(|g| !hex64(g)) {
                bail!("[release] fetch {url}: gunzip_sha256 must be 64 lowercase hex characters", url = e.url);
            }
            match e.when.as_deref() {
                None => {}
                Some("build") => {
                    if self.target.as_deref() != Some(TARGET_WINDOWS) {
                        bail!("[release] fetch {url}: when = \"build\" is only for target = \"{TARGET_WINDOWS}\"", url = e.url);
                    }
                    if e.signed_by.is_some() || e.gunzip_sha256.is_some() {
                        bail!("[release] fetch {url}: with when = \"build\", no signature or gunzip fields", url = e.url);
                    }
                    if e.to.contains('/') || e.to == "." || e.to == ".." {
                        bail!("[release] fetch {url}: with when = \"build\", to is a bare file name", url = e.url);
                    }
                }
                Some(w) => bail!("[release] fetch {url}: when = {w:?}; the only value is \"build\"", url = e.url),
            }
            check_fetch_path(&e.to)?;
            if !e.at_build() && (self.binaries.contains(&e.to) || self.include.contains(&e.to)) {
                bail!("[release] fetch {to} collides with a binary or an include path", to = e.to);
            }
            if !seen.insert((e.at_build(), &e.to)) {
                bail!("[release] fetch: two entries write to {to}", to = e.to);
            }
        }
        Ok(())
    }
}

/// A host a fetched file may come from, by its shape alone (which hosts are allowed is the
/// server's list): a plain DNS name of at least two labels, each 1–63 of `a-z`, `0-9` and
/// `-` (any case), not starting or ending with `-`; at most 253 characters; no trailing dot;
/// never an IP address in any spelling (a last label that is all digits, or hex like `0x7f`);
/// never `localhost` or a name under `.localhost`, `.local` or `.lan`. The error says why.
pub fn dns_name_ok(host: &str) -> std::result::Result<(), String> {
    // `to_ascii_lowercase`: never `to_lowercase`, which would turn a Unicode letter into an
    // ASCII one (the Kelvin sign becomes `k`) and let non-ASCII names slip through.
    let name = host.to_ascii_lowercase();
    if !name.is_ascii() {
        return Err("has a non-ASCII character".into());
    }
    if name.len() > 253 {
        return Err("is longer than 253 characters".into());
    }
    let labels: Vec<&str> = name.split('.').collect();
    if labels.len() < 2 {
        return Err("is not a name: it has fewer than two labels".into());
    }
    for l in &labels {
        if l.is_empty() {
            return Err("has an empty label".into());
        }
        if l.len() > 63 {
            return Err("has a label longer than 63 characters".into());
        }
        if l.starts_with('-') || l.ends_with('-') || !l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
            return Err(format!("has a label {l:?} that is not 1-63 of a-z, 0-9 and -"));
        }
    }
    let last = labels.last().expect("checked above: the name has at least two labels");
    if last.bytes().all(|b| b.is_ascii_digit()) || last.starts_with("0x") {
        return Err("looks like an IP address".into());
    }
    if labels.contains(&"localhost") {
        return Err("is localhost".into());
    }
    if name.ends_with(".local") {
        return Err("is a .local name".into());
    }
    if name.ends_with(".lan") {
        return Err("is a .lan name".into());
    }
    Ok(())
}

/// The URL a release may fetch from: https only, at most 512 chars, no user name, no IP
/// address. (Which hosts may serve is the server's policy, not the repo's.)
fn check_fetch_url(url: &str) -> Result<()> {
    if url.len() > FETCH_URL_MAX {
        bail!("[release] fetch URL is longer than {FETCH_URL_MAX} characters");
    }
    if !url.is_ascii() || url.chars().any(|c| c.is_control()) {
        bail!("[release] fetch URL must be plain ASCII with no control characters");
    }
    let rest = url.strip_prefix("https://").ok_or_else(|| anyhow::anyhow!("[release] fetch URL must be https (got {url:?})"))?;
    let auth = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if auth.contains('@') {
        bail!("[release] fetch URL must not contain a user name");
    }
    let (host, port) = match auth.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (auth, None),
    };
    if host.is_empty() || host.contains(':') || host.starts_with('[') || host.parse::<std::net::IpAddr>().is_ok() {
        bail!("[release] fetch URL must not be an IP address");
    }
    if let Err(r) = dns_name_ok(host) {
        bail!("[release] fetch URL host {host:?} is not allowed: {r}");
    }
    if port.is_some_and(|p| !p.bytes().all(|b| b.is_ascii_digit()) || p.parse::<u16>().is_err()) {
        bail!("[release] fetch URL has an invalid port");
    }
    Ok(())
}

/// The three signature fields of a fetch entry: all or none; the checksums URLs go through
/// the same shape checks as `url`, and the key name is the name of a key in the server's
/// own settings (the server checks it is actually there when it builds).
fn check_fetch_signature(e: &FetchEntry) -> Result<()> {
    let set = |f: &Option<String>| f.is_some();
    if set(&e.checksums_url) || set(&e.checksums_sig_url) || set(&e.signed_by) {
        if !(set(&e.checksums_url) && set(&e.checksums_sig_url) && set(&e.signed_by)) {
            bail!("[release] fetch {} needs all three of checksums_url, checksums_sig_url and signed_by, or none", e.url);
        }
        check_fetch_url(e.checksums_url.as_ref().expect("checked above: all three signature fields are set"))?;
        check_fetch_url(e.checksums_sig_url.as_ref().expect("checked above: all three signature fields are set"))?;
        let k = e.signed_by.as_ref().expect("checked above: all three signature fields are set");
        if k.is_empty() || k.chars().count() > 64 || !k.bytes().all(|b: u8| b.is_ascii_alphanumeric() || b"._-".contains(&b)) {
            bail!("[release] fetch {} signed_by = {:?} must be 1-64 of letters, digits, . _ -", e.url, k);
        }
    }
    Ok(())
}

/// Where a fetched file goes inside the release: a plain repo-style relative path, and
/// never where the machine runs its own code. `deploy` (and `deploy/…`) holds the install
/// and health scripts the receiver runs, and `bin` (and `bin/…`) holds the release's own
/// binaries — a downloaded file must not take either's place. `deployment`, `binaries`,
/// `bin.old` and the like are ordinary names and stay allowed.
fn check_fetch_path(to: &str) -> Result<()> {
    if to.is_empty() || to.starts_with('/') || to.starts_with(':') {
        // Its own message (the loop below also catches the empty and leading-'/' cases),
        // still plain relative path wording.
        bail!("[release] fetch to = {to:?} must not be empty, absolute or start with ':' — it must be a plain relative path");
    }
    if to.chars().any(|c| c.is_control() || matches!(c, '*' | '?' | '[' | '\\' | '|')) {
        bail!("[release] fetch to = {to:?} must be a plain relative path");
    }
    for comp in to.split('/') {
        if comp.is_empty() || comp == "." || comp == ".." || comp.starts_with('-') {
            // A component starting with '-' is what `package::plain()` refuses, so such a
            // release fails at parse, not after downloading.
            bail!("[release] fetch to = {to:?} must be a plain relative path");
        }
    }
    if to == "deploy" || to.starts_with("deploy/") || to == "bin" || to.starts_with("bin/") {
        bail!("[release] fetch to = {to:?} can't land in deploy/ or bin/ (those hold the machine's own scripts and binaries)");
    }
    Ok(())
}

impl Deploy {
    /// Check a migration line and notes. Used when parsing `gshank.toml` and again when the
    /// server reads `release.json` back (which the build job's user wrote).
    pub fn check(migrations: Option<&str>, notes: &[String]) -> Result<()> {
        if let Some(m) = migrations {
            deploy_line_ok("migrations", m)?;
        }
        if notes.len() > DEPLOY_NOTES_MAX {
            bail!("[deploy] notes has at most {DEPLOY_NOTES_MAX} lines");
        }
        for (i, n) in notes.iter().enumerate() {
            deploy_line_ok(&format!("notes line {}", i + 1), n)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Step {
    pub kind: StepKind,
    pub args: Vec<String>,
    pub timeout_s: u64,
    pub env: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum StepKind {
    /// A cargo subcommand; Greenshank adds `--locked` and JSON output.
    Cargo(String),
    /// The built-in test runner (only `nextest`).
    Test(String),
    /// `cargo fmt --all --check`: no `--locked`, no JSON output.
    Fmt,
    /// `cargo deny --locked check`.
    Deny,
    /// A shell command run with `sh -c`; its output is only tailed.
    Run(String),
}

impl StepKind {
    /// Short label for messages, e.g. `cargo build`, `nextest`, `scripts/x.sh`.
    pub fn label(&self) -> String {
        match self {
            StepKind::Cargo(sub) => format!("cargo {sub}"),
            StepKind::Test(r) => r.clone(),
            StepKind::Fmt => "cargo fmt".into(),
            StepKind::Deny => "cargo deny".into(),
            StepKind::Run(cmd) => cmd.clone(),
        }
    }

    pub fn kind_name(&self) -> &'static str {
        match self {
            StepKind::Cargo(_) => "cargo",
            StepKind::Test(_) => "test",
            StepKind::Fmt => "fmt",
            StepKind::Deny => "deny",
            StepKind::Run(_) => "run",
        }
    }
}

/// The check's cache key, steps part (design §1): the lowercase hex SHA-256 of the
/// resolved step list, in order. Each step contributes its kind, its command arguments,
/// its environment (by key, so the order a file writes it in does not matter) and its
/// timeout. Every field is length-prefixed, so a change in one field cannot collide with
/// a change in another, and the `Debug` form is never hashed.
pub fn steps_hash(steps: &[Step]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    for s in steps {
        let mut buf = Vec::new();
        let mut put = |b: &[u8]| {
            buf.extend_from_slice(&(b.len() as u64).to_be_bytes());
            buf.extend_from_slice(b);
        };
        let value = match &s.kind {
            StepKind::Cargo(x) => x.as_str(),
            StepKind::Test(x) => x.as_str(),
            StepKind::Fmt => "",
            StepKind::Deny => "",
            StepKind::Run(x) => x.as_str(),
        };
        put(s.kind.kind_name().as_bytes());
        put(value.as_bytes());
        // The counts too, so an argument can never be read as an env pair, or the reverse.
        put(&(s.args.len() as u64).to_be_bytes());
        for a in &s.args {
            put(a.as_bytes());
        }
        put(&(s.env.len() as u64).to_be_bytes());
        for (k, v) in &s.env {
            put(k.as_bytes());
            put(v.as_bytes());
        }
        put(&s.timeout_s.to_be_bytes());
        h.update(&buf);
    }
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// The run's full cache key (design §1, "The cache key"): `steps_hash`, unless
/// `RUSTUP_TOOLCHAIN` overrides the committed `rust-toolchain.toml`, in which case a hash
/// that also names the toolchain — a pass made with another toolchain is never a cache hit.
/// The toolchain is framed the way `steps_hash` frames its fields (length-prefixed),
/// with a 0 byte between the fields.
pub fn cache_hash(steps: &[Step], toolchain: Option<&str>) -> String {
    let Some(tc) = toolchain.filter(|t| !t.is_empty()) else {
        return steps_hash(steps);
    };
    use sha2::{Digest, Sha256};
    let base = steps_hash(steps);
    let mut buf = Vec::new();
    buf.extend_from_slice(&(base.len() as u64).to_be_bytes());
    buf.extend_from_slice(base.as_bytes());
    buf.push(0);
    buf.extend_from_slice(&(tc.len() as u64).to_be_bytes());
    buf.extend_from_slice(tc.as_bytes());
    let mut h = Sha256::new();
    h.update(&buf);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// A word of a check step that may name a repo file (docs/cedar-releases.md §2): `path` is
/// relative, of plain components; `strong` when it looks like a path even if nothing is there
/// (a `/`, a script's extension, or written `./x`), so adding that file later changes the
/// fingerprint. A weak word counts only if it names something in the tree.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RunWord {
    pub path: String,
    pub strong: bool,
}

/// The words of each check step's `run` command and env values that may name a repo file
/// (docs/cedar-releases.md §2), one list per step, so a script's body is part of what defines
/// passing. Split on whitespace, quotes and shell operators (`; & | < > ( ) \` =`); a leading
/// `./`, `$PWD/` or `${PWD}/` taken off; `.` and empty components dropped. A word holding any
/// other shell syntax, a `..`, or starting with `-` or `/` is no repo path. What this can't see
/// (a script calling another, `make`, a path built at run time) is the diff reader's (§7).
pub fn run_step_words(steps: &[Step]) -> Vec<Vec<RunWord>> {
    const EXT: [&str; 12] = [".sh", ".bash", ".zsh", ".py", ".pl", ".rb", ".js", ".mjs", ".cjs", ".ts", ".ps1", ".mk"];
    let mut out = vec![];
    for s in steps {
        let mut texts: Vec<&str> = s.env.values().map(String::as_str).collect();
        if let StepKind::Run(cmd) = &s.kind {
            texts.push(cmd);
        }
        let mut words = std::collections::BTreeSet::new();
        for t in texts {
            for w in t.split(|c: char| c.is_ascii_whitespace() || "'\";&|<>()`=".contains(c)) {
                let (w, dot) = match w.strip_prefix("./") {
                    Some(r) => (r, true),
                    None => (w.strip_prefix("${PWD}/").or_else(|| w.strip_prefix("$PWD/")).unwrap_or(w), false),
                };
                if w.is_empty() || w.len() > 4096 || w.starts_with('-') || w.starts_with('/') {
                    continue;
                }
                if w.chars().any(|c| c.is_control() || "$*?[]{}~\\!#".contains(c)) {
                    continue;
                }
                let parts: Vec<&str> = w.split('/').filter(|p| !p.is_empty() && *p != ".").collect();
                if parts.is_empty() || parts.contains(&"..") {
                    continue;
                }
                let path = parts.join("/");
                let strong = dot || parts.len() > 1 || EXT.iter().any(|e| path.ends_with(e));
                words.insert(RunWord { path, strong });
            }
        }
        out.push(words.into_iter().collect());
    }
    out
}

/// What defines passing, as one sha256 (docs/cedar-releases.md §2): the check steps'
/// [`steps_hash`] and each path a [`run_step_words`] word reaches in the tree, with what it is
/// there: `file <sha256>`, `folder <sha256 of its sorted listing>` or `absent`. Framed as `steps_hash` frames
/// its fields, under a version label, so no two inputs share a hash.
pub fn check_fingerprint(steps_hash: &str, scripts: &[(String, String)]) -> String {
    use sha2::{Digest, Sha256};
    let mut buf = Vec::new();
    let mut put = |b: &[u8]| {
        buf.extend_from_slice(&(b.len() as u64).to_be_bytes());
        buf.extend_from_slice(b);
    };
    put(b"gshank check fingerprint 1");
    put(steps_hash.as_bytes());
    put(&(scripts.len() as u64).to_be_bytes());
    for (path, what) in scripts {
        put(path.as_bytes());
        put(what.as_bytes());
    }
    Sha256::digest(&buf).iter().map(|b| format!("{b:02x}")).collect()
}

/// A sandboxed check's cache key (design "Wiring"): the steps and the configured
/// toolchain, marked as sandboxed, so it never equals an unsandboxed run's [`cache_hash`]
/// and a pass of one never counts for the other.
pub fn sandbox_cache_hash(steps: &[Step], toolchain: &str) -> String {
    use sha2::{Digest, Sha256};
    let base = steps_hash(steps);
    let mut buf = b"gshank-sandbox/1\0".to_vec();
    for part in [base.as_str(), toolchain] {
        buf.extend_from_slice(&(part.len() as u64).to_be_bytes());
        buf.extend_from_slice(part.as_bytes());
    }
    let mut h = Sha256::new();
    h.update(&buf);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

// --- On-disk shape ---------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    project: Option<RawProject>,
    build: Option<RawBuild>,
    release: Option<RawRelease>,
    deploy: Option<RawDeploy>,
    #[serde(default)]
    root: Vec<RootSpec>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDeploy {
    migrations: Option<String>,
    #[serde(default)]
    notes: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRelease {
    #[serde(default)]
    binaries: Vec<String>,
    #[serde(default)]
    include: Vec<String>,
    #[serde(default)]
    fetch: Vec<RawFetch>,
    target: Option<String>,
    #[serde(default)]
    build: Vec<String>,
    #[serde(default)]
    test: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFetch {
    url: String,
    sha256: String,
    to: String,
    #[serde(default)]
    checksums_url: Option<String>,
    #[serde(default)]
    checksums_sig_url: Option<String>,
    #[serde(default)]
    signed_by: Option<String>,
    #[serde(default)]
    gunzip_sha256: Option<String>,
    #[serde(default)]
    when: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProject {
    name: Option<String>,
    release_tags: Option<String>,
    #[serde(default)]
    heavy: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBuild {
    steps: Option<Vec<RawStep>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawStep {
    cargo: Option<String>,
    test: Option<String>,
    run: Option<String>,
    fmt: Option<String>,
    deny: Option<String>,
    #[serde(default)]
    args: Vec<String>,
    timeout: Option<u64>,
    #[serde(default)]
    env: BTreeMap<String, String>,
}

impl Config {
    /// The steps used when a repo has no `gshank.toml`: build, then test.
    pub fn default_steps() -> Vec<Step> {
        vec![
            Step { kind: StepKind::Cargo("build".into()), args: vec![], timeout_s: DEFAULT_TIMEOUT_S, env: BTreeMap::new() },
            Step { kind: StepKind::Test("nextest".into()), args: vec![], timeout_s: DEFAULT_TIMEOUT_S, env: BTreeMap::new() },
        ]
    }

    /// Load `<dir>/gshank.toml`, or the defaults when there is none.
    pub fn load_from_dir(dir: &Path) -> Result<Config> {
        let path = dir.join("gshank.toml");
        match std::fs::read_to_string(&path) {
            Ok(text) => Config::parse(&text).with_context(|| format!("{} is not valid", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Ok(Config { project_name: None, release_tags: None, heavy: false, steps: Config::default_steps(), release: Release::default(), deploy: Deploy::default() })
            }
            Err(e) => Err(e).with_context(|| format!("cannot read {}", path.display())),
        }
    }

    pub fn parse(text: &str) -> Result<Config> {
        let raw: RawConfig = toml::from_str(text)?;
        let (project_name, release_tags, heavy) = match raw.project {
            Some(p) => (p.name, p.release_tags, p.heavy.unwrap_or(false)),
            None => (None, None, false),
        };
        if let Some(name) = &project_name {
            validate_project_name(name)?;
        }
        let steps = match raw.build.and_then(|b| b.steps) {
            None => Config::default_steps(),
            Some(raw_steps) if raw_steps.is_empty() => bail!("[build] steps is empty; remove it to use the defaults"),
            Some(raw_steps) => raw_steps.into_iter().enumerate().map(|(i, s)| convert_step(s).with_context(|| format!("step {}", i + 1))).collect::<Result<Vec<_>>>()?,
        };
        let mut release = raw
            .release
            .map(|r| Release {
                binaries: r.binaries,
                include: r.include,
                fetch: r
                    .fetch
                    .into_iter()
                    .map(|f| FetchEntry {
                        url: f.url,
                        sha256: f.sha256,
                        to: f.to,
                        checksums_url: f.checksums_url,
                        checksums_sig_url: f.checksums_sig_url,
                        signed_by: f.signed_by,
                        gunzip_sha256: f.gunzip_sha256,
                        when: f.when,
                    })
                    .collect(),
                root: vec![],
                target: r.target,
                build: r.build,
                test: r.test,
            })
            .unwrap_or_default();
        // `[[root]]` sits at the top level of gshank.toml, not under `[release]`, so it is
        // put in after the default: a release with no `[release]` still has its root files.
        release.root = raw.root;
        if let Some(t) = &release.target {
            check_target(t)?;
        }
        release.check_commands()?;
        release.check_fetch()?;
        release.check_root()?;
        let deploy = match raw.deploy {
            Some(d) => {
                Deploy::check(d.migrations.as_deref(), &d.notes)?;
                Deploy { migrations: d.migrations, notes: d.notes }
            }
            None => Deploy::default(),
        };
        Ok(Config { project_name, release_tags, heavy, steps, release, deploy })
    }
}

fn convert_step(s: RawStep) -> Result<Step> {
    let kind = match (s.cargo, s.test, s.run, s.fmt, s.deny) {
        (Some(sub), None, None, None, None) => {
            if !CARGO_SUBCOMMANDS.contains(&sub.as_str()) {
                bail!("cargo = \"{sub}\" is not supported; use one of {} (tests run through test = \"nextest\")", CARGO_SUBCOMMANDS.join(", "));
            }
            StepKind::Cargo(sub)
        }
        (None, Some(runner), None, None, None) => {
            if runner != "nextest" {
                bail!("test = \"{runner}\" is not supported; the only test runner is \"nextest\"");
            }
            StepKind::Test(runner)
        }
        (None, None, Some(cmd), None, None) => {
            if cmd.trim().is_empty() {
                bail!("run = \"\" is empty");
            }
            if !s.args.is_empty() {
                bail!("a run step takes no args; put them in the command");
            }
            StepKind::Run(cmd)
        }
        (None, None, None, Some(v), None) => {
            if v != "check" {
                bail!("fmt = \"{v}\" is not supported; the only fmt step is fmt = \"check\"");
            }
            StepKind::Fmt
        }
        (None, None, None, None, Some(v)) => {
            if v != "check" {
                bail!("deny = \"{v}\" is not supported; the only deny step is deny = \"check\"");
            }
            StepKind::Deny
        }
        _ => bail!("each step needs exactly one of cargo, test, run, fmt or deny"),
    };
    if matches!(kind, StepKind::Fmt | StepKind::Deny) && !s.args.is_empty() {
        bail!("a {kind} step takes no args", kind = kind.kind_name());
    }
    let timeout_s = s.timeout.unwrap_or(DEFAULT_TIMEOUT_S);
    if timeout_s == 0 {
        bail!("timeout must be more than 0 seconds");
    }
    for key in s.env.keys() {
        if key.is_empty() || key.contains('=') || key.contains('\0') {
            bail!("env key {key:?} is not a valid variable name");
        }
    }
    Ok(Step { kind, args: s.args, timeout_s, env: s.env })
}

/// Project names become directory names, so keep them plain.
pub fn validate_project_name(name: &str) -> Result<()> {
    let ok = !name.is_empty() && name.len() <= 64 && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') && !name.starts_with('-');
    if !ok {
        bail!("project name {name:?} must be 1-64 letters, digits, '-' or '_'");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn step(kind: StepKind, args: &[&str], env: &[(&str, &str)], timeout: u64) -> Step {
        Step { kind, args: args.iter().map(|s| s.to_string()).collect(), timeout_s: timeout, env: env.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect() }
    }

    #[test]
    fn run_steps_name_their_scripts_and_the_fingerprint_sees_them() {
        let steps = vec![
            step(StepKind::Run("bash ./scripts/check.sh --fast 'tools/lint.py' \"x y\"".into()), &[], &[], 60),
            step(StepKind::Run("sh -c 'echo $HOME' && scripts/a/../b.sh /etc/x.sh -v.sh FOO=bar.sh run.sh".into()), &[], &[], 60),
            step(StepKind::Fmt, &[], &[], 60),
            step(
                StepKind::Run("scripts/a.sh; x.sh&&(scripts//y.sh)>log; sh<scripts/./z.sh --script=s/w.sh \"$PWD/p/q.sh\" ./check tests/ cd".into()),
                &[],
                &[("BASH_ENV", "scripts/pre.sh")],
                60,
            ),
        ];
        let w = |p: &str, strong: bool| RunWord { path: p.into(), strong };
        let words = run_step_words(&steps);
        assert_eq!(words[0], [w("bash", false), w("scripts/check.sh", true), w("tools/lint.py", true), w("x", false), w("y", false)]);
        assert_eq!(words[1], [w("FOO", false), w("bar.sh", true), w("echo", false), w("run.sh", true), w("sh", false)]);
        assert!(words[2].is_empty());
        let names: Vec<&str> = words[3].iter().map(|x| x.path.as_str()).collect();
        for p in ["scripts/a.sh", "x.sh", "scripts/y.sh", "log", "scripts/z.sh", "s/w.sh", "p/q.sh", "check", "tests", "cd", "scripts/pre.sh"] {
            assert!(names.contains(&p), "{p} in {names:?}");
        }
        assert!(words[3].contains(&w("check", true)) && words[3].contains(&w("tests", false)));
        let h = steps_hash(&steps);
        let one = [("scripts/check.sh".to_string(), "a".repeat(64))];
        let fp = check_fingerprint(&h, &one);
        assert_eq!(fp.len(), 64);
        assert_eq!(fp, check_fingerprint(&h, &one));
        assert_ne!(fp, check_fingerprint(&h, &[("scripts/check.sh".to_string(), "b".repeat(64))]));
        assert_ne!(fp, check_fingerprint(&h, &[("scripts/check.sh".to_string(), "absent".into())]));
        assert_ne!(fp, check_fingerprint(&h, &[]));
        assert_ne!(fp, check_fingerprint(&steps_hash(&steps[..3]), &one));
        // The framing: a path can't run into its value.
        assert_ne!(check_fingerprint(&h, &[("ab".into(), "c".into())]), check_fingerprint(&h, &[("a".into(), "bc".into())]));
    }

    #[test]
    fn steps_hash_is_stable_and_sensitive() {
        let a = vec![
            step(StepKind::Cargo("build".into()), &["--release"], &[("B", "2"), ("A", "1")], 120),
            step(StepKind::Test("nextest".into()), &[], &[], DEFAULT_TIMEOUT_S),
            step(StepKind::Run("scripts/x.sh".into()), &[], &[("FOO", "bar")], 300),
        ];
        assert_eq!(steps_hash(&a), steps_hash(&a), "the same steps give the same hash");
        let mut b = a.clone();
        b[0].args = vec!["--debug".into()];
        assert_ne!(steps_hash(&a), steps_hash(&b), "a changed argument changes it");
        let mut b = a.clone();
        b[2].env.insert("FOO".into(), "baz".into());
        assert_ne!(steps_hash(&a), steps_hash(&b), "a changed env value changes it");
        let mut b = a.clone();
        b[1].timeout_s = 60;
        assert_ne!(steps_hash(&a), steps_hash(&b), "a changed timeout changes it");
        let mut b = a.clone();
        b.reverse();
        assert_ne!(steps_hash(&a), steps_hash(&b), "a changed order changes it");
        let mut b = a.clone();
        b[0].kind = StepKind::Cargo("check".into());
        assert_ne!(steps_hash(&a), steps_hash(&b), "a changed kind changes it");
        // The env map is keyed, so the order a file writes it in does not matter.
        let env_order = vec![step(StepKind::Run("x".into()), &[], &[("A", "1"), ("B", "2")], 120)];
        let env_order2 = vec![step(StepKind::Run("x".into()), &[], &[("B", "2"), ("A", "1")], 120)];
        assert_eq!(steps_hash(&env_order), steps_hash(&env_order2), "env order does not change it");
        // Length prefixes keep fields apart: the same bytes split differently collide in
        // a naive join, not here.
        let split1 = vec![step(StepKind::Run("ab".into()), &[], &[], 120), step(StepKind::Run("c".into()), &[], &[], 120)];
        let split2 = vec![step(StepKind::Run("a".into()), &[], &[], 120), step(StepKind::Run("bc".into()), &[], &[], 120)];
        assert_ne!(steps_hash(&split1), steps_hash(&split2), "a field boundary is not ambiguous");
        let args_only = vec![step(StepKind::Run("x".into()), &["--a", "K", "V"], &[], 120)];
        let args_env = vec![step(StepKind::Run("x".into()), &["--a"], &[("K", "V")], 120)];
        assert_ne!(steps_hash(&args_only), steps_hash(&args_env), "arguments and env pairs are kept apart");
    }

    #[test]
    fn the_default_steps_have_a_fixed_hash() {
        // Asserted so an accidental change to the hashing (or to the defaults) is seen:
        // the stored cache key would no longer match old runs' hashes.
        assert_eq!(steps_hash(&Config::default_steps()), "95e44f27556c11809a862dce134599b5f0ff545692fa8af152daef1e6db29126");
    }

    #[test]
    fn cache_hash_is_steps_hash_without_a_toolchain() {
        let a = vec![step(StepKind::Cargo("build".into()), &["--release"], &[("A", "1")], 120), step(StepKind::Run("scripts/x.sh".into()), &[], &[], DEFAULT_TIMEOUT_S)];
        assert_eq!(cache_hash(&a, None), steps_hash(&a), "no toolchain: the plain steps_hash");
        assert_eq!(cache_hash(&a, Some("")), steps_hash(&a), "an empty toolchain: the plain steps_hash");
        let one = cache_hash(&a, Some("1.90.0"));
        let two = cache_hash(&a, Some("1.91.0"));
        assert_ne!(one, two, "two toolchains give two different hashes");
        assert_ne!(one, steps_hash(&a), "a toolchain changes the key");
        assert_ne!(two, steps_hash(&a), "a toolchain changes the key");
        assert_eq!(cache_hash(&a, Some("1.90.0")), one, "stable");
        // Different steps with the same toolchain never collide with either plain hash.
        let mut b = a.clone();
        b[0].args = vec!["--debug".into()];
        assert_ne!(cache_hash(&b, Some("1.90.0")), one);
    }

    #[test]
    fn no_file_means_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let c = Config::load_from_dir(dir.path()).unwrap();
        assert_eq!(c.steps, Config::default_steps());
        assert_eq!(c.project_name, None);
    }

    #[test]
    fn parses_all_step_kinds() {
        let c = Config::parse(
            r#"
            [project]
            name = "notes"
            release_tags = "v*"

            [build]
            steps = [
              { cargo = "build", args = ["--release"] },
              { cargo = "clippy", args = ["--", "-D", "warnings"], timeout = 120 },
              { test = "nextest", args = ["--release"] },
              { run = "scripts/extra-check.sh", timeout = 300, env = { FOO = "bar" } },
            ]
            "#,
        )
        .unwrap();
        assert_eq!(c.project_name.as_deref(), Some("notes"));
        assert_eq!(c.steps.len(), 4);
        assert_eq!(c.steps[0].kind, StepKind::Cargo("build".into()));
        assert_eq!(c.steps[0].timeout_s, DEFAULT_TIMEOUT_S);
        assert_eq!(c.steps[1].timeout_s, 120);
        assert_eq!(c.steps[2].kind, StepKind::Test("nextest".into()));
        assert_eq!(c.steps[3].kind, StepKind::Run("scripts/extra-check.sh".into()));
        assert_eq!(c.steps[3].env.get("FOO").map(String::as_str), Some("bar"));
    }

    #[test]
    fn a_release_may_fetch_pinned_third_party_files() {
        let sha = "a".repeat(64);
        let c = Config::parse(&format!(
            r#"[release]
binaries = ["hello"]
include = ["config.json"]

[[release.fetch]]
url = "https://github.com/owner/file/raw/main/lego.json"
sha256 = "{sha}"
to = "etc/lego.json""#
        ))
        .unwrap();
        assert_eq!(c.release.fetch.len(), 1);
        assert_eq!(c.release.fetch[0].to, "etc/lego.json");
        // Exactly the limits are fine.
        let long = format!("https://h.example/{:1<494}", "");
        assert_eq!(long.len(), 512);
        let ok = format!(
            r#"[release]

[[release.fetch]]
url = "{long}"
sha256 = "{sha}"
to = "a""#
        );
        assert!(Config::parse(&ok).is_ok());
        let many = (0..FETCH_MAX_ENTRIES)
            .map(|i| {
                format!(
                    r#"[[release.fetch]]
url = "https://h.example/x{i}"
sha256 = "{sha}"
to = "f{i}""#
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert!(Config::parse(&many).is_ok(), "exactly 20 entries is fine");
        let too_many = (0..FETCH_MAX_ENTRIES + 1)
            .map(|i| {
                format!(
                    r#"[[release.fetch]]
url = "https://h.example/x{i}"
sha256 = "{sha}"
to = "f{i}""#
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        let e = Config::parse(&too_many).unwrap_err().to_string();
        assert!(e.contains("at most 20"), "{e}");
    }

    #[test]
    fn fetch_entries_are_checked() {
        let toml = |url: &str, sha: &str, to: &str| -> String { format!("[release]\n\n[[release.fetch]]\nurl = \"{url}\"\nsha256 = \"{sha}\"\nto = \"{to}\"") };
        let err = |url: &str, sha: &str, to: &str| -> String { Config::parse(&toml(url, sha, to)).unwrap_err().to_string() };
        let good = "a".repeat(64);
        let dest = "etc/x";
        assert!(Config::parse(&toml("https://github.com/o/r/file", &good, "etc/x.json")).is_ok());
        assert!(err("http://github.com/o/r/file", &good, dest).contains("https"), "http is refused");
        assert!(err("https://user:pw@github.com/o", &good, dest).contains("user name"));
        assert!(err("https://1.2.3.4/o", &good, dest).contains("IP"));
        assert!(err("https://[::1]/o", &good, dest).contains("IP"));
        let e2 = err("https://example.com/x\\u0007", &good, dest);
        assert!(e2.contains("control"), "{e2}");
        assert!(err(&format!("https://h.example/{}", "x".repeat(505)), &good, dest).contains("longer than"));
        assert!(err("https://h.example/x", &"A".repeat(64), dest).contains("sha256"), "uppercase is refused");
        assert!(err("https://h.example/x", &"a".repeat(63), dest).contains("sha256"));
        assert!(err("https://h.example/x", &good, "/etc/x").contains("relative"));
        assert!(err("https://h.example/x", &good, "../x").contains("relative"));
        assert!(err("https://h.example/x", &good, "a//b").contains("relative"));
        assert!(err("https://h.example/x", &good, "a*").contains("relative"));
        // A `to` may not take a binary's or an include path's place.
        let clash = format!("[release]\nbinaries = [\"x.json\"]\ninclude = [\"y.json\"]\n\n[[release.fetch]]\nurl = \"https://h.example/x\"\nsha256 = \"{good}\"\nto = \"x.json\"");
        assert!(Config::parse(&clash).unwrap_err().to_string().contains("collides"));
        let clash2 =
            format!("[release]\nbinaries = [\"x.json\"]\ninclude = [\"y.json\"]\n\n[[release.fetch]]\nurl = \"https://h.example/x\"\nsha256 = \"{good}\"\nto = \"y.json\"");
        assert!(Config::parse(&clash2).unwrap_err().to_string().contains("collides"));
        let twice = format!(
            "[release]\n\n[[release.fetch]]\nurl = \"https://h.example/a\"\nsha256 = \"{good}\"\nto = \"p\"\n\n[[release.fetch]]\nurl = \"https://h.example/b\"\nsha256 = \"{}\"\nto = \"p\"",
            "b".repeat(64)
        );
        assert!(Config::parse(&twice).unwrap_err().to_string().contains("two entries"));
    }

    #[test]
    fn fetch_path_shape_checks_are_tellable_apart() {
        let good = "a".repeat(64);
        let toml = |to: &str| -> String { format!("[release]\n\n[[release.fetch]]\nurl = \"https://h.example/x\"\nsha256 = \"{good}\"\nto = \"{to}\"") };
        let err = |to: &str| -> String { Config::parse(&toml(to)).unwrap_err().to_string() };
        // The first check has its own message, so each condition is told apart from the
        // loop that also catches the first two.
        for to in ["", "/x", ":x"] {
            let e = err(to);
            assert!(e.contains("must not be empty, absolute or start with ':'"), "{to:?}: {e}");
        }
        // A component starting with '-' is what package::plain() refuses: refused, as
        // not a plain relative path. A '-' inside a component is ordinary.
        for to in ["-x", "etc/-x"] {
            let e = err(to);
            assert!(e.contains("relative"), "{to:?}: {e}");
        }
        assert!(Config::parse(&toml("etc/a-b")).is_ok(), "a dash inside a component is fine");
    }

    #[test]
    fn fetch_url_host_and_port_are_checked() {
        let good = "a".repeat(64);
        let toml = |url: &str| -> String { format!("[release]\n\n[[release.fetch]]\nurl = \"{url}\"\nsha256 = \"{good}\"\nto = \"x\"") };
        let err = |url: &str| -> String { Config::parse(&toml(url)).unwrap_err().to_string() };
        // No host at all: the host check sees an empty name and refuses it as an IP.
        assert!(err("https:///x").contains("IP"));
        // Rust's number parser accepts a leading '+', so only the digits check catches it.
        assert!(err("https://h.example:+443/x").contains("invalid port"));
        assert!(err("https://h.example:70000/x").contains("invalid port"));
        assert!(Config::parse(&toml("https://h.example:443/x")).is_ok());
    }

    #[test]
    fn fetch_cannot_land_in_deploy_or_bin() {
        let good = "a".repeat(64);
        let toml = |to: &str| -> String { format!("[release]\n\n[[release.fetch]]\nurl = \"https://h.example/x\"\nsha256 = \"{good}\"\nto = \"{to}\"") };
        let err = |to: &str| -> String { Config::parse(&toml(to)).unwrap_err().to_string() };
        // The machine's own scripts and binaries: refused, and the message names the path.
        for to in ["deploy", "bin", "deploy/install.sh", "deploy/health.sh", "bin/hello"] {
            let e = err(to);
            assert!(e.contains(to), "expected {to:?} in the error for {to:?}: {e}");
        }
        // Ordinary names that merely resemble deploy/bin stay allowed.
        for to in ["deployment/x", "deploy.d/x", "Deploy/x", "bins/x", "bin.old", "share/deploy/x", "binaries/x", "etc/lego"] {
            assert!(Config::parse(&toml(to)).is_ok(), "{to:?} should be allowed");
        }
    }

    #[test]
    fn a_release_may_name_its_build_target() {
        for t in [TARGET_X86_64, TARGET_AARCH64] {
            let c = Config::parse(&format!("[release]\nbinaries = [\"hello\"]\ntarget = \"{t}\"\n")).unwrap();
            assert_eq!(c.release.target.as_deref(), Some(t), "{t}");
        }
        // No target means the server's own architecture.
        assert_eq!(Config::parse("[release]\nbinaries = [\"hello\"]\n").unwrap().release.target, None);
        // Anything else is refused, with the allowed values listed.
        for bad in ["x86_64-unknown-linux-musl", "aarch64-unknown-linux-gnu", "aarch64-unknown-linux-gnu.2.35", "AARCH64-UNKNOWN-LINUX-GNU.2.36", ""] {
            let e = Config::parse(&format!("[release]\ntarget = \"{bad}\"\n")).unwrap_err().to_string();
            assert!(e.contains(&format!("target = {bad:?}")) && e.contains(TARGET_X86_64) && e.contains(TARGET_AARCH64), "{bad}: {e}");
        }
    }

    #[test]
    fn every_key_refuses_a_value_of_the_wrong_type() {
        let sha = "a".repeat(64);
        let fetch = |key: &str, val: &str| -> String { format!("[[release.fetch]]\nurl = \"https://h.example/x\"\nsha256 = \"{sha}\"\nto = \"x\"\n{key} = {val}") };
        let step = |key: &str, val: &str| -> String { format!("[build]\nsteps = [{{ cargo = \"build\", {key} = {val} }}]\n") };
        for (name, toml) in [
            // top level
            ("project", "project = \"notes\""),
            ("build", "build = 1"),
            ("release", "release = \"x\""),
            ("deploy", "deploy = 5"),
            ("root", "root = \"x\""),
            ("root.src", "[[root]]\nsrc = 5\ndest = \"/opt/x\""),
            ("root.dest", "[[root]]\nsrc = \"a\"\ndest = 5"),
            // [project]
            ("project.name", "[project]\nname = 5"),
            ("project.release_tags", "[project]\nrelease_tags = 5"),
            ("project.heavy", "[project]\nheavy = \"yes\""),
            // [build]
            ("build.steps", "[build]\nsteps = \"x\""),
            ("build.steps element", "[build]\nsteps = [5]"),
            // [release]
            ("release.binaries", "[release]\nbinaries = \"x\""),
            ("release.include", "[release]\ninclude = 5"),
            ("release.fetch", "[release]\nfetch = \"x\""),
            ("release.target", "[release]\ntarget = 5"),
            // [[release.fetch]]
            ("fetch.url", &fetch("url", "5")),
            ("fetch.sha256", &fetch("sha256", "5")),
            ("fetch.to", &fetch("to", "5")),
            ("fetch.checksums_url", &fetch("checksums_url", "5")),
            ("fetch.checksums_sig_url", &fetch("checksums_sig_url", "5")),
            ("fetch.signed_by", &fetch("signed_by", "5")),
            // [[root]] is covered above; [deploy]
            ("deploy.migrations", "[deploy]\nmigrations = 5"),
            ("deploy.notes", "[deploy]\nnotes = \"x\""),
            ("deploy.notes element", "[deploy]\nnotes = [5]"),
            // a step's keys
            ("step.cargo", &step("cargo", "5")),
            ("step.test", &step("test", "5")),
            ("step.run", &step("run", "5")),
            ("step.fmt", &step("fmt", "5")),
            ("step.deny", &step("deny", "5")),
            ("step.args", &step("args", "\"x\"")),
            ("step.timeout string", &step("timeout", "\"x\"")),
            ("step.timeout negative", &step("timeout", "-1")),
            ("step.env", &step("env", "\"x\"")),
            ("step.env value", &step("env", "{ A = 5 }")),
        ] {
            assert!(Config::parse(toml).is_err(), "{name}: {toml:?} should be refused");
        }
    }

    #[test]
    fn an_unknown_key_is_refused_at_every_table_level() {
        for (name, toml) in [
            ("top-level scalar", "other = 1"),
            ("top-level table", "[weird]\nx = 1"),
            ("[project]", "[project]\nother = 1"),
            ("[build]", "[build]\nother = 1"),
            ("[release]", "[release]\nother = 1"),
            (
                "[[release.fetch]]",
                "[[release.fetch]]\nurl = \"https://h.example/x\"\nsha256 = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\nto = \"x\"\nother = 1",
            ),
            ("[[root]]", "[[root]]\nsrc = \"a\"\ndest = \"/opt/x\"\nother = 1"),
            ("[deploy]", "[deploy]\nother = 1"),
            ("a step", "[build]\nsteps = [{ cargo = \"build\", other = 1 }]\n"),
        ] {
            assert!(Config::parse(toml).is_err(), "{name}: {toml:?} should be refused");
        }
    }

    #[test]
    fn a_step_kind_refuses_keys_that_belong_to_another_kind() {
        let kinds: [(&str, &str); 5] = [("cargo", "build"), ("test", "nextest"), ("fmt", "check"), ("deny", "check"), ("run", "x")];
        for (a, va) in &kinds {
            for (b, vb) in &kinds {
                if a == b {
                    continue;
                }
                let toml = format!("[build]\nsteps = [{{ {a} = \"{va}\", {b} = \"{vb}\" }}]\n");
                match Config::parse(&toml) {
                    Ok(_) => panic!("{a} + {b} must be refused, not accepted: {toml:?}"),
                    Err(e) => assert!(e.to_string().contains("step 1"), "{toml:?}: {e}"),
                }
            }
        }
    }

    #[test]
    fn a_sandboxed_cache_key_never_equals_an_unsandboxed_one() {
        let steps = Config::default_steps();
        let tc = "1.98.1-x86_64-unknown-linux-gnu";
        let s = sandbox_cache_hash(&steps, tc);
        assert_ne!(s, cache_hash(&steps, Some(tc)));
        assert_ne!(s, cache_hash(&steps, None));
        assert_ne!(s, sandbox_cache_hash(&steps, "1.97.0-x86_64-unknown-linux-gnu"));
        assert_eq!(s, sandbox_cache_hash(&steps, tc));
        assert_eq!(s.len(), 64);
    }

    #[test]
    fn rejects_unknown_keys() {
        assert!(Config::parse("[project]\nnmae = \"x\"\n").is_err());
        assert!(Config::parse("[deploy]\npolicy = \"auto\"\n").is_err());
        assert!(Config::parse("[build]\nsteps = [{ cargo = \"build\", when = \"main\" }]\n").is_err());
    }

    #[test]
    fn rejects_ambiguous_or_unsupported_steps() {
        assert!(Config::parse("[build]\nsteps = [{ cargo = \"build\", run = \"x\" }]\n").is_err());
        assert!(Config::parse("[build]\nsteps = [{ args = [] }]\n").is_err());
        assert!(Config::parse("[build]\nsteps = [{ cargo = \"test\" }]\n").is_err());
        assert!(Config::parse("[build]\nsteps = [{ test = \"libtest\" }]\n").is_err());
        assert!(Config::parse("[build]\nsteps = [{ run = \"x\", args = [\"y\"] }]\n").is_err());
        assert!(Config::parse("[build]\nsteps = [{ run = \"x\", timeout = 0 }]\n").is_err());
        assert!(Config::parse("[build]\nsteps = []\n").is_err());
    }

    #[test]
    fn fmt_and_deny_steps_parse_and_refuse_other_values() {
        let c = Config::parse("[build]\nsteps = [{ fmt = \"check\" }, { deny = \"check\", timeout = 120 }]\n").unwrap();
        assert_eq!(c.steps[0].kind, StepKind::Fmt);
        assert_eq!(c.steps[0].timeout_s, DEFAULT_TIMEOUT_S);
        assert_eq!(c.steps[1].kind, StepKind::Deny);
        assert_eq!(c.steps[1].timeout_s, 120);
        assert_eq!(c.steps[0].kind.label(), "cargo fmt");
        assert_eq!(c.steps[0].kind.kind_name(), "fmt");
        assert_eq!(c.steps[1].kind.label(), "cargo deny");
        assert_eq!(c.steps[1].kind.kind_name(), "deny");
        for bad in [
            "[build]\nsteps = [{ fmt = \"fix\" }]\n",
            "[build]\nsteps = [{ deny = \"advisories\" }]\n",
            "[build]\nsteps = [{ fmt = \"check\", args = [\"x\"] }]\n",
            "[build]\nsteps = [{ fmt = \"check\", deny = \"check\" }]\n",
        ] {
            let e = Config::parse(bad).unwrap_err().to_string();
            assert!(e.contains("step 1"), "{bad}: {e}");
        }
    }

    #[test]
    fn a_release_declares_its_migration_and_notes() {
        let c = Config::parse(
            r#"
            [deploy]
            migrations = "moves the vault index to its new layout"
            notes = ["resets shop's 20-day clean-run clock", "takes about five minutes"]
            "#,
        )
        .unwrap();
        assert_eq!(c.deploy.migrations.as_deref(), Some("moves the vault index to its new layout"));
        assert_eq!(c.deploy.notes.len(), 2);
        assert_eq!(c.deploy.notes[0], "resets shop's 20-day clean-run clock");
        // No [deploy] means no flags.
        let c = Config::parse("[release]\nbinaries = [\"hello\"]\n").unwrap();
        assert_eq!(c.deploy, Deploy::default());
        assert!(c.release.fetch.is_empty());
    }

    #[test]
    fn deploy_lines_must_be_plain_and_short() {
        let long = "x".repeat(201);
        let e = Config::parse(&format!("[deploy]\nmigrations = \"{long}\"\n")).unwrap_err().to_string();
        assert!(e.contains("longer than 200"), "{e}");
        assert!(Config::parse("[deploy]\nmigrations = \"a\u{1b}[31mred\u{07}\"\n").is_err(), "control characters are refused");
        // Invisible format characters would pass a terminal and an agent and hide the line's
        // rest: refused too.
        assert!(Config::parse("[deploy]\nmigrations = \"\u{200B}\"\n").is_err(), "a zero-width space is refused");
        assert!(Config::parse("[deploy]\nmigrations = \"safe\u{202E} dangerous\"\n").is_err(), "a direction reorder is refused");
        assert!(Config::parse("[deploy]\nmigrations = \"a\u{2028}b\u{FEFF}c\u{061C}d\"\n").is_err(), "separators, BOM and word joiners are refused");
        let e = Config::parse("[deploy]\nnotes = [\"\u{202A}\"]\n").unwrap_err().to_string();
        assert!(e.contains("invisible format characters"), "{e}");
        assert!(Config::parse("[deploy]\nmigrations = \"two\\nlines\"\n").is_err(), "a second line is refused");
        assert!(Config::parse("[deploy]\nmigrations = \"\"\n").is_err(), "an empty migration is refused");
        let note = "y".repeat(200);
        assert!(Config::parse(&format!("[deploy]\nnotes = [\"{note}\"]\n")).is_ok(), "exactly 200 chars is fine");
        assert!(Config::parse(&format!("[deploy]\nnotes = [\"{}\"]\n", "y".repeat(201))).is_err());
        let six = (1..=6).map(|i| format!("n{i}")).map(|s| format!("\"{s}\"")).collect::<Vec<_>>().join(",");
        assert!(Config::parse(&format!("[deploy]\nnotes = [{six}]\n")).is_err(), "more than five notes are refused");
    }

    #[test]
    fn root_entries_are_checked_and_the_error_names_the_entry() {
        let toml = |src: &str, dest: &str| -> String { format!("[[root]]\nsrc = \"{src}\"\ndest = \"{dest}\"") };
        let err = |src: &str, dest: &str| -> String { Config::parse(&toml(src, dest)).unwrap_err().to_string() };
        // Plain entries are accepted; letters, digits, . _ - @ are the allowed parts.
        assert!(Config::parse(&toml("deploy/install.sh", "/opt/greenshank/hello")).is_ok());
        assert!(Config::parse(&toml("a@b_c.d", "/a/b@_-.")).is_ok());
        // src: a plain repo-relative path.
        for src in ["", "/abs", "a/../b", "a/./b", "a//b", "a/-x", ":x"] {
            let e = err(src, "/opt/x");
            assert!(e.contains("repo-relative"), "{src:?}: {e}");
        }
        assert!(err(r"a\u0000b", "/opt/x").contains("NUL or newline"));
        assert!(err(r"a\nb", "/opt/x").contains("NUL or newline"));
        let long = "a".repeat(201);
        assert!(err(&long, "/opt/x").contains("200"));
        // dest: absolute, plain parts.
        for dest in ["opt/x", "/a//b", "/a/../b", "/a/./b", "/a/b c", "/a/\u{fc}"] {
            let e = err("x", dest);
            assert!(e.contains("absolute path"), "{dest:?}: {e}");
        }
        assert!(err("x", "/opt/x/").contains("end with"), "a trailing slash has its own message");
        let longd = format!("/{}", "a".repeat(200));
        assert!(err("x", &longd).contains("200"));
        // The error names the entry (1-based): the second is the bad one.
        let two = "[[root]]\nsrc = \"a\"\ndest = \"/a\"\n\n[[root]]\nsrc = \"b\"\ndest = \"relative\"";
        assert!(Config::parse(two).unwrap_err().to_string().contains("entry 2"), "{two:?}");
        // The same dest twice.
        let dup = "[[root]]\nsrc = \"a\"\ndest = \"/same\"\n\n[[root]]\nsrc = \"b\"\ndest = \"/same\"";
        assert!(Config::parse(dup).unwrap_err().to_string().contains("same place"));
        // The limit: 32 is fine, 33 is not.
        let n = |k: usize| (0..k).map(|i| format!("[[root]]\nsrc = \"f{i}\"\ndest = \"/d{i}\"")).collect::<Vec<_>>().join("\n");
        assert!(Config::parse(&n(32)).is_ok(), "32 entries is fine");
        assert!(Config::parse(&n(33)).unwrap_err().to_string().contains("at most 32"));
    }

    #[test]
    fn fetch_signature_fields_are_all_or_none_and_the_key_name_is_plain() {
        let sha = "a".repeat(64);
        let sig = |extra: &str| -> String { format!("[release]\n\n[[release.fetch]]\nurl = \"https://h.example/f\"\nsha256 = \"{sha}\"\nto = \"x\"\n{extra}") };
        // All three, and none, are fine.
        let three = "checksums_url = \"https://h.example/sums.sha256\"\nchecksums_sig_url = \"https://h.example/sums.sig\"\nsigned_by = \"upstream\"";
        assert!(Config::parse(&sig(three)).is_ok(), "all three is fine");
        for partial in [
            "checksums_url = \"https://h.example/s\"",
            "checksums_sig_url = \"https://h.example/s\"",
            "signed_by = \"upstream\"",
            "checksums_url = \"https://h.example/s\"\nchecksums_sig_url = \"https://h.example/s\"",
            "checksums_url = \"https://h.example/s\"\nsigned_by = \"upstream\"",
            "checksums_sig_url = \"https://h.example/s\"\nsigned_by = \"upstream\"",
        ] {
            let e = Config::parse(&sig(partial)).unwrap_err().to_string();
            assert!(e.contains("all three"), "{partial:?}: {e}");
        }
        // The key name is the server's, never the repo's: a plain name of 1-64.
        let key = |k: &str| -> String { format!("checksums_url = \"https://h.example/s\"\nchecksums_sig_url = \"https://h.example/s\"\nsigned_by = \"{k}\"") };
        let keys: Vec<(String, bool)> =
            vec![("upstream.ok-1".into(), true), ("a".repeat(64), true), (String::new(), false), ("a".repeat(65), false), ("a b".into(), false), ("a/b".into(), false)];
        for (k, want_ok) in keys {
            let k: &str = &k;
            let r = Config::parse(&sig(&key(k)));
            if want_ok {
                assert!(r.is_ok(), "{k:?}: {r:?}");
            } else {
                assert!(r.unwrap_err().to_string().contains("signed_by"), "{k:?}");
            }
        }
        // The checksums URLs go through the same URL checks as url.
        let bad = |u: &str| -> String { format!("checksums_url = \"{u}\"\nchecksums_sig_url = \"https://h.example/s\"\nsigned_by = \"upstream\"") };
        assert!(Config::parse(&sig(&bad("http://h.example/s"))).unwrap_err().to_string().contains("https"));
        assert!(Config::parse(&sig(&bad("https://1.2.3.4/s"))).unwrap_err().to_string().contains("IP"));
    }

    #[test]
    fn rejects_bad_project_names() {
        assert!(Config::parse("[project]\nname = \"../etc\"\n").is_err());
        assert!(Config::parse("[project]\nname = \"\"\n").is_err());
        assert!(Config::parse("[project]\nname = \"ok_name-2\"\n").is_ok());
    }
}
