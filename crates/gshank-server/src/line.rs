//! Root's build line on the build host (docs/cedar-signer-receiver.md §1b, part 1d): a separate
//! root unit, `gshank-sign@<tag>.service`, replays a finished release build from what root's seal
//! kept (crate::seal) and signs what it finds.
//!
//! The signer never takes the server's word for a step. It runs the server's own build code
//! ([`crate::build::release_build_at`]) with a runner that runs nothing: each step's job is
//! derived exactly as the build derives it, from the request's claims and root's
//! `build-host.toml`, and must equal, byte for byte, the `job.json` root kept for that step; the
//! step's outputs are root's copies, and its verdict root's line. Any difference, a step too many
//! or too few, or a build that doesn't end as built gives no line. The claims (build number,
//! project, commit, release, test settings) are the server's, so a false one only gives a
//! difference. What the line says comes from the replay: the artifact's blake3 from root's copy
//! of the package step's output, the checks as the build labels them, check_fp from root's copy
//! of release.json, where the commit sits on main from root's copy of the lineage step's answer,
//! and the test list from root's copy of the test-list step's log.
//!
//! The key comes in by `LoadCredential=`; every job unit has it in `InaccessiblePaths=`.

use crate::build::{Dirs, Job, JobResult, Runner, TestSettings};
use crate::seal::{Ids, Layout};
use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use gshank_statement::BuildLine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// The signer's template unit.
pub const SIGN_TEMPLATE: &str = "gshank-sign";
/// Where the installer puts the template: the server asks for a line only where it is.
pub const SIGN_UNIT_FILE: &str = "/etc/systemd/system/gshank-sign@.service";
/// The key's name under `$CREDENTIALS_DIRECTORY` (`LoadCredential=build-line-key:…`).
pub const CREDENTIAL: &str = "build-line-key";
/// The server's claims, in `builds/<tag>/`.
pub const REQUEST: &str = "line-request.json";
/// What the signer writes in `sealed/<tag>/`.
pub const LINE: &str = "line";
pub const SIG: &str = "line.sig";
pub const CHECKS: &str = "checks.json";
/// The signer's scratch in `sealed/<tag>/`, removed when it ends.
const SCRATCH: &str = ".replay";
/// The longest test list read from a log.
const MAX_LIST_LOG: u64 = 16 << 20;

/// The server's claims about the build it asks a line for: exactly the build host's build
/// request, so the signer derives each step from what the build itself was given.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LineRequest {
    pub build: i64,
    pub project: String,
    pub commit: String,
    pub release: String,
    pub test_minutes: u32,
    pub test_jobs: u32,
    pub test_tz: String,
    /// Each env the release may go to, with what the server last deployed there.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bases: Vec<Base>,
}

/// One env of the project and what the server last deployed there (§1b): the commit, L, and
/// the server's build of it. The server's word, as the claims are: the line binds L as given,
/// with the diff, notes and subjects from it as the fetch step made them, and the test list
/// at L only from root's own line for that build, on this host, of that commit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Base {
    pub env: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_build: Option<i64>,
}

/// An env name as the line takes it: 1-64 lowercase letters, digits, `-` or `_`, not starting
/// with `-` or `_`.
pub fn env_ok(env: &str) -> bool {
    (1..=64).contains(&env.len())
        && env.bytes().next().is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && env.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn commit_ok(c: &str) -> bool {
    c.len() == 40 && c.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// At most [`gshank_statement::MAX_LINE_ENVS`] envs, in name order, each once, each L a
/// full lowercase commit id and its build a positive number, given only with an L.
pub fn bases_ok(bases: &[Base]) -> bool {
    bases.len() <= gshank_statement::MAX_LINE_ENVS
        && bases.windows(2).all(|w| w[0].env < w[1].env)
        && bases.iter().all(|b| env_ok(&b.env) && b.last.as_deref().is_none_or(commit_ok) && b.last_build.is_none_or(|n| n >= 1 && b.last.is_some()))
}

/// What root kept for one step: the job that ran, its verdict, and its folder of copies.
struct Sealed {
    job: Vec<u8>,
    verdict: String,
    dir: PathBuf,
}

/// The runner that runs nothing: each step is answered from root's copies, in order.
struct Replay {
    tag: String,
    steps: Vec<Sealed>,
    /// The steps answered so far, by name, in order.
    at: Mutex<Vec<String>>,
    /// The first difference: sticky, since the build tolerates some steps failing.
    off: Mutex<Option<String>>,
}

impl Replay {
    fn diverge(&self, why: String) -> anyhow::Error {
        let mut o = self.off.lock().unwrap_or_else(|e| e.into_inner());
        if o.is_none() {
            *o = Some(why.clone());
        }
        anyhow!(why)
    }

    fn answer(&self, d: &Dirs, tag: &str, step: &str, job: &Job) -> Result<JobResult> {
        if tag != self.tag {
            return Err(self.diverge(format!("a step of {tag}, not {}", self.tag)));
        }
        let mut at = self.at.lock().unwrap_or_else(|e| e.into_inner());
        let n = at.len();
        let Some(s) = self.steps.get(n) else {
            return Err(self.diverge(format!("this build derives a step {n} ({step}) that never ran")));
        };
        if serde_json::to_vec_pretty(job)? != s.job {
            return Err(self.diverge(format!("step {n} ({step}): what ran isn't what this build derives")));
        }
        at.push(step.to_string());
        let dir = d.step(tag, step);
        std::fs::create_dir_all(d.steps.join(tag))?;
        if let Err(e) = std::fs::create_dir(&dir) {
            return Err(self.diverge(format!("step {n} ({step}): {e}")));
        }
        // Root's copies, by a second name in the signer's own scratch (the same file system,
        // root's, and never written): the build reads them as it reads a finished step.
        for e in std::fs::read_dir(&s.dir)? {
            let e = e?;
            let name = e.file_name();
            if matches!(name.to_str(), Some("invocation" | "job-folder.json" | "ended")) {
                continue;
            }
            if !e.file_type()?.is_file() {
                return Err(self.diverge(format!("step {n}: root's copy {name:?} is not a plain file")));
            }
            std::fs::hard_link(e.path(), dir.join(&name))?;
        }
        Ok(crate::build::verdict(&s.verdict, &dir))
    }
}

impl Runner for Replay {
    fn run(&self, _d: &Dirs, _tag: &str, _job: &Job) -> Result<JobResult> {
        Err(self.diverge("the replay was asked to run a job".into()))
    }
    fn replay(&self, d: &Dirs, tag: &str, step: &str, job: &Job) -> Option<Result<JobResult>> {
        // Any error is a difference: the build tolerates some steps failing, and a step it took
        // as failed here when it passed there would take another path than the one that ran.
        Some(self.answer(d, tag, step, job).map_err(|e| self.diverge(format!("{e:#}"))))
    }
    fn replays(&self) -> bool {
        true
    }
}

/// The key's id: the first 16 hex of its public key's sha256.
pub fn key_id(public: &[u8]) -> String {
    Sha256::digest(public).iter().take(8).map(|b| format!("{b:02x}")).collect()
}

fn sha256_hex(b: &[u8]) -> String {
    Sha256::digest(b).iter().map(|b| format!("{b:02x}")).collect()
}

/// A plain file read without following a link, at most `max` bytes.
fn read_plain(p: &Path, max: u64) -> Result<Vec<u8>> {
    use std::io::Read;
    let f = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(p).with_context(|| p.display().to_string())?;
    if !f.metadata()?.is_file() {
        bail!("{} is not a plain file", p.display());
    }
    let mut b = Vec::new();
    f.take(max + 1).read_to_end(&mut b)?;
    if b.len() as u64 > max {
        bail!("{} is over {max} bytes", p.display());
    }
    Ok(b)
}

/// The claims, checked as the build host checks a build request.
fn check_request(req: &LineRequest, tag: &str) -> Result<()> {
    let test = TestSettings::new(Some(req.test_minutes as i64), Some(req.test_jobs as i64), Some(req.test_tz.clone()));
    let tag_ok = tag.strip_prefix(&format!("{}-", req.build)).is_some_and(|h| h.len() == 12 && h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
    if req.build < 1
        || !tag_ok
        || req.commit.len() != 40
        || !req.commit.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || !crate::api::release_name_ok(&req.release)
        || gshank_core::config::validate_project_name(&req.project).is_err()
        || test.minutes != req.test_minutes
        || test.jobs != req.test_jobs
        || test.tz != req.test_tz
        || !bases_ok(&req.bases)
    {
        bail!("not a request this signer takes (tag, build, commit, release, project, test settings or envs)");
    }
    Ok(())
}

/// Root's steps of `tag`, in order: every one ended, with its job and its verdict line, and
/// no more verdict lines than steps.
fn sealed_steps(l: &Layout, tag: &str) -> Result<Vec<Sealed>> {
    let top = l.sealed.join(tag);
    if std::fs::symlink_metadata(top.join("closed")).is_ok() {
        bail!("{tag} is closed: a step's seal failed");
    }
    let mut ns: Vec<usize> = Vec::new();
    for e in std::fs::read_dir(&top).with_context(|| format!("sealed/{tag}"))? {
        let name = e?.file_name().to_string_lossy().into_owned();
        match name.as_str() {
            "seen.json" | LINE | SIG | CHECKS | SCRATCH => {}
            n if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) && (n == "0" || !n.starts_with('0')) => ns.push(n.parse()?),
            n => bail!("sealed/{tag} holds {n:?}"),
        }
    }
    ns.sort_unstable();
    if ns.iter().enumerate().any(|(i, &n)| i != n) {
        bail!("sealed/{tag}'s steps are not 0 to {}", ns.len().saturating_sub(1));
    }
    let results = String::from_utf8(read_plain(&l.results.join(tag), 64 << 20)?).context("results")?;
    let lines: Vec<&str> = results.split_terminator('\n').collect();
    if lines.len() != ns.len() {
        bail!("{} verdict lines for {} steps", lines.len(), ns.len());
    }
    ns.iter()
        .map(|&n| {
            let dir = l.step(tag, n);
            if std::fs::symlink_metadata(dir.join("ended")).is_err() {
                bail!("step {n} of {tag} didn't end cleanly");
            }
            Ok(Sealed { job: read_plain(&dir.join("job.json"), 1 << 20)?, verdict: lines[n].to_string(), dir })
        })
        .collect()
}

/// The line for `tag`, derived by replaying the build from root's copies in `scratch` (made
/// fresh, root's alone). `key` is the key's id. Returns the line and the checks as JSON.
pub fn derive(l: &Layout, cfg: &crate::buildhost::HostConfig, tag: &str, req: &LineRequest, key: &str, scratch: &Path) -> Result<(BuildLine, Vec<u8>)> {
    check_request(req, tag)?;
    let Some(repo) = cfg.projects.get(&req.project) else { bail!("{:?} is not in build-host.toml", req.project) };
    if cfg.build.builds != l.builds {
        bail!("build-host.toml's builds folder is not {}", l.builds.display());
    }
    let steps = sealed_steps(l, tag)?;
    let total = steps.len();
    let mut d = crate::buildhost::dirs(&cfg.build, &cfg.artifacts);
    d.steps = scratch.join("steps");
    d.artifacts = scratch.join("artifacts");
    std::fs::create_dir(&d.steps)?;
    std::fs::create_dir(&d.artifacts)?;
    // The age of the last advisory refresh is the server's state, not the build's: a refresh
    // that failed with an old database failed the build, so none that has a line did.
    std::fs::write(d.artifacts.join(".advisories-refreshed"), b"")?;
    let replay = Replay { tag: tag.to_string(), steps, at: Mutex::new(Vec::new()), off: Mutex::new(None) };
    let test = TestSettings::new(Some(req.test_minutes as i64), Some(req.test_jobs as i64), Some(req.test_tz.clone()));
    let built = crate::build::release_build_at(&replay, &d, tag, req.build, &req.project, repo, &req.commit, &req.release, &test, &req.bases, |_| {});
    if let Some(why) = replay.off.lock().unwrap_or_else(|e| e.into_inner()).clone() {
        bail!("{why}");
    }
    let built = built.context("the build doesn't end as built")?;
    let at = replay.at.lock().unwrap_or_else(|e| e.into_inner()).clone();
    if at.len() != total {
        bail!("{total} steps ran and this build derives {}", at.len());
    }
    let step = |name: &str| at.iter().position(|s| s == name).map(|n| (n, d.step(tag, name)));
    let Some((_, lineage)) = step("lineage") else { bail!("the build has no lineage step") };
    let lin: crate::build::Lineage = serde_json::from_slice(&read_plain(&lineage.join("lineage.json"), 4096)?).context("lineage.json")?;
    if lin.on_main != lin.main_gen.is_some() || lin.main_gen == Some(0) {
        bail!("lineage.json: on_main and main_gen disagree");
    }
    // The list as the project's test binaries printed it: `<name>: test` lines, sorted.
    let tests = match step("test-list") {
        Some((n, dir)) if crate::build::unit_verdict(&replay.steps[n].verdict).0 => {
            let log = read_plain(&dir.join("log"), MAX_LIST_LOG)?;
            // A list that isn't text is no list (tests=none), never an empty one.
            std::str::from_utf8(&log).ok().map(|text| {
                let mut names: Vec<&str> = text.lines().map(str::trim_end).filter(|l| l.ends_with(": test") || l.ends_with(": benchmark")).collect();
                names.sort_unstable();
                format!("sha256:{}", sha256_hex(names.join("\n").as_bytes()))
            })
        }
        _ => None,
    };
    let mut jobs = Sha256::new();
    for (n, s) in replay.steps.iter().enumerate() {
        jobs.update(format!("{n} {}\n", s.job.len()).as_bytes());
        jobs.update(&s.job);
    }
    let checks = built.checks.clone().unwrap_or_default();
    let checks_json = serde_json::to_vec(&checks)?;
    let line = BuildLine {
        key: key.to_string(),
        project: req.project.clone(),
        build: req.build as u64,
        tag: tag.to_string(),
        release: req.release.clone(),
        commit: req.commit.clone(),
        on_main: lin.on_main,
        main_gen: lin.main_gen,
        artifact: built.artifact.clone(),
        jobs: format!("sha256:{}", jobs.finalize().iter().map(|b| format!("{b:02x}")).collect::<String>()),
        checks: format!("sha256:{}", sha256_hex(&checks_json)),
        checks_ok: checks.iter().all(|c| c.result == "passed" || c.result.starts_with("covered: ")),
        check_fp: built.check_fp.clone(),
        tests,
        bases: line_bases(l, req, &replay, &at, &|name| d.step(tag, name))?,
    };
    // What is signed parses back as itself.
    BuildLine::parse(&line.to_text()).map_err(|e| anyhow!("the line doesn't parse: {e}"))?;
    Ok((line, checks_json))
}

/// Each env's entry: L as the server gave it; whether the mirror knew L and it is an ancestor,
/// and the sha256 of the diff, notes and subjects, from root's copies of the bases step (none
/// for any it left out, and all none if it failed); the test list at L from root's own line
/// for the server's build of L.
fn line_bases(l: &Layout, req: &LineRequest, replay: &Replay, at: &[String], step_dir: &dyn Fn(&str) -> PathBuf) -> Result<Vec<gshank_statement::LineBase>> {
    let mut lasts: Vec<&str> = req.bases.iter().filter_map(|b| b.last.as_deref()).collect();
    lasts.sort_unstable();
    lasts.dedup();
    // The step's answer, in `lasts` order, when it ran and passed.
    let found: Option<Vec<crate::build::BaseFound>> = match at.iter().position(|s| s == "bases") {
        Some(n) if crate::build::unit_verdict(&replay.steps[n].verdict).0 => {
            let f: Vec<crate::build::BaseFound> = serde_json::from_slice(&read_plain(&step_dir("bases").join("bases.json"), 64 << 10)?).context("bases.json")?;
            if f.len() != lasts.len() || f.iter().zip(&lasts).any(|(f, l)| f.last != *l || f.known != f.ancestor.is_some()) {
                bail!("bases.json doesn't answer the commits asked");
            }
            Some(f)
        }
        Some(_) => None,
        None if lasts.is_empty() => None,
        None => bail!("the build has no bases step"),
    };
    let hash = |what: &str, i: usize| -> Result<Option<String>> {
        if found.as_ref().is_none_or(|f| !f[i].known) {
            return Ok(None);
        }
        let p = step_dir("bases").join(format!("{what}-{i}"));
        match std::fs::symlink_metadata(&p) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            _ => Ok(Some(sha256_file(&p, crate::build::BASE_FILE_MAX)?)),
        }
    };
    let mut out = Vec::with_capacity(req.bases.len());
    for b in &req.bases {
        let i = b.last.as_deref().and_then(|last| lasts.iter().position(|l| *l == last));
        let (ancestor, diff, notes, subjects) = match i {
            Some(i) => (found.as_ref().and_then(|f| f[i].ancestor), hash("diff", i)?, hash("notes", i)?, hash("subjects", i)?),
            None => (None, None, None, None),
        };
        let tests_base = match (&b.last, b.last_build) {
            (Some(last), Some(build)) => tests_at(l, &req.project, build, last),
            _ => None,
        };
        out.push(gshank_statement::LineBase { env: b.env.clone(), base: b.last.clone(), ancestor, diff, notes, subjects, tests_base, base_build: b.last_build.map(|n| n as u64) });
    }
    Ok(out)
}

/// sha256 of a plain file (no link followed) of at most `max` bytes, as 64 hex.
fn sha256_file(p: &Path, max: u64) -> Result<String> {
    use std::io::Read;
    let f = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(p).with_context(|| p.display().to_string())?;
    if !f.metadata()?.is_file() {
        bail!("{} is not a plain file", p.display());
    }
    let mut h = Sha256::new();
    let (mut r, mut buf, mut n) = (f.take(max + 1), vec![0u8; 1 << 16], 0u64);
    loop {
        let k = r.read(&mut buf)?;
        if k == 0 {
            break;
        }
        h.update(&buf[..k]);
        n += k as u64;
    }
    if n > max {
        bail!("{} is over {max} bytes", p.display());
    }
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// The test list at `last`: the `tests` of root's own line for build `build` of `project`,
/// signed on this host for exactly that commit (`sealed/<build>-*/line`, root's file in
/// root's folder). None when there is no such line (pruned after 14 days, built elsewhere or
/// before lines, or no list), or when two such lines disagree.
fn tests_at(l: &Layout, project: &str, build: i64, last: &str) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid has no preconditions.
    let me = unsafe { libc::geteuid() };
    let prefix = format!("{build}-");
    let mut seen: Option<Option<String>> = None;
    for e in std::fs::read_dir(&l.sealed).ok()?.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if !name.strip_prefix(&prefix).is_some_and(|h| h.len() == 12 && h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))) {
            continue;
        }
        let top = l.sealed.join(&name);
        let owned = |p: &Path| std::fs::symlink_metadata(p).is_ok_and(|m| m.uid() == me && !m.file_type().is_symlink());
        if !owned(&top) || !owned(&top.join(LINE)) {
            continue;
        }
        let Ok(text) = read_plain(&top.join(LINE), gshank_statement::MAX_LINE_LEN as u64).map(String::from_utf8) else { continue };
        let Ok(Ok(line)) = text.map(|t| BuildLine::parse(&t)) else { continue };
        if line.project != project || line.build != build as u64 || line.commit != last || line.tag != name {
            continue;
        }
        let tests = line.tests.as_deref().and_then(|t| t.strip_prefix("sha256:")).map(str::to_string);
        match &seen {
            Some(s) if *s != tests => return None,
            _ => seen = Some(tests),
        }
    }
    seen.flatten()
}

/// Replay `tag` and write its signed line into `sealed/<tag>/`, with the request read from
/// `builds/<tag>/`. Holds root's seal lock throughout, so no step of any tag starts or ends
/// meanwhile.
pub fn sign(l: &Layout, ids: &Ids, cfg: &crate::buildhost::HostConfig, tag: &str, pkcs8: &[u8]) -> Result<BuildLine> {
    use ring::signature::KeyPair;
    crate::seal::plain_tag(tag)?;
    let kp = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8).map_err(|_| anyhow!("the build-line key isn't an ed25519 PKCS#8 key"))?;
    let key = key_id(kp.public_key().as_ref());
    let _lock = crate::seal::lock(l, ids)?;
    let req: LineRequest = serde_json::from_slice(&read_plain(&l.builds.join(tag).join(REQUEST), 4096)?).context("the line request")?;
    let top = l.sealed.join(tag);
    let t = crate::seal::open_path(&top, libc::O_RDONLY | libc::O_DIRECTORY)?;
    if crate::seal::fstat(t.as_raw_fd())?.st_uid != ids.me {
        bail!("sealed/{tag} isn't root's");
    }
    for name in [LINE, SIG, CHECKS] {
        if crate::seal::lstat_at(t.as_raw_fd(), name)?.is_some() {
            bail!("sealed/{tag} already has a {name}");
        }
    }
    let scratch = top.join(SCRATCH);
    let _ = std::fs::remove_dir_all(&scratch);
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(&scratch)?;
    }
    let derived = derive(l, cfg, tag, &req, &key, &scratch);
    let _ = std::fs::remove_dir_all(&scratch);
    let (line, checks) = derived?;
    let text = line.to_text();
    let sig = format!("ed25519:{}\n", URL_SAFE_NO_PAD.encode(kp.sign(text.as_bytes()).as_ref()));
    let owner = ids.chown.map(|o| (ids.me, o.gshank.1));
    crate::seal::write_new(t.as_raw_fd(), CHECKS, &checks, 0o640, owner)?;
    crate::seal::write_new(t.as_raw_fd(), SIG, sig.as_bytes(), 0o640, owner)?;
    // The line last: its being there says the rest is.
    crate::seal::write_new(t.as_raw_fd(), LINE, text.as_bytes(), 0o640, owner)?;
    Ok(line)
}

/// Check `sig` (as in `line.sig`) over `text` with the public key `public`.
pub fn verify(public: &[u8], text: &str, sig: &str) -> Result<()> {
    let b = sig.strip_suffix('\n').and_then(|s| s.strip_prefix("ed25519:")).ok_or_else(|| anyhow!("not an ed25519 signature line"))?;
    let raw = URL_SAFE_NO_PAD.decode(b).map_err(|_| anyhow!("the signature isn't base64url"))?;
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, public).verify(text.as_bytes(), &raw).map_err(|_| anyhow!("the signature doesn't match"))
}

/// A new key's PKCS#8 bytes and its public key.
pub fn new_key() -> Result<(Vec<u8>, Vec<u8>)> {
    use ring::signature::KeyPair;
    let rng = ring::rand::SystemRandom::new();
    let doc = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| anyhow!("cannot make a key"))?;
    let kp = ring::signature::Ed25519KeyPair::from_pkcs8(doc.as_ref()).map_err(|_| anyhow!("cannot read the new key"))?;
    Ok((doc.as_ref().to_vec(), kp.public_key().as_ref().to_vec()))
}

/// `gshank-server seal sign <tag>` (root, in `gshank-sign@<tag>.service`) and
/// `gshank-server seal keygen <path>` and `seal keyid <path>` (root, the installer: each prints
/// only the public key and its id).
pub fn main(args: &[String]) -> Result<std::process::ExitCode> {
    let usage = "usage: gshank-server seal sign <tag> | seal keygen <path> | seal keyid <path>";
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        bail!("the signer runs as root");
    }
    match args {
        [verb, tag] if verb == "sign" => {
            let dir = std::env::var_os("CREDENTIALS_DIRECTORY").ok_or_else(|| anyhow!("no $CREDENTIALS_DIRECTORY: run from gshank-sign@.service"))?;
            let key = read_plain(&Path::new(&dir).join(CREDENTIAL), 4096)?;
            let cfg = crate::buildhost::HostConfig::load(Path::new("/services/greenshank/build-host.toml"))?;
            let line = sign(&Layout::host(), &Ids::system()?, &cfg, tag, &key)?;
            println!("build line for {tag}: key {}, artifact {}", line.key, line.artifact);
            Ok(std::process::ExitCode::SUCCESS)
        }
        [verb, path] if verb == "keygen" => {
            let (pkcs8, public) = new_key()?;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(path)
                .with_context(|| format!("{path} (refused if it is there)"))?;
            std::io::Write::write_all(&mut f, &pkcs8)?;
            f.sync_all()?;
            println!("build-line key {} ed25519:{}", key_id(&public), URL_SAFE_NO_PAD.encode(&public));
            Ok(std::process::ExitCode::SUCCESS)
        }
        [verb, path] if verb == "keyid" => {
            use ring::signature::KeyPair;
            let kp = ring::signature::Ed25519KeyPair::from_pkcs8(&read_plain(Path::new(path), 4096)?).map_err(|_| anyhow!("{path} isn't an ed25519 PKCS#8 key"))?;
            let public = kp.public_key().as_ref();
            println!("build-line key {} ed25519:{}", key_id(public), URL_SAFE_NO_PAD.encode(public));
            Ok(std::process::ExitCode::SUCCESS)
        }
        _ => bail!("{usage}"),
    }
}

#[cfg(test)]
mod tests;
