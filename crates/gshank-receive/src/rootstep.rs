//! `gshank-apply-root run <n>`'s logic (docs/root-step.md; the design "Root steps approved
//! by the approver's passkey"): a root step runs only after this root-owned checker has
//! verified a touch of one of this host's `[root]` passkeys over a statement naming exactly
//! that step, and the operator has typed its number on this host's own screen.
//!
//! In order: copy what the receiver kept (never through a link); check the statement, the
//! touch, the window and the nonce; take the commit's bytes from the bundle into root's own
//! bare repo (`git index-pack --strict` hashes and fscks every object as it indexes it, so the
//! bytes are bound to the commit whoever delivered them); refuse a tree git could change on
//! the way out (a symlink, a submodule, any `.gitattributes`); `git archive` it into a folder
//! of root's; work out the screen. The program (bin/gshank-apply-root.rs) shows it, asks, then
//! calls [`confirm`] and [`execute`]. No agent-written code runs before the operator has typed the number.

use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

use gshank_core::rootfile::escape_line;
use gshank_statement::{RootStep, format_time};

use crate::Refused;
use crate::applyroot::{Record, open_at, open_kept};
use crate::passkey::Assertion;
use crate::settings::{RootApprover, Settings};

/// Where in the receiver's `waiting/` folder a root step waits. A dot first, so it can never be
/// an env's folder (env names start with a letter or digit).
pub const WAITING_DIR: &str = ".root-step";
/// The checker's own folder for root steps inside `/var/lib/gshank-apply-root`, beside the env
/// folders: a dot first, so no env can be named it.
pub const BASE_DIR: &str = ".root-steps";
/// The largest bundle taken.
pub const MAX_BUNDLE: u64 = 1 << 30;
/// The largest tree exported.
const MAX_TREE: u64 = 1 << 30;
/// The checker's highest-step mark, in [`BASE_DIR`].
pub const MARK_FILE: &str = "highest";
/// The most program or binary files listed on the screen.
const MAX_PROGRAMS: usize = 50;
/// How long after its `not_after` a used nonce is still remembered.
pub const NONCE_KEEP_SECS: u64 = 3600;
/// The step's whole environment, besides `STAGE` and `SUDO_USER`.
pub const STEP_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
const GIT: &str = "/usr/bin/git";
const BASH: &str = "/usr/bin/bash";
/// The most kept from one git command's output.
const MAX_GIT_OUT: u64 = 64 << 20;
/// The most of a diff shown.
const MAX_DIFF: u64 = 1 << 20;

fn io(what: &str, e: std::io::Error) -> Refused {
    Refused(format!("{what}: {e}"))
}

/// The short code shown on the phone (and, for `run <n>`, on this screen): the first 16 hex of
/// the sha256 of the exact statement text, as `xxxx-xxxx-xxxx-xxxx`. Its first half is the
/// 8-hex code older screens show (docs/root-step-hosts.md §3).
pub fn short_code(statement: &str) -> String {
    let h = crate::applyroot::sha256_hex(statement.as_bytes());
    format!("{}-{}-{}-{}", &h[..4], &h[4..8], &h[8..12], &h[12..16])
}

/// Whether `typed` is the statement's code: all 16 hex, case, dashes and spaces ignored.
pub fn code_matches(typed: &str, statement: &str) -> bool {
    let t = typed.chars().filter(|c| *c != '-' && !c.is_whitespace()).collect::<String>().to_ascii_lowercase();
    t.len() == 16 && t == short_code(statement).replace('-', "")
}

/// The checker's own mark: the highest step number it has shown (run or declined), in
/// `<base>/highest` (base: `/var/lib/gshank-apply-root/.root-steps`). Its own file, not
/// record.json, which older checkers would refuse. Missing: 0.
pub fn read_mark(base: &Path) -> Result<u64, Refused> {
    let p = base.join(MARK_FILE);
    match std::fs::read_to_string(&p) {
        Ok(t) => t.trim().parse().map_err(|_| Refused(format!("{} isn't a step number; tell greenshank", p.display()))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(e) => Err(io(MARK_FILE, e)),
    }
}

/// Raise the mark to `n` (never lower it), written whole and synced before the screen shows.
pub fn raise_mark(base: &Path, n: u64) -> Result<(), Refused> {
    if read_mark(base)? >= n {
        return Ok(());
    }
    let tmp = base.join(format!(".{MARK_FILE}.new"));
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(&tmp).map_err(|e| io(MARK_FILE, e))?;
    f.write_all(format!("{n}\n").as_bytes()).and_then(|()| f.sync_all()).map_err(|e| io(MARK_FILE, e))?;
    std::fs::rename(&tmp, base.join(MARK_FILE)).map_err(|e| io(MARK_FILE, e))?;
    sync_dir(base, MARK_FILE)
}

/// Sync a folder, so a rename into it survives a power cut.
fn sync_dir(dir: &Path, what: &str) -> Result<(), Refused> {
    std::fs::File::open(dir).and_then(|d| d.sync_all()).map_err(|e| io(what, e))
}

/// With no number, a step is shown only if it is above the mark, so an older or replaced step
/// can't be slipped in. `run <n>` skips this (after a restore of Greenshank's database), still
/// checking the approval's nonce and window.
pub fn mark_refusal(n: u64, mark: u64) -> Option<String> {
    (n <= mark).then(|| {
        format!(
            "step {n} is not above {mark}, the highest step this machine has shown (run or declined): an older or replaced step. After a restore of Greenshank's database (its numbers start lower), run it by number: sudo gshank-apply-root run {n}"
        )
    })
}

/// What was copied out of the receiver's folder: the statement and approval in memory, the
/// bundle as root's own file.
pub struct CopiedStep {
    pub statement: String,
    pub approval: Assertion,
    pub bundle: PathBuf,
}

/// Copy `<waiting>/.root-step/{statement,approval.json,bundle}` into `to` (a fresh folder of
/// root's), as `copy_waiting` does for deploys: never through a link, a plain file each,
/// capped. Everything after this reads only the copies.
pub fn copy_waiting_step(waiting: &Path, to: &Path) -> Result<CopiedStep, Refused> {
    let w = open_at(None, &waiting.display().to_string(), libc::O_RDONLY | libc::O_DIRECTORY)?;
    let d = open_at(Some(&w), WAITING_DIR, libc::O_RDONLY | libc::O_DIRECTORY).map_err(|_| Refused("no root step is waiting on this machine".into()))?;
    let copy = |name: &str, cap: u64| -> Result<PathBuf, Refused> {
        let mut src = open_kept(&d, name)?.take(cap + 1);
        let path = to.join(name);
        let mut out = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(&path).map_err(|e| io(name, e))?;
        let n = std::io::copy(&mut src, &mut out).map_err(|e| io(name, e))?;
        if n > cap {
            return Err(Refused(format!("{name} is too big")));
        }
        out.sync_all().map_err(|e| io(name, e))?;
        Ok(path)
    };
    let statement = String::from_utf8(std::fs::read(copy("statement", 64 * 1024)?).map_err(|e| io("statement", e))?).map_err(|_| Refused("the statement isn't text".into()))?;
    let approval: Assertion =
        serde_json::from_slice(&std::fs::read(copy("approval.json", 64 * 1024)?).map_err(|e| io("approval.json", e))?).map_err(|e| Refused(format!("approval.json: {e}")))?;
    let bundle = copy("bundle", MAX_BUNDLE)?;
    Ok(CopiedStep { statement, approval, bundle })
}

/// The statement waiting now, read as [`copy_waiting_step`] reads it (no link, a plain file,
/// never blocking, capped), or `None`.
pub fn waiting_statement(waiting: &Path) -> Option<String> {
    let w = open_at(None, &waiting.display().to_string(), libc::O_RDONLY | libc::O_DIRECTORY).ok()?;
    let d = open_at(Some(&w), WAITING_DIR, libc::O_RDONLY | libc::O_DIRECTORY).ok()?;
    let mut b = vec![];
    open_kept(&d, "statement").ok()?.take(64 * 1024 + 1).read_to_end(&mut b).ok()?;
    String::from_utf8(b).ok()
}

/// A root step whose approval this host has checked.
#[derive(Debug, Clone)]
pub struct Checked {
    pub step: RootStep,
    /// The key whose touch it carries.
    pub signer: RootApprover,
    /// How many keys may approve a root step here now.
    pub keys: usize,
}

/// Check the approval itself: a root step, the one the operator named, for this host; signed by one
/// of this host's `[root]` keys (or a key added for them, after its 24 hours); inside its
/// window by this host's clock; a nonce this host hasn't used.
pub fn check_step(settings: &Settings, c: &CopiedStep, record: &Record, now: u64, n: u64) -> Result<Checked, Refused> {
    let s = RootStep::parse(&c.statement).map_err(|e| Refused(format!("the waiting statement isn't a root step: {e}")))?;
    if s.step != n {
        return Err(Refused(format!("the step waiting here is {}, not {n}", s.step)));
    }
    if s.host != settings.host {
        return Err(Refused(format!("the step is for {}, not {}", s.host, settings.host)));
    }
    let Some(root) = &settings.root else { return Err(Refused("this machine takes no root steps: envs.toml has no [root]".into())) };
    if let Some(why) = root.project_refusal(&s.project) {
        return Err(Refused(why));
    }
    let keys = settings.root_approvers(now);
    let signer = keys
        .iter()
        .find(|k| crate::passkey::verify(&c.statement, &c.approval, &root.origin, std::slice::from_ref(&k.key)).is_ok())
        .cloned()
        .ok_or_else(|| Refused("no [root] key of this machine signed this step (an unpinned key, another statement, or a damaged approval)".into()))?;
    s.check_fresh(now).map_err(|e| Refused(e.0))?;
    if record.step_nonces.iter().any(|(nonce, _)| *nonce == s.nonce) {
        return Err(Refused("this approval was already used here; a step that ran or failed needs a new approval".into()));
    }
    Ok(Checked { step: s, signer, keys: keys.len() })
}

/// root's own bare repo for one project, used only through [`Repo::git`]: no system or global
/// config, no hooks, no attributes file, no replace refs, no network.
pub struct Repo {
    pub dir: PathBuf,
}

impl Repo {
    /// `<git>/<project>.git`, made on first use with no template, in the commit's hash format.
    pub fn open(git_dir: &Path, project: &str, commit: &str) -> Result<Repo, Refused> {
        let dir = git_dir.join(format!("{project}.git"));
        let format = if commit.len() == 64 { "sha256" } else { "sha1" };
        let r = Repo { dir };
        match std::fs::symlink_metadata(&r.dir) {
            Ok(m) if m.is_dir() => {}
            Ok(_) => return Err(Refused(format!("{} isn't a folder", r.dir.display()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut cmd = git_command();
                cmd.args(["init", "--bare", "--quiet", "--template=", &format!("--object-format={format}"), "--"]).arg(&r.dir);
                run_git(&mut cmd, "git init")?;
            }
            Err(e) => return Err(io(&r.dir.display().to_string(), e)),
        }
        let have = String::from_utf8_lossy(&r.out(&["rev-parse", "--show-object-format"])?).trim().to_string();
        if have != format {
            return Err(Refused(format!("{project}'s repo here uses {have}, but the commit is {format}")));
        }
        Ok(r)
    }

    pub fn git(&self) -> Command {
        let mut c = git_command();
        c.arg("--git-dir").arg(&self.dir);
        c
    }

    fn out(&self, args: &[&str]) -> Result<Vec<u8>, Refused> {
        let mut cmd = self.git();
        cmd.args(args);
        run_git(&mut cmd, &format!("git {}", args.first().unwrap_or(&"")))
    }

    /// Take the bundle's objects in, then require the commit and keep it reachable here for
    /// later diffs. The bundle must be exactly what the build host makes (`build::bundle`): no
    /// prerequisites and one ref, `refs/gshank-bundle/<commit>` at the commit. Its pack goes
    /// through `git index-pack --strict`, which hashes every object and fscks it (a `..` or
    /// duplicate tree entry, a broken link: refused) before any of it is in the repo.
    pub fn intake(&self, bundle: &Path, commit: &str, keep_as: &str) -> Result<(), Refused> {
        use std::io::{Seek, SeekFrom};
        let mut f = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(bundle).map_err(|e| io("bundle", e))?;
        let mut head = vec![];
        (&mut f).take(64 * 1024).read_to_end(&mut head).map_err(|e| io("bundle", e))?;
        let end = head.windows(2).position(|w| w == b"\n\n").ok_or_else(|| Refused("the bundle has no header".into()))?;
        check_bundle_header(&String::from_utf8_lossy(&head[..end]), commit)?;
        f.seek(SeekFrom::Start(end as u64 + 2)).map_err(|e| io("bundle", e))?;
        let mut cmd = self.git();
        cmd.args(["index-pack", "--stdin", "--fix-thin", "--strict", &format!("--max-input-size={MAX_BUNDLE}")]);
        let out = cmd.stdin(Stdio::from(f)).output().map_err(|e| io("git index-pack", e))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            let why = err.lines().filter(|l| !l.trim().is_empty()).take(3).collect::<Vec<_>>().join("; ");
            return Err(Refused(format!("the bundle's objects were refused: {}", escape_line(why.as_bytes()))));
        }
        let kind = self.out(&["cat-file", "-t", commit]).map_err(|_| Refused(format!("the bundle doesn't hold commit {commit}")))?;
        if String::from_utf8_lossy(&kind).trim() != "commit" {
            return Err(Refused(format!("{commit} isn't a commit")));
        }
        self.out(&["update-ref", &format!("refs/gshank/steps/{keep_as}"), commit])?;
        Ok(())
    }

    /// Refuse a tree git could change on the way out, or that could point outside itself: a
    /// symlink (120000), a submodule (160000), or a `.gitattributes` anywhere (any case).
    /// The script must be a plain file in it.
    pub fn check_tree(&self, commit: &str, script: &str) -> Result<(), Refused> {
        let list = self.out(&["ls-tree", "-r", "-t", "-z", "--full-tree", commit])?;
        let mut script_ok = false;
        for entry in list.split(|b| *b == 0).filter(|e| !e.is_empty()) {
            let tab = entry.iter().position(|b| *b == b'\t').ok_or_else(|| Refused("git ls-tree gave an odd line".into()))?;
            let (meta, path) = (String::from_utf8_lossy(&entry[..tab]), &entry[tab + 1..]);
            let mode = meta.split(' ').next().unwrap_or("");
            let shown = escape_line(path);
            match mode {
                "120000" => return Err(Refused(format!("the commit's tree has a symlink, {shown}; root steps take none"))),
                "160000" => return Err(Refused(format!("the commit's tree has a submodule, {shown}; root steps take none"))),
                _ => {}
            }
            if path.split(|b| *b == b'/').any(|c| c.eq_ignore_ascii_case(b".gitattributes")) {
                return Err(Refused(format!("the commit's tree has {shown}; attributes can change the bytes git writes, so root steps take none")));
            }
            if path == script.as_bytes() && (mode == "100644" || mode == "100755") {
                script_ok = true;
            }
        }
        if !script_ok {
            return Err(Refused(format!("{script} isn't a plain file in commit {commit}")));
        }
        Ok(())
    }

    /// `git archive` of the commit, unpacked into `dest` (which must not exist; made 0700):
    /// folders and plain files only, 0755 or 0644 by the file's own executable bit.
    pub fn export(&self, commit: &str, dest: &Path) -> Result<(), Refused> {
        std::fs::DirBuilder::new().mode(0o700).create(dest).map_err(|e| io(&dest.display().to_string(), e))?;
        let mut child = self
            .git()
            .args(["archive", "--format=tar", &format!("{commit}^{{commit}}")])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| io("git archive", e))?;
        let out = child.stdout.take().expect("piped");
        let unpacked = unpack_tree(out, dest);
        let status = child.wait().map_err(|e| io("git archive", e))?;
        unpacked?;
        if !status.success() {
            return Err(Refused(format!("git archive of {commit} failed")));
        }
        Ok(())
    }

    /// The diff of `deploy/`, `scripts/` and the script itself from `from` to `to`, or `None`
    /// when `from` isn't in this repo. No external diff, no textconv (the trees carry no
    /// attributes anyway), paths taken literally.
    pub fn diff(&self, from: &str, to: &str, script: &str) -> Result<Option<(String, bool)>, Refused> {
        if self.out(&["cat-file", "-e", &format!("{from}^{{commit}}")]).is_err() {
            return Ok(None);
        }
        let mut cmd = self.git();
        cmd.args(["--literal-pathspecs", "diff", "--no-ext-diff", "--no-textconv", "--no-color", "--no-renames", "--text", from, to, "--", "deploy", "scripts", script]);
        let (status, text, _) = crate::run_capped(&mut cmd, MAX_DIFF + 1).map_err(|e| io("git diff", e))?;
        if !status.success() {
            return Err(Refused("git diff failed".into()));
        }
        let cut = text.len() as u64 > MAX_DIFF;
        Ok(Some((text, cut)))
    }

    /// `git diff --stat` of the whole tree from `from` to `to` (`from` known to be here).
    pub fn stat(&self, from: &str, to: &str) -> Result<String, Refused> {
        let mut cmd = self.git();
        cmd.args(["diff", "--stat=120", "--no-ext-diff", "--no-textconv", "--no-color", "--no-renames", from, to]);
        let (status, text, _) = crate::run_capped(&mut cmd, MAX_DIFF + 1).map_err(|e| io("git diff --stat", e))?;
        if !status.success() {
            return Err(Refused("git diff --stat failed".into()));
        }
        Ok(text)
    }

    /// The program (mode 100755) and binary files `to` adds or changes since `from` (`None`:
    /// its whole tree), each with what it is, by path. Binary is git's own test (a NUL early in
    /// the file); the trees carry no attributes to change it.
    pub fn programs(&self, from: Option<&str>, to: &str) -> Result<Vec<(String, &'static str)>, Refused> {
        let empty;
        let from = match from {
            Some(f) => f,
            None => {
                empty = String::from_utf8_lossy(&self.out(&["hash-object", "-t", "tree", "/dev/null"])?).trim().to_string();
                empty.as_str()
            }
        };
        let raw = self.out(&["diff-tree", "-r", "-z", "--no-renames", from, to])?;
        // Keyed on the path's bytes: two names that differ only in bytes that aren't UTF-8
        // would collide once made readable.
        let mut found: std::collections::BTreeMap<Vec<u8>, &'static str> = Default::default();
        let mut present = std::collections::BTreeSet::new();
        let mut it = raw.split(|b| *b == 0).filter(|e| !e.is_empty());
        while let Some(meta) = it.next() {
            let path = it.next().ok_or_else(|| Refused("git diff-tree gave an odd line".into()))?;
            let meta = String::from_utf8_lossy(meta);
            let f: Vec<&str> = meta.trim_start_matches(':').split(' ').collect();
            if f.len() != 5 {
                return Err(Refused("git diff-tree gave an odd line".into()));
            }
            if f[4] == "D" {
                continue;
            }
            if f[1] == "100755" {
                found.insert(path.to_vec(), "program");
            }
            present.insert(path.to_vec());
        }
        let num = self.out(&["diff-tree", "-r", "-z", "--numstat", "--no-renames", "--no-textconv", from, to])?;
        for e in num.split(|b| *b == 0) {
            if let Some(path) = e.strip_prefix(b"-\t-\t")
                && present.contains(path)
            {
                let what = if found.contains_key(path) { "program, binary" } else { "binary" };
                found.insert(path.to_vec(), what);
            }
        }
        Ok(found.into_iter().map(|(p, what)| (String::from_utf8_lossy(&p).into_owned(), what)).collect())
    }

    /// How many files the commit's tree holds.
    pub fn file_count(&self, commit: &str) -> Result<usize, Refused> {
        Ok(self.out(&["ls-tree", "-r", "-z", "--name-only", "--full-tree", commit])?.split(|b| *b == 0).filter(|e| !e.is_empty()).count())
    }
}

/// A bundle's header as the build host writes it: v2 (or v3 with only the commit's object
/// format), no prerequisite, and exactly the one ref `refs/gshank-bundle/<commit>` at it.
fn check_bundle_header(head: &str, commit: &str) -> Result<(), Refused> {
    let format = if commit.len() == 64 { "sha256" } else { "sha1" };
    let mut lines = head.split('\n');
    let v3 = match lines.next() {
        Some("# v2 git bundle") => false,
        Some("# v3 git bundle") => true,
        _ => return Err(Refused("the bundle isn't a v2 or v3 git bundle".into())),
    };
    let want = format!("{commit} refs/gshank-bundle/{commit}");
    let mut refs = 0;
    for l in lines {
        if let Some(cap) = l.strip_prefix('@') {
            if !v3 || cap != format!("object-format={format}") {
                return Err(Refused(format!("the bundle asks for {}, which root steps don't take", escape_line(l.as_bytes()))));
            }
        } else if l.starts_with('-') {
            return Err(Refused("the bundle needs objects it doesn't hold (a prerequisite); root steps take a whole history".into()));
        } else if l == want && refs == 0 {
            refs += 1;
        } else {
            return Err(Refused(format!("the bundle's ref {} isn't the one expected (refs/gshank-bundle/<commit>, once)", escape_line(l.as_bytes()))));
        }
    }
    if refs != 1 {
        return Err(Refused("the bundle names no ref".into()));
    }
    Ok(())
}

fn git_command() -> Command {
    let mut c = Command::new(GIT);
    c.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", "/nonexistent")
        .env("LC_ALL", "C")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_ATTR_NOSYSTEM", "1")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .args(["--no-replace-objects", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "core.attributesFile=/dev/null"])
        .args(["-c", "transfer.fsckObjects=true", "-c", "gc.auto=0", "-c", "maintenance.auto=false", "-c", "protocol.allow=never"])
        .current_dir("/");
    c
}

fn run_git(cmd: &mut Command, what: &str) -> Result<Vec<u8>, Refused> {
    let out = cmd.stdin(Stdio::null()).output().map_err(|e| io(what, e))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(Refused(format!("{what} failed: {}", escape_line(err.lines().last().unwrap_or("").as_bytes()))));
    }
    if out.stdout.len() as u64 > MAX_GIT_OUT {
        return Err(Refused(format!("{what} said too much")));
    }
    Ok(out.stdout)
}

/// Unpack `git archive`'s tar into `dest`: plain relative paths, folders and plain files only
/// (git's pax header skipped), each written new, never through a link.
fn unpack_tree(r: impl Read, dest: &Path) -> Result<(), Refused> {
    let mut ar = tar::Archive::new(r);
    let mut total = 0u64;
    for entry in ar.entries().map_err(|e| io("the exported tree", e))? {
        let mut entry = entry.map_err(|e| io("the exported tree", e))?;
        let kind = entry.header().entry_type();
        if kind == tar::EntryType::XGlobalHeader {
            continue;
        }
        let path = entry.path().map_err(|e| io("the exported tree", e))?.into_owned();
        if path.as_os_str().is_empty() || !path.components().all(|c| matches!(c, Component::Normal(_))) {
            return Err(Refused(format!("the exported tree has an odd path {}", escape_line(path.as_os_str().as_encoded_bytes()))));
        }
        let to = dest.join(&path);
        if kind.is_dir() {
            std::fs::DirBuilder::new().mode(0o755).create(&to).map_err(|e| io(&path.display().to_string(), e))?;
            continue;
        }
        if kind != tar::EntryType::Regular {
            return Err(Refused(format!("the exported tree has {}, which isn't a plain file", escape_line(path.as_os_str().as_encoded_bytes()))));
        }
        total += entry.header().size().map_err(|e| io("the exported tree", e))?;
        if total > MAX_TREE {
            return Err(Refused("the exported tree is too big".into()));
        }
        let mode = if entry.header().mode().unwrap_or(0) & 0o111 != 0 { 0o755 } else { 0o644 };
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(mode).custom_flags(libc::O_NOFOLLOW).open(&to).map_err(|e| io(&path.display().to_string(), e))?;
        std::io::copy(&mut entry, &mut f).map_err(|e| io(&path.display().to_string(), e))?;
        // The mode exactly, whatever the umask.
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(std::fs::Permissions::from_mode(mode)).map_err(|e| io(&path.display().to_string(), e))?;
    }
    Ok(())
}

/// The files under `deploy/` and `scripts/` that the script names, by repo path or by a file
/// name of at least four bytes, besides the script itself: what it most likely runs or installs.
/// It reads text only, so a path built up in pieces (`$R/bin`) is missed.
pub fn named_files(tree: &Path, script: &str) -> Vec<String> {
    let text = read_capped(&tree.join(script));
    let mut files = vec![];
    for top in ["deploy", "scripts"] {
        walk(&tree.join(top), &mut files);
    }
    let mut out: Vec<String> = files
        .iter()
        .filter_map(|f| {
            let rel = f.strip_prefix(tree).map(|p| p.display().to_string()).unwrap_or_default();
            let name = f.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            (rel != script && (text.contains(&rel) || (name.len() >= 4 && text.contains(&name)))).then_some(rel)
        })
        .collect();
    out.sort();
    out
}

fn read_capped(p: &Path) -> String {
    let Ok(f) = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(p) else { return String::new() };
    let mut b = vec![];
    let _ = f.take(4 << 20).read_to_end(&mut b);
    String::from_utf8_lossy(&b).into_owned()
}

/// What in the step's text points at the checker's own folder, if anything (design
/// "Upgrading the checker"): the script, or one of its [`named_files`], searched for
/// `/services/greenshank-receive` or the checker's own name (`/usr/local/sbin/gshank-apply-root`
/// is a link into that folder). A warning on top of the diff, not a gate.
pub fn replaces_checker(tree: &Path, script: &str) -> Option<String> {
    let hit = |t: String| ["/services/greenshank-receive", "gshank-apply-root"].iter().any(|m| t.contains(m));
    if hit(read_capped(&tree.join(script))) {
        return Some(script.to_string());
    }
    named_files(tree, script).into_iter().find(|f| hit(read_capped(&tree.join(f))))
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        match e.file_type() {
            Ok(t) if t.is_dir() => walk(&e.path(), out),
            Ok(t) if t.is_file() => out.push(e.path()),
            _ => {}
        }
    }
}

/// Where the checker keeps its things: the receiver's `waiting/` (read only to copy), and its
/// own folder for root steps (`/var/lib/gshank-apply-root/.root-steps`): `steps/`, `git/`.
/// `record.json` stays the deploys' one, in `/var/lib/gshank-apply-root`.
pub struct Places {
    pub waiting: PathBuf,
    pub base: PathBuf,
}

/// A step checked, its commit exported, and its screen worked out: what the approver confirms.
pub struct Prepared {
    pub step: RootStep,
    pub statement: String,
    pub signer: RootApprover,
    pub keys: usize,
    /// The exported tree: `STAGE`.
    pub tree: PathBuf,
    /// Which file names the checker's folder, if any.
    pub replaces_checker: Option<String>,
    /// The diff since the last confirmed step of this script (`None`: the first run here),
    /// and whether it was cut short.
    pub diff: Option<(String, bool)>,
    /// The script itself, for a first run.
    pub script_text: String,
    /// The `deploy/` and `scripts/` files the script names ([`named_files`]), each with its
    /// text (capped) for a first run.
    pub named: Vec<(String, String)>,
    /// `git diff --stat` of the whole tree since the last confirmed step of this script, or
    /// (first run) how many files the tree holds.
    pub whole: Whole,
    /// No step of this project has run on this host before (declined ones don't count).
    pub first_from_project: bool,
    /// Program and binary files the diff doesn't show in full: on a project's first step, all
    /// of them in the tree; after, those changed outside `deploy/` and `scripts/`.
    pub programs: Vec<(String, &'static str)>,
    /// `[root]` has no `projects`: this host takes a step from any project.
    pub any_project: bool,
}

/// How much of the whole tree changed: the stat since the last step, or the first run's count.
pub enum Whole {
    Stat(String),
    Files(usize),
}

fn script_key(s: &RootStep) -> String {
    format!("{}/{}", s.project, s.script)
}

/// Copy, check, take in, check the tree, export, and work out the diff (in that order: nothing
/// of the repo's is read before the approval is checked). `base/steps` and `base/git` must be
/// root's own folders; the program checks that.
pub fn prepare(settings: &Settings, places: &Places, record: &Record, n: u64, now: u64) -> Result<Prepared, Refused> {
    let steps = places.base.join("steps");
    let tmp = steps.join(format!(".incoming-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::DirBuilder::new().mode(0o700).create(&tmp).map_err(|e| io(&tmp.display().to_string(), e))?;
    let checked = copy_waiting_step(&places.waiting, &tmp).and_then(|c| Ok((check_step(settings, &c, record, now, n)?, c)));
    let (checked, copied) = match checked {
        Ok(x) => x,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&tmp);
            return Err(e);
        }
    };
    let s = &checked.step;
    let dir = steps.join(format!("{}-{}", s.step, s.nonce));
    // A step prepared before and left unconfirmed is prepared again from the start.
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::rename(&tmp, &dir).map_err(|e| io("the step's folder", e))?;
    let repo = Repo::open(&places.base.join("git"), &s.project, &s.commit)?;
    repo.intake(&dir.join("bundle"), &s.commit, &s.nonce)?;
    repo.check_tree(&s.commit, &s.script)?;
    let tree = dir.join("tree");
    repo.export(&s.commit, &tree)?;
    let (diff, whole) = match record.step_commits.get(&script_key(s)) {
        Some(from) => match repo.diff(from, &s.commit, &s.script)? {
            Some((t, cut)) => (Some((format!("{from}\n{t}"), cut)), Whole::Stat(repo.stat(from, &s.commit)?)),
            None => (None, Whole::Files(repo.file_count(&s.commit)?)),
        },
        None => (None, Whole::Files(repo.file_count(&s.commit)?)),
    };
    // Only steps that ran count (confirm notes them), so a declined first step stays first.
    let first_from_project = !record.step_commits.keys().any(|k| k.strip_prefix(&s.project).is_some_and(|r| r.starts_with('/')));
    let since = diff.as_ref().and_then(|(t, _)| t.split_once('\n').map(|(f, _)| f.to_string()));
    let programs =
        repo.programs(since.as_deref(), &s.commit)?.into_iter().filter(|(p, _)| first_from_project || !(p.starts_with("deploy/") || p.starts_with("scripts/"))).collect();
    let mut script_text = vec![];
    std::fs::File::open(tree.join(&s.script)).and_then(|f| f.take(MAX_DIFF).read_to_end(&mut script_text)).map_err(|e| io(&s.script, e))?;
    // The named files' text, within one cap for them all (shown on a first run only).
    let mut room = MAX_DIFF as usize;
    let named = named_files(&tree, &s.script)
        .into_iter()
        .map(|f| {
            let mut t = read_capped(&tree.join(&f));
            if t.len() > room {
                let mut cut = room;
                while !t.is_char_boundary(cut) {
                    cut -= 1;
                }
                t.truncate(cut);
                t.push_str("\n... (cut: the files shown here are capped at 1 MB in all)");
            }
            room -= t.len().min(room);
            (f, t)
        })
        .collect();
    Ok(Prepared {
        named,
        whole,
        first_from_project,
        programs,
        any_project: settings.root.as_ref().is_some_and(|r| r.projects.is_none()),
        replaces_checker: replaces_checker(&tree, &s.script),
        step: checked.step.clone(),
        statement: copied.statement,
        signer: checked.signer,
        keys: checked.keys,
        tree,
        diff,
        script_text: String::from_utf8_lossy(&script_text).into_owned(),
    })
}

/// The facts the operator checks against their phone, shown at the top of the screen and again just
/// before the question: project, host, commit, script, arguments, signer, and (for `run <n>`
/// only) the short code. With no number they type the code from their phone, so it isn't shown.
pub fn summary(p: &Prepared, host: &str, show_code: bool) -> String {
    let s = &p.step;
    let mut o = format!("\nRoot step {} for {} on {host}\n", s.step, s.project);
    if show_code {
        o.push_str(&format!("  short code  {}   (it must match the code on your phone)\n", short_code(&p.statement)));
    }
    o.push_str(&format!("  commit      {}   (not checked against any branch)\n", s.commit));
    o.push_str(&format!("  script      {}\n", s.script));
    o.push_str(&format!("  arguments   {}\n", if s.args.is_empty() { "(none)".to_string() } else { s.args.join(" ") }));
    o.push_str(&format!("  approved by {} ({}); this host has {} [root] key(s)\n", escape_line(p.signer.name.as_bytes()), crate::passkey::fingerprint(&p.signer.key), p.keys));
    if let Some(f) = &p.replaces_checker {
        o.push_str(&format!("  !! REPLACES THE CHECKER ({})\n", escape_line(f.as_bytes())));
    }
    o
}

/// The host's screen, from the verified copy: every byte that came from the repo escaped.
pub fn screen(p: &Prepared, host: &str, show_code: bool) -> String {
    let s = &p.step;
    let mut o = String::new();
    if p.any_project {
        o.push_str("!! This machine takes root steps from ANY project: [root] in envs.toml has no projects list.\n");
    }
    if p.first_from_project {
        o.push_str(&format!("!! FIRST root step from {} on {host}: nothing of {} has run here as root before.\n", s.project, s.project));
    }
    o.push_str(&summary(p, host, show_code));
    o.push_str(&format!("  good until  {} by this host's clock\n", format_time(s.not_after)));
    o.push_str("  The commit is the one approved, wherever it came from: no branch is checked.\n");
    if let Some(f) = &p.replaces_checker {
        o.push_str(&format!(
            "\n!! REPLACES THE CHECKER: {} names /services/greenshank-receive. Its binary must be built by\n!! gshank-build from this commit, with its hash pinned in the script.\n",
            escape_line(f.as_bytes())
        ));
    }
    if !p.named.is_empty() {
        o.push_str("\n== Files in deploy/ and scripts/ the script names (it may run them):\n");
        for (f, _) in &p.named {
            o.push_str(&format!("   {}\n", escape_line(f.as_bytes())));
        }
    }
    if !p.programs.is_empty() {
        // The list is since the script's last confirmed step only if it has one.
        let head = match (p.first_from_project, &p.diff) {
            (true, _) => "Program and binary files in the tree",
            (false, None) => "Program and binary files in the tree outside deploy/ and scripts/",
            (false, Some(_)) => "Program and binary files changed outside deploy/ and scripts/",
        };
        o.push_str(&format!("\n== {head} (not shown in full below): {}\n", p.programs.len()));
        for (f, what) in p.programs.iter().take(MAX_PROGRAMS) {
            o.push_str(&format!("   {}  ({what})\n", escape_line(f.as_bytes())));
        }
        if p.programs.len() > MAX_PROGRAMS {
            o.push_str(&format!("   ... and {} more\n", p.programs.len() - MAX_PROGRAMS));
        }
    }
    match &p.whole {
        Whole::Stat(t) => {
            o.push_str("\n== The whole tree since the last step of this script you confirmed here (git diff --stat):\n");
            if t.trim().is_empty() {
                o.push_str("   (nothing)\n");
            }
            for l in t.lines() {
                o.push_str(&format!("  {}\n", escape_line(l.as_bytes())));
            }
        }
        Whole::Files(n) => o.push_str(&format!("\n== The whole tree: {n} file(s); none of it has run here before\n")),
    }
    match &p.diff {
        Some((text, cut)) => {
            let (from, body) = text.split_once('\n').unwrap_or((text, ""));
            o.push_str(&format!("\n== What changed in deploy/, scripts/ and the script since {}, the last step of it you confirmed here:\n", &from[..from.len().min(12)]));
            if body.trim().is_empty() {
                o.push_str("   (nothing)\n");
            }
            for l in body.lines() {
                o.push_str(&format!("  {}\n", escape_line(l.as_bytes())));
            }
            if *cut {
                o.push_str("   ... (the diff was cut at 1 MB)\n");
            }
        }
        None => {
            o.push_str(&format!("\n== The whole script (its first run here, or the last one's commit is gone): {}\n", s.script));
            for (i, l) in p.script_text.lines().enumerate() {
                o.push_str(&format!("{:4}  {}\n", i + 1, escape_line(l.as_bytes())));
            }
            for (f, t) in &p.named {
                o.push_str(&format!("\n== {} (named by the script):\n", escape_line(f.as_bytes())));
                for (i, l) in t.lines().enumerate() {
                    o.push_str(&format!("{:4}  {}\n", i + 1, escape_line(l.as_bytes())));
                }
            }
        }
    }
    o
}

/// Before the screen shows: use the nonce up (kept until `not_after` + 1 h), whatever the
/// answer will be ("no", a wrong code, Ctrl-C, a dropped session). Saved before it shows.
pub fn burn(record: &mut Record, p: &Prepared) {
    record.step_nonces.push((p.step.nonce.clone(), p.step.not_after + NONCE_KEEP_SECS));
}

/// Before the run, after the operator's yes: note the commit for the next diff. A declined step
/// never gets here, so it can't move the diff's baseline (a change it showed stays in the
/// next step's diff).
pub fn confirm(record: &mut Record, p: &Prepared) {
    record.step_commits.insert(script_key(&p.step), p.step.commit.clone());
}

/// `SUDO_USER` as sudo sets it: a plain user name.
pub fn user_ok(u: &str) -> bool {
    (1..=32).contains(&u.len())
        && u.bytes().next().is_some_and(|b| b.is_ascii_lowercase() || b == b'_')
        && u.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Run the step: `bash <tree>/<script> <args>` as an argv list, the environment cleared and
/// set here (`PATH`, `STAGE`, `SUDO_USER`), in `/`, with umask 022. Its output goes to the
/// terminal.
pub fn execute(p: &Prepared, sudo_user: &str) -> Result<std::process::ExitStatus, Refused> {
    if !user_ok(sudo_user) {
        return Err(Refused("SUDO_USER isn't a plain user name".into()));
    }
    let mut cmd = Command::new(BASH);
    cmd.arg(p.tree.join(&p.step.script)).args(&p.step.args).env_clear().env("PATH", STEP_PATH).env("STAGE", &p.tree).env("SUDO_USER", sudo_user).current_dir("/");
    // SAFETY: umask has no preconditions; set for the child and put back after.
    let old = unsafe { libc::umask(0o022) };
    let r = cmd.status();
    // SAFETY: as above.
    unsafe { libc::umask(old) };
    let _ = std::io::stdout().flush();
    r.map_err(|e| io("bash", e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::passkey::testkit::{Knobs, ORIGIN, assertion, key, pinned};

    const NOW: u64 = 1_793_440_000;

    fn settings(root_keys: &[u8]) -> Settings {
        let keys: Vec<String> = root_keys.iter().map(|k| format!("\"{}\"", pinned(&key(*k)))).collect();
        let deploy_key = pinned(&key(7));
        let t = format!(
            "host = \"build1\"\n[env.auth]\napp = \"signin\"\napp_dir = \"/services/signin\"\napp_user = \"signin\"\ngated = true\npasskeys = [\"{deploy_key}\"]\norigin = \"{ORIGIN}\"\n[root]\npasskeys = [{}]\norigin = \"{ORIGIN}\"\n",
            keys.join(", ")
        );
        Settings::parse(&t).unwrap()
    }

    fn step(n: u64) -> RootStep {
        RootStep {
            step: n,
            project: "auth".into(),
            host: "build1".into(),
            commit: "a91e3c24e3257fb6677e111ac1c179b028581415".into(),
            script: "scripts/x.sh".into(),
            args: vec!["--check".into()],
            not_before: NOW - 60,
            not_after: NOW - 60 + 24 * 3600,
            nonce: "0123456789abcdef0123456789abcdef".into(),
        }
    }

    fn copied(text: &str, k: u8) -> CopiedStep {
        CopiedStep { statement: text.to_string(), approval: assertion(&key(k), text, Knobs::default()), bundle: PathBuf::new() }
    }

    #[test]
    fn root_keys_are_the_hosts_own_and_parsed_strictly() {
        let s = settings(&[1, 2]);
        assert_eq!(s.root_approvers(NOW).len(), 2);
        assert_eq!(s.root_approvers(NOW)[0].name, "pinned in [root]");
        let base = "host = \"build1\"\n[env]\n";
        assert!(Settings::parse(&format!("{base}[root]\npasskeys = []\norigin = \"{ORIGIN}\"\n")).unwrap_err().0.contains("no passkeys"));
        assert!(Settings::parse(&format!("{base}[root]\npasskeys = [\"es256:xx\"]\norigin = \"{ORIGIN}\"\n")).is_err(), "a bad key");
        assert!(Settings::parse(&format!("{base}[root]\npasskeys = [\"{}\"]\norigin = \"http://x\"\n", pinned(&key(1)))).is_err(), "a bad origin");
        assert!(Settings::parse(&format!("{base}[root]\npasskeys = [\"{}\"]\norigin = \"{ORIGIN}\"\nextra = 1\n", pinned(&key(1)))).is_err(), "an unknown field");
        assert!(Settings::parse(base).unwrap().root_approvers(NOW).is_empty(), "no [root]: nobody");
        // [root] projects: root's own list of whose steps this host takes.
        let with = |ps: &str| Settings::parse(&format!("{base}[root]\npasskeys = [\"{}\"]\norigin = \"{ORIGIN}\"\nprojects = {ps}\n", pinned(&key(1))));
        assert!(with("[]").unwrap_err().0.contains("projects is empty"));
        assert!(with("[\"auth\", \"auth\"]").unwrap_err().0.contains("twice"));
        for bad in ["[\"Auth\"]", "[\"a b\"]", "[\"../x\"]", "[\"\"]"] {
            assert!(with(bad).unwrap_err().0.contains("plain project name"), "{bad}");
        }
        let s = with("[\"auth\", \"greenshank\"]").unwrap();
        let root = s.root.as_ref().unwrap();
        assert_eq!(root.project_refusal("auth"), None);
        assert!(root.project_refusal("signin").unwrap().contains("only from auth, greenshank"));
        assert_eq!(settings(&[1]).root.unwrap().project_refusal("anything"), None, "no list: any project");
    }

    #[test]
    fn a_step_from_a_project_root_doesnt_list_is_refused() {
        let mut s = settings(&[1]);
        s.root.as_mut().unwrap().projects = Some(vec!["greenshank".into()]);
        let t = step(12).to_text();
        let e = check_step(&s, &copied(&t, 1), &Record::default(), NOW, 12).unwrap_err().0;
        assert!(e.contains("only from greenshank") && e.contains("not auth"), "{e}");
        s.root.as_mut().unwrap().projects = Some(vec!["greenshank".into(), "auth".into()]);
        assert!(check_step(&s, &copied(&t, 1), &Record::default(), NOW, 12).is_ok());
    }

    #[test]
    fn the_mark_only_rises_and_refuses_a_step_at_or_below_it() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(read_mark(d.path()).unwrap(), 0, "none yet");
        raise_mark(d.path(), 12).unwrap();
        raise_mark(d.path(), 7).unwrap();
        assert_eq!(read_mark(d.path()).unwrap(), 12, "never lowered");
        let mode = std::os::unix::fs::MetadataExt::mode(&std::fs::metadata(d.path().join(MARK_FILE)).unwrap()) & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(mark_refusal(13, 12), None);
        for n in [12, 3] {
            let e = mark_refusal(n, 12).unwrap();
            assert!(e.contains("not above 12") && e.contains(&format!("gshank-apply-root run {n}")), "{e}");
        }
        std::fs::write(d.path().join(MARK_FILE), "x\n").unwrap();
        assert!(read_mark(d.path()).unwrap_err().0.contains("isn't a step number"), "a damaged mark is refused, not read as 0");
    }

    #[test]
    fn an_added_key_counts_for_root_only_if_root_lists_it_and_after_its_day() {
        use crate::addedkeys::{Added, WAIT_SECS, key_id};
        let mut s = settings(&[1]);
        let add = |by: u8, origin: &str, at: u64| Added {
            key: pinned(&key(9)),
            name: "YubiKey".into(),
            origin: origin.into(),
            added_at: at,
            active_from: at + WAIT_SECS,
            approved_by: key_id(&pinned(&key(by))),
        };
        // Not listed in [root]: approved by a [root] key, or (a desktop's key) by
        // the env's key so that it counts for the env's deploys, it never counts for root.
        s.added.keys = vec![add(1, ORIGIN, NOW)];
        assert_eq!(s.root_approvers(NOW + 30 * 24 * 3600).len(), 1, "approved by a root key alone isn't enough");
        s.added.keys = vec![add(7, ORIGIN, NOW)];
        assert!(s.approvers(s.env("auth").unwrap(), NOW + WAIT_SECS).contains(&pinned(&key(9))), "it does count for the env's deploys");
        assert_eq!(s.root_approvers(NOW + 30 * 24 * 3600).len(), 1, "but not for root");
        s.added.keys = vec![add(1, ORIGIN, NOW)];
        // Listed in [root]: it counts, after its 24 hours, whoever approved it.
        s.root.as_mut().unwrap().added = vec![key_id(&pinned(&key(9)))];
        assert_eq!(s.root_approvers(NOW + WAIT_SECS - 1).len(), 1, "not before its 24 hours");
        assert_eq!(s.root_approvers(NOW + WAIT_SECS).last().unwrap().name, "YubiKey");
        s.added.keys = vec![add(7, ORIGIN, NOW)];
        assert_eq!(s.root_approvers(NOW + WAIT_SECS).len(), 2, "listed: the approver doesn't matter");
        // Listed, but another origin, a cancelled key, or a file claiming an early active_from.
        s.added.keys = vec![add(1, "https://other.example", NOW)];
        assert_eq!(s.root_approvers(NOW + WAIT_SECS).len(), 1);
        s.added.keys = vec![add(1, ORIGIN, NOW)];
        s.added.refused = vec![key_id(&pinned(&key(9)))];
        assert_eq!(s.root_approvers(NOW + WAIT_SECS).len(), 1);
        s.added.refused.clear();
        s.added.keys = vec![Added { active_from: NOW, ..add(1, ORIGIN, NOW) }];
        assert_eq!(s.root_approvers(NOW + 10).len(), 1, "24 hours from added_at, whatever active_from says");
        // `added` takes key ids only.
        let bad = format!("host = \"build1\"\n[env]\n[root]\npasskeys = [\"{}\"]\norigin = \"{ORIGIN}\"\nadded = [\"{}\"]\n", pinned(&key(1)), pinned(&key(9)));
        assert!(Settings::parse(&bad).unwrap_err().0.contains("isn't a key id"));
    }

    #[test]
    fn the_approval_is_checked_against_root_keys_the_window_and_the_nonce() {
        let s = settings(&[1]);
        let text = step(12).to_text();
        let r = Record::default();
        let ok = check_step(&s, &copied(&text, 1), &r, NOW, 12).unwrap();
        assert_eq!((ok.step.step, ok.keys), (12, 1));
        let refused = |c: CopiedStep, r: &Record, now: u64, n: u64| check_step(&s, &c, r, now, n).unwrap_err().0;
        assert!(refused(copied(&text, 1), &r, NOW, 13).contains("is 12, not 13"), "the number typed must be the step's");
        assert!(refused(copied(&text, 7), &r, NOW, 12).contains("no [root] key"), "the deploy env's key doesn't count");
        assert!(refused(copied(&text, 8), &r, NOW, 12).contains("no [root] key"), "an unpinned key");
        assert!(refused(copied(&text, 1), &r, NOW + 24 * 3600, 12).contains("expired"));
        let mut used = Record::default();
        used.step_nonces.push((step(12).nonce, NOW + 99_999));
        assert!(refused(copied(&text, 1), &used, NOW, 12).contains("already used"), "a replay");
        // Another host's step, and a touch over another statement.
        let other = RootStep { host: "hub1".into(), ..step(12) }.to_text();
        assert!(refused(copied(&other, 1), &r, NOW, 12).contains("not build1"));
        let mut c = copied(&text, 1);
        c.approval = assertion(&key(1), &RootStep { args: vec!["--other".into()], ..step(12) }.to_text(), Knobs::default());
        assert!(refused(c, &r, NOW, 12).contains("no [root] key"), "signed other arguments");
        // No [root] at all.
        let none = Settings::parse("host = \"build1\"\n[env]\n").unwrap();
        assert!(check_step(&none, &copied(&text, 1), &r, NOW, 12).unwrap_err().0.contains("no [root]"));
    }

    #[test]
    fn no_other_kind_of_signature_is_taken_for_a_root_step() {
        // A touch over a deploy (or add-key) statement doesn't verify for any root step text,
        // and isn't a root step to begin with.
        let s = settings(&[1]);
        let deploy = gshank_statement::Statement::Deploy(gshank_statement::Deploy {
            target_seq: 12,
            deployment: 1,
            project: "auth".into(),
            env: "auth".into(),
            host: "build1".into(),
            app: "signin".into(),
            release: "v1".into(),
            commit: step(12).commit,
            artifact: format!("blake3:{}", "0".repeat(64)),
            from: None,
            not_before: NOW - 60,
            not_after: NOW + 600,
            hotfix: false,
            nonce: step(12).nonce,
        })
        .to_text();
        assert!(check_step(&s, &copied(&deploy, 1), &Record::default(), NOW, 12).unwrap_err().0.contains("isn't a root step"));
        let mut c = copied(&step(12).to_text(), 1);
        c.approval = assertion(&key(1), &deploy, Knobs::default());
        assert!(check_step(&s, &c, &Record::default(), NOW, 12).unwrap_err().0.contains("no [root] key"));
        // And a root step's touch doesn't approve a deploy.
        let a = assertion(&key(1), &step(12).to_text(), Knobs::default());
        assert!(crate::passkey::verify(&deploy, &a, ORIGIN, &[pinned(&key(1))]).is_err());
    }

    #[test]
    fn the_short_code_is_the_statements_and_user_names_are_plain() {
        let t = step(12).to_text();
        let c = short_code(&t);
        assert_eq!((c.len(), &c[4..5], &c[9..10], &c[14..15]), (19, "-", "-", "-"));
        let h = crate::applyroot::sha256_hex(t.as_bytes());
        assert_eq!(c.replace('-', ""), h[..16]);
        // Its first half is the 8-hex code an older screen shows.
        assert_eq!(&c[..9], format!("{}-{}", &h[..4], &h[4..8]));
        assert_ne!(short_code(&step(13).to_text()), c);
        // Typed: case, dashes and spaces ignored; all 16 needed.
        for typed in [c.clone(), c.to_uppercase(), c.replace('-', ""), c.replace('-', " "), format!(" {} ", c.replace('-', ""))] {
            assert!(code_matches(&typed, &t), "{typed:?}");
        }
        for typed in [&c[..9], "", &short_code(&step(13).to_text()), &format!("{c}0"), "12"] {
            assert!(!code_matches(typed, &t), "{typed:?}");
        }
        for u in ["alice", "_svc", "a-b_1"] {
            assert!(user_ok(u), "{u}");
        }
        for u in ["", "Alice", "1abc", "a b", "a;b", &"a".repeat(33)] {
            assert!(!user_ok(u), "{u}");
        }
    }

    #[test]
    fn the_checker_mark_finds_its_folder_in_the_script_and_files_it_names() {
        let d = tempfile::tempdir().unwrap();
        let t = d.path();
        std::fs::create_dir_all(t.join("scripts/install")).unwrap();
        std::fs::create_dir_all(t.join("deploy")).unwrap();
        std::fs::write(t.join("scripts/a.sh"), "install -m 0755 x /services/greenshank-receive/bin/gshank-apply-root\n").unwrap();
        assert_eq!(replaces_checker(t, "scripts/a.sh").as_deref(), Some("scripts/a.sh"));
        std::fs::write(t.join("scripts/b.sh"), "bash \"$STAGE/deploy/swap-checker.sh\"\n").unwrap();
        std::fs::write(t.join("deploy/swap-checker.sh"), "cp new /services/greenshank-receive/bin/\n").unwrap();
        assert_eq!(replaces_checker(t, "scripts/b.sh").as_deref(), Some("deploy/swap-checker.sh"), "a file the script runs");
        std::fs::write(t.join("scripts/c.sh"), "echo hello\n").unwrap();
        assert_eq!(replaces_checker(t, "scripts/c.sh"), None, "a file the script doesn't name isn't counted");
        std::fs::write(t.join("scripts/d.sh"), "install -m 0755 new /usr/local/sbin/gshank-apply-root\n").unwrap();
        assert_eq!(replaces_checker(t, "scripts/d.sh").as_deref(), Some("scripts/d.sh"), "the checker by its link's name");
        assert_eq!(named_files(t, "scripts/b.sh"), ["deploy/swap-checker.sh"]);
        assert!(named_files(t, "scripts/c.sh").is_empty());
    }
}

/// End to end, in process, with real git and bash (docs/root-step.md, "Tests"): the receiver's
/// `root-step` keeps a step, then the checker's [`prepare`], [`confirm`] and [`execute`] run it,
/// or refuse it for each of the pilot's reasons. Only the root-only parts (sudo, `/dev/tty`,
/// root's folders' owner checks) are the program's and left out.
#[cfg(test)]
mod e2e {
    use super::*;
    use crate::passkey::testkit::{Knobs, ORIGIN, assertion, key, pinned};
    use crate::serve::{Outcome, Paths, serve};

    const NOW: u64 = 1_793_440_000;
    const SCRIPT: &str = "#!/bin/bash\nset -eu\nout=$1; shift\n{ env | sort; echo \"args=$*\"; echo \"pwd=$(pwd)\"; echo \"umask=$(umask)\"; } > \"$out\"\n";

    struct Rig {
        _d: tempfile::TempDir,
        dir: PathBuf,
        src: PathBuf,
        p: Paths,
        places: Places,
        settings: Settings,
    }

    fn git(dir: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(["-c", "user.name=t", "-c", "user.email=t@t", "-c", "init.defaultBranch=main", "-c", "commit.gpgsign=false"])
            .args(args)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    }

    fn rig() -> Rig {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().to_path_buf();
        assert!(gshank_statement::root_arg_ok(&dir.join("out").display().to_string()), "the test's folder must be a plain path: {}", dir.display());
        let src = dir.join("src");
        std::fs::create_dir_all(src.join("scripts")).unwrap();
        git(&src, &["init", "-q"]);
        std::fs::write(src.join("scripts/x.sh"), SCRIPT).unwrap();
        git(&src, &["add", "-A"]);
        git(&src, &["commit", "-qm", "one"]);
        let p = Paths {
            waiting: dir.join("waiting"),
            live_root: format!("{}/live/", dir.display()),
            settings: dir.join("envs.toml"),
            state: dir.join("state"),
            freeze: dir.join("freeze"),
            incoming: dir.join("incoming"),
            metrics: dir.join("metrics.prom"),
            helper: vec![],
            run_dir: dir.join("run"),
            root_requests: true,
            sealing: dir.join("sealing"),
            seal_here: None,
        };
        let toml = format!(
            "host = \"build1\"\n[env.auth]\napp = \"signin\"\napp_dir = \"/services/signin\"\napp_user = \"signin\"\ngated = true\npasskeys = [\"{}\"]\norigin = \"{ORIGIN}\"\n[root]\npasskeys = [\"{}\"]\norigin = \"{ORIGIN}\"\n",
            pinned(&key(7)),
            pinned(&key(1))
        );
        std::fs::write(&p.settings, toml).unwrap();
        let settings = Settings::load(&p.settings).unwrap();
        let base = dir.join("base");
        for f in ["steps", "git"] {
            std::fs::DirBuilder::new().recursive(true).mode(0o700).create(base.join(f)).unwrap();
        }
        let places = Places { waiting: p.waiting.clone(), base };
        Rig { _d: d, dir, src, p, places, settings }
    }

    impl Rig {
        fn head(&self) -> String {
            git(&self.src, &["rev-parse", "HEAD"])
        }

        /// As the build host makes it (`build::bundle`): one ref, `refs/gshank-bundle/<commit>`.
        fn bundle(&self, name: &str) -> PathBuf {
            self.bundle_of(name, &self.head())
        }

        fn bundle_of(&self, name: &str, commit: &str) -> PathBuf {
            let b = self.dir.join(name);
            let r = format!("refs/gshank-bundle/{commit}");
            git(&self.src, &["update-ref", &r, commit]);
            git(&self.src, &["bundle", "create", "-q", &b.display().to_string(), &r]);
            git(&self.src, &["update-ref", "-d", &r]);
            b
        }

        fn step(&self, n: u64, commit: &str) -> RootStep {
            RootStep {
                step: n,
                project: "auth".into(),
                host: "build1".into(),
                commit: commit.into(),
                script: "scripts/x.sh".into(),
                args: vec![self.dir.join(format!("out-{n}")).display().to_string(), "--check".into(), "a=b".into()],
                not_before: NOW - 60,
                not_after: NOW - 60 + 24 * 3600,
                nonce: format!("{n:032x}"),
            }
        }

        /// As the build host sends it: through the receiver's `root-step`.
        fn send(&self, statement: &str, signed: &str, k: u8, bundle: &Path, now: u64) -> crate::serve::Report {
            let bytes = std::fs::read(bundle).unwrap();
            let header = serde_json::json!({ "statement": statement, "approval": assertion(&key(k), signed, Knobs::default()), "artifact_bytes": bytes.len() });
            let mut input = serde_json::to_vec(&header).unwrap();
            input.push(b'\n');
            input.extend(bytes);
            serve(&self.p, "root-step", &mut std::io::Cursor::new(input), now, true)
        }

        /// As if the receiver were bypassed: straight into its folder, for the checker alone.
        fn place(&self, statement: &str, signed: &str, k: u8, bundle: &Path) {
            let d = self.p.waiting.join(WAITING_DIR);
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("statement"), statement).unwrap();
            std::fs::write(d.join("approval.json"), serde_json::to_string(&assertion(&key(k), signed, Knobs::default())).unwrap()).unwrap();
            std::fs::copy(bundle, d.join("bundle")).unwrap();
        }

        fn prepare(&self, record: &Record, n: u64, now: u64) -> Result<Prepared, Refused> {
            prepare(&self.settings, &self.places, record, n, now)
        }

        /// A commit on top of main holding what `change` writes, sent as a signed step `n`.
        fn commit_with(&self, change: impl Fn(&Path)) -> String {
            change(&self.src);
            git(&self.src, &["add", "-A"]);
            git(&self.src, &["commit", "-qm", "change"]);
            self.head()
        }
    }

    #[test]
    fn a_step_runs_once_with_only_the_environment_it_names_and_then_shows_its_diff() {
        let r = rig();
        let (commit, b) = (r.head(), r.bundle("b1"));
        let st = r.step(1, &commit).to_text();
        let rep = r.send(&st, &st, 1, &b, NOW);
        assert_eq!(rep.outcome, Outcome::RootStepWaiting, "{}", rep.message);
        // The asking agent sees this message: it names the command, never the code.
        assert!(rep.message.contains("gshank-apply-root run and type") && !rep.message.contains(&short_code(&st)[..9]), "{}", rep.message);

        assert_eq!(waiting_statement(&r.p.waiting).as_deref(), Some(st.as_str()));
        let mut record = Record::default();
        let p = r.prepare(&record, 1, NOW).unwrap();
        let shown = screen(&p, "build1", true);
        for want in [
            commit.as_str(),
            "scripts/x.sh",
            "--check a=b",
            &short_code(&st),
            "pinned in [root]",
            "1 [root] key(s)",
            "The whole script",
            "out=$1; shift",
            "The whole tree: 1 file(s)",
        ] {
            assert!(shown.contains(want), "the screen lacks {want:?}:\n{shown}");
        }
        assert!(!shown.contains("REPLACES THE CHECKER"));
        burn(&mut record, &p);
        confirm(&mut record, &p);
        assert!(execute(&p, "alice").unwrap().success());
        let out = std::fs::read_to_string(r.dir.join("out-1")).unwrap();
        let env: Vec<&str> = out.lines().filter(|l| !l.starts_with("args=") && !l.starts_with("pwd=") && !l.starts_with("umask=")).collect();
        // bash itself adds PWD, SHLVL and _; nothing else of the caller's gets through.
        let names: Vec<&str> = env.iter().map(|l| l.split('=').next().unwrap()).collect();
        assert_eq!(names, ["PATH", "PWD", "SHLVL", "STAGE", "SUDO_USER", "_"], "{out}");
        assert!(out.contains(&format!("PATH={STEP_PATH}\n")) && out.contains("SUDO_USER=alice\n"), "{out}");
        assert!(out.contains(&format!("STAGE={}\n", p.tree.display())), "{out}");
        assert!(out.contains("args=--check a=b\npwd=/\numask=0022\n"), "{out}");
        assert_eq!(std::fs::read_to_string(p.tree.join("scripts/x.sh")).unwrap(), SCRIPT, "STAGE holds the commit's tree");
        let mode = |q: &Path| std::os::unix::fs::MetadataExt::mode(&std::fs::metadata(q).unwrap()) & 0o777;
        assert_eq!(mode(&p.tree), 0o700, "the copy is root's alone");

        // Replay: the same approval again, through the receiver, is refused by the checker.
        assert_eq!(r.send(&st, &st, 1, &b, NOW + 5).outcome, Outcome::RootStepWaiting);
        assert!(r.prepare(&record, 1, NOW + 5).err().unwrap().0.contains("already used"));

        // The next step of the same script shows only what changed since the one confirmed.
        let c2 = r.commit_with(|s| std::fs::write(s.join("scripts/x.sh"), format!("{SCRIPT}echo two\n")).unwrap());
        let st2 = r.step(2, &c2).to_text();
        assert_eq!(r.send(&st2, &st2, 1, &r.bundle("b2"), NOW).outcome, Outcome::RootStepWaiting);
        let p2 = r.prepare(&record, 2, NOW).unwrap();
        let shown = super::screen(&p2, "build1", true);
        assert!(shown.contains("+echo two") && shown.contains(&format!("since {}", &commit[..12])) && !shown.contains("The whole script"), "{shown}");
        assert!(shown.contains("(git diff --stat):\n   scripts/x.sh | 1 +\n"), "the whole tree's stat: {shown}");
        // The summary, shown again just before the question.
        let again = summary(&p2, "build1", true);
        for want in [c2.as_str(), &short_code(&st2), "scripts/x.sh", "--check a=b", "approved by pinned in [root]", "on build1", "for auth"] {
            assert!(again.contains(want), "the summary lacks {want:?}:\n{again}");
        }
    }

    /// docs/root-step-hosts.md §3: a shown step's approval is used up whatever the answer; a
    /// decline moves neither the diff's baseline nor "first step"; program and binary files are
    /// listed; the receiver says which step waits, and refuses a project root doesn't list.
    #[test]
    fn a_declined_step_is_used_up_and_hides_nothing_from_the_next() {
        let mut r = rig();
        let (c1, b1) = (r.head(), r.bundle("b1"));
        let st1 = r.step(1, &c1).to_text();
        assert_eq!(r.send(&st1, &st1, 1, &b1, NOW).outcome, Outcome::RootStepWaiting);
        let status = serve(&r.p, "status", &mut std::io::Cursor::new(vec![]), NOW, true);
        let d = status.detail.unwrap();
        assert_eq!((d["root_step"]["step"].as_u64(), d["root_step"]["project"].as_str()), (Some(1), Some("auth")), "status says which step waits");

        let mut record = Record::default();
        let p1 = r.prepare(&record, 1, NOW).unwrap();
        let shown = screen(&p1, "build1", false);
        assert!(shown.starts_with("!! This machine takes root steps from ANY project"), "{shown}");
        assert!(shown.contains("!! FIRST root step from auth on build1") && shown.contains("not checked against any branch"), "{shown}");
        assert!(!shown.contains(&short_code(&st1)) && !shown.contains(&short_code(&st1)[..9]), "with no number the code isn't shown: {shown}");
        assert!(summary(&p1, "build1", true).contains(&short_code(&st1)));
        // Shown, then declined: only burned.
        burn(&mut record, &p1);
        assert!(r.prepare(&record, 1, NOW).err().unwrap().0.contains("already used"), "a declined step never runs later");

        // The next step: still the project's first (nothing ran), and its diff still from the
        // start, so the declined change is shown in full. A program and a binary file are listed.
        let c2 = r.commit_with(|s| {
            std::fs::write(s.join("scripts/x.sh"), format!("{SCRIPT}echo declined\n")).unwrap();
            std::fs::create_dir_all(s.join("bin")).unwrap();
            std::fs::write(s.join("bin/tool"), "#!/bin/sh\n").unwrap();
            std::fs::set_permissions(s.join("bin/tool"), std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
            std::fs::write(s.join("blob.bin"), b"\x7fELF\0\0\x01").unwrap();
        });
        let st2 = r.step(2, &c2).to_text();
        assert_eq!(r.send(&st2, &st2, 1, &r.bundle("b2"), NOW).outcome, Outcome::RootStepWaiting);
        let p2 = r.prepare(&record, 2, NOW).unwrap();
        let shown = screen(&p2, "build1", true);
        assert!(p2.first_from_project && p2.diff.is_none() && shown.contains("echo declined"), "{shown}");
        assert!(shown.contains("Program and binary files in the tree (not shown in full below): 2\n   bin/tool  (program)\n   blob.bin  (binary)\n"), "{shown}");
        burn(&mut record, &p2);
        confirm(&mut record, &p2);

        // After one ran: no banner; only program or binary changes outside deploy/ and scripts/.
        let c3 = r.commit_with(|s| {
            std::fs::create_dir_all(s.join("deploy")).unwrap();
            std::fs::write(s.join("deploy/inside.bin"), b"\0\0").unwrap();
            std::fs::write(s.join("blob.bin"), b"\x7fELF\0\0\x02").unwrap();
            std::fs::write(s.join("bin/tool"), "#!/bin/sh\necho\n").unwrap();
            std::fs::write(s.join("plain.txt"), "words\n").unwrap();
        });
        let st3 = r.step(3, &c3).to_text();
        assert_eq!(r.send(&st3, &st3, 1, &r.bundle("b3"), NOW).outcome, Outcome::RootStepWaiting);
        let p3 = r.prepare(&record, 3, NOW).unwrap();
        let shown = screen(&p3, "build1", true);
        assert!(!p3.first_from_project && !shown.contains("FIRST root step"), "{shown}");
        assert_eq!(p3.programs, vec![("bin/tool".to_string(), "program"), ("blob.bin".to_string(), "binary")], "{shown}");
        assert!(shown.contains("changed outside deploy/ and scripts/"), "{shown}");

        // root's own list: the receiver refuses before taking the bundle, and the screen loses its warning.
        let toml = std::fs::read_to_string(&r.p.settings).unwrap();
        std::fs::write(&r.p.settings, format!("{toml}projects = [\"greenshank\"]\n")).unwrap();
        let st4 = r.step(4, &c3).to_text();
        let rep = r.send(&st4, &st4, 1, &r.bundle("b4"), NOW);
        assert!(rep.outcome == Outcome::Refused && rep.message.contains("only from greenshank"), "{}", rep.message);
        std::fs::write(&r.p.settings, format!("{toml}projects = [\"auth\"]\n")).unwrap();
        r.settings = Settings::load(&r.p.settings).unwrap();
        assert_eq!(r.send(&st4, &st4, 1, &r.bundle("b4"), NOW).outcome, Outcome::RootStepWaiting);
        assert!(!screen(&r.prepare(&record, 4, NOW).unwrap(), "build1", true).contains("ANY project"));
    }

    #[test]
    fn each_of_the_pilots_refusals() {
        let mut r = rig();
        // Key 9 (a desktop's) was added from the phone two days ago, approved by the deploy env's key:
        // it counts for the env's deploys, but [root] doesn't list it, so it never approves a root step.
        let nine = pinned(&key(9));
        r.settings.added.keys = vec![crate::addedkeys::Added {
            key: nine.clone(),
            name: "desktop1".into(),
            origin: ORIGIN.into(),
            added_at: NOW - 2 * 24 * 3600,
            active_from: NOW - 24 * 3600,
            approved_by: crate::addedkeys::key_id(&pinned(&key(7))),
        }];
        assert!(r.settings.approvers(r.settings.env("auth").unwrap(), NOW).contains(&nine));
        let r = r;
        let (commit, b) = (r.head(), r.bundle("b1"));
        let record = Record::default();
        let refused = |n: u64, now: u64| r.prepare(&record, n, now).err().map(|e| e.0).unwrap_or_else(|| "accepted".into());

        // An approval for another commit: the receiver refuses, and so does the checker alone.
        let other = r.step(3, &"0".repeat(40)).to_text();
        let st = r.step(3, &commit).to_text();
        assert_eq!(r.send(&st, &other, 1, &b, NOW).outcome, Outcome::Refused);
        r.place(&st, &other, 1, &b);
        assert!(refused(3, NOW).contains("no [root] key"), "another commit");
        // A step whose commit the bundle doesn't hold.
        let missing = r.step(4, &"1".repeat(40)).to_text();
        assert_eq!(r.send(&missing, &missing, 1, &b, NOW).outcome, Outcome::RootStepWaiting);
        assert!(refused(4, NOW).contains("isn't the one expected"), "{}", refused(4, NOW));

        // Changed arguments.
        let mut s = r.step(5, &commit);
        let signed = s.to_text();
        s.args.push("--force".into());
        assert_eq!(r.send(&s.to_text(), &signed, 1, &b, NOW).outcome, Outcome::Refused);
        r.place(&s.to_text(), &signed, 1, &b);
        assert!(refused(5, NOW).contains("no [root] key"), "changed arguments");

        // Expired, by the host's clock.
        let st = r.step(6, &commit).to_text();
        let late = NOW + 24 * 3600;
        assert_eq!(r.send(&st, &st, 1, &b, late).outcome, Outcome::Refused);
        r.place(&st, &st, 1, &b);
        assert!(refused(6, late).contains("expired"));
        // The wrong number typed.
        assert!(refused(7, NOW).contains("is 6, not 7"));

        // An unpinned key, the deploy env's own key, and a key added for deploys but not in [root].
        let st = r.step(8, &commit).to_text();
        for k in [8, 7, 9] {
            assert_eq!(r.send(&st, &st, k, &b, NOW).outcome, Outcome::Refused);
            r.place(&st, &st, k, &b);
            assert!(refused(8, NOW).contains("no [root] key"), "key {k}");
        }

        // A tree with a .gitattributes anywhere, or a symlink, though properly approved.
        let attrs = r.commit_with(|s| {
            std::fs::create_dir_all(s.join("deploy")).unwrap();
            std::fs::write(s.join("deploy/.GitAttributes"), "* filter=x\n").unwrap();
        });
        let st = r.step(9, &attrs).to_text();
        assert_eq!(r.send(&st, &st, 1, &r.bundle("b9"), NOW).outcome, Outcome::RootStepWaiting);
        assert!(refused(9, NOW).contains(".GitAttributes"), "{}", refused(9, NOW));
        let link = r.commit_with(|s| {
            std::fs::remove_file(s.join("deploy/.GitAttributes")).unwrap();
            std::os::unix::fs::symlink("/etc/shadow", s.join("deploy/l")).unwrap();
        });
        let st = r.step(10, &link).to_text();
        assert_eq!(r.send(&st, &st, 1, &r.bundle("b10"), NOW).outcome, Outcome::RootStepWaiting);
        assert!(refused(10, NOW).contains("symlink"), "{}", refused(10, NOW));

        // A script that touches the checker's folder is marked.
        let swap = r.commit_with(|s| {
            std::fs::remove_file(s.join("deploy/l")).unwrap();
            std::fs::write(s.join("scripts/x.sh"), "install -m 0755 \"$STAGE/new\" /services/greenshank-receive/bin/gshank-apply-root\nbash \"$STAGE/deploy/helper.sh\"\n")
                .unwrap();
            std::fs::write(s.join("deploy/helper.sh"), "echo helping\n").unwrap();
        });
        let st = r.step(11, &swap).to_text();
        assert_eq!(r.send(&st, &st, 1, &r.bundle("b11"), NOW).outcome, Outcome::RootStepWaiting);
        let p = r.prepare(&record, 11, NOW).unwrap();
        let shown = screen(&p, "build1", true);
        assert!(shown.contains("REPLACES THE CHECKER: scripts/x.sh"), "{shown}");
        // A first run lists the files the script names and shows them whole.
        assert!(shown.contains("names (it may run them):\n   deploy/helper.sh\n") && shown.contains("== deploy/helper.sh (named by the script):\n   1  echo helping\n"), "{shown}");

        // A statement that is a link is never followed, by the copy or by the clean-up's read.
        let d = r.p.waiting.join(WAITING_DIR);
        std::fs::write(r.dir.join("elsewhere"), "x").unwrap();
        std::fs::remove_file(d.join("statement")).unwrap();
        std::os::unix::fs::symlink(r.dir.join("elsewhere"), d.join("statement")).unwrap();
        assert_eq!(waiting_statement(&r.p.waiting), None);
        assert!(refused(11, NOW).contains("statement"), "{}", refused(11, NOW));

        // No step waiting at all, and another host's step.
        std::fs::remove_dir_all(r.p.waiting.join(WAITING_DIR)).unwrap();
        assert!(refused(11, NOW).contains("no root step is waiting"));
        let s = RootStep { host: "hub1".into(), ..r.step(12, &commit) }.to_text();
        assert_eq!(r.send(&s, &s, 1, &b, NOW).outcome, Outcome::Refused);
    }

    /// A pack git would never write, though every object hashes: a tree entry `..`, or the same
    /// name twice. index-pack --strict refuses it before any of it is in root's repo.
    #[test]
    fn a_bundle_with_a_bad_tree_is_refused_by_fsck() {
        let r = rig();
        let blob = git(&r.src, &["rev-parse", "HEAD:scripts/x.sh"]);
        let raw: Vec<u8> = (0..20).map(|i| u8::from_str_radix(&blob[2 * i..2 * i + 2], 16).unwrap()).collect();
        let entry = |name: &str| [format!("100644 {name}\0").into_bytes(), raw.clone()].concat();
        for (n, (tree, why)) in [([entry(".."), entry("a")].concat(), "dotdot"), ([entry("a"), entry("a")].concat(), "duplicate")].into_iter().enumerate() {
            let f = r.dir.join(format!("tree-{n}"));
            std::fs::write(&f, tree).unwrap();
            let t = git(&r.src, &["hash-object", "-t", "tree", "--literally", "-w", &f.display().to_string()]);
            let c = git(&r.src, &["commit-tree", "-m", why, &t]);
            let n = 20 + n as u64;
            let st = r.step(n, &c).to_text();
            assert_eq!(r.send(&st, &st, 1, &r.bundle_of(&format!("bad-{n}"), &c), NOW).outcome, Outcome::RootStepWaiting);
            let e = r.prepare(&Record::default(), n, NOW).err().map(|e| e.0).unwrap_or_else(|| "accepted".into());
            assert!(e.contains("objects were refused"), "{why}: {e}");
            let repo = r.places.base.join("git/auth.git");
            assert!(Command::new("git").arg("--git-dir").arg(&repo).args(["cat-file", "-e", &c]).status().unwrap().code() != Some(0), "{why}: nothing of it kept");
        }
        // And a bundle with a prerequisite (a thin history) is refused by its header.
        let first = r.head();
        let second = r.commit_with(|s| std::fs::write(s.join("scripts/y.sh"), "echo\n").unwrap());
        let b = r.dir.join("thin");
        let rf = format!("refs/gshank-bundle/{second}");
        git(&r.src, &["update-ref", &rf, &second]);
        git(&r.src, &["bundle", "create", "-q", &b.display().to_string(), &format!("{first}..{rf}")]);
        let st = r.step(30, &second).to_text();
        assert_eq!(r.send(&st, &st, 1, &b, NOW).outcome, Outcome::RootStepWaiting);
        assert!(r.prepare(&Record::default(), 30, NOW).err().unwrap().0.contains("prerequisite"));
    }
}
