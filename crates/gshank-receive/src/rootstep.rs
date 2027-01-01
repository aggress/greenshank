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

/// How many answers a shown step takes before its approval ends unused (an
/// Enter pressed before the paste shouldn't end it). Within one run only: the approval was
/// used up before the screen was shown, so running the line again finds nothing to run.
pub const TRIES: u32 = 3;

/// The terminal the question is asked on: `ask` gives `None` at end of input.
pub trait Asker {
    fn ask(&mut self, q: &str) -> Result<Option<String>, Refused>;
    fn say(&mut self, s: &str) -> Result<(), Refused>;
}

/// Asks `first`, then up to [`TRIES`] answers in all; `Ok(true)` once `right` takes one. An empty
/// or wrong answer says which it was and how many tries are left, then asks `again`; `wrong` names
/// what a wrong answer isn't ("the code"). End of input stops at once, using no more tries; so
/// does an approval whose window has closed (`fresh`, checked before each new try), as an `Err`.
pub fn ask_tries(t: &mut impl Asker, first: &str, again: &str, wrong: &str, fresh: impl Fn() -> Result<(), Refused>, right: impl Fn(&str) -> bool) -> Result<bool, Refused> {
    let mut q = first;
    for used in 1..=TRIES {
        if used > 1 {
            fresh()?;
        }
        let Some(answer) = t.ask(q)? else {
            // A closed terminal reads as end of input but can't be written to: the step still
            // ends declined.
            let _ = t.say("\n(end of input)\n");
            return Ok(false);
        };
        if right(&answer) {
            return Ok(true);
        }
        let left = TRIES - used;
        let what = if answer.is_empty() { "Nothing was typed".to_string() } else { format!("That isn't {wrong}") };
        match left {
            0 => t.say(&format!("{what}.\n"))?,
            1 => t.say(&format!("{what}. 1 try left.\n"))?,
            n => t.say(&format!("{what}. {n} tries left.\n"))?,
        }
        q = again;
    }
    Ok(false)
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
        let unpacked = unpack_all(child.stdout.take().expect("piped"), dest);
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

/// git's output, read as bytes up to `MAX_GIT_OUT`: past that git is killed and the step
/// refused, so a tree that names one subtree many times can't fill root's memory.
fn run_git(cmd: &mut Command, what: &str) -> Result<Vec<u8>, Refused> {
    let mut child = cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().map_err(|e| io(what, e))?;
    let err = child.stderr.take().expect("piped");
    // Only the last line is shown: 64 KiB of it is kept, the rest read and dropped while git runs.
    let errs = std::thread::spawn(move || {
        let mut kept = Vec::new();
        let mut r = err;
        let _ = (&mut r).take(64 << 10).read_to_end(&mut kept);
        let _ = std::io::copy(&mut r, &mut std::io::sink());
        kept
    });
    let mut out = Vec::new();
    let read = child.stdout.take().expect("piped").take(MAX_GIT_OUT + 1).read_to_end(&mut out);
    if read.is_ok() && out.len() as u64 > MAX_GIT_OUT {
        let _ = child.kill();
        let _ = child.wait();
        return Err(Refused(format!("{what} said too much")));
    }
    let status = child.wait().map_err(|e| io(what, e))?;
    let err = errs.join().unwrap_or_default();
    read.map_err(|e| io(what, e))?;
    if !status.success() {
        let err = String::from_utf8_lossy(&err);
        return Err(Refused(format!("{what} failed: {}", escape_line(err.lines().last().unwrap_or("").as_bytes()))));
    }
    Ok(out)
}

/// git pads its last 10 KiB record after the tar's end marker; more than this isn't padding.
const MAX_PAD: u64 = 1 << 20;

/// The tree from a pipe, then git's padding after the end marker read too (tar stops at the
/// marker, and git still writing would die of SIGPIPE and fail the step). A refusal reads no
/// further: the pipe closes, git dies, and the refusal stands.
fn unpack_all(mut r: impl Read, dest: &Path) -> Result<(), Refused> {
    unpack_tree(&mut r, dest)?;
    let pad = (&mut r).take(MAX_PAD + 1);
    let n = std::io::copy(&mut { pad }, &mut std::io::sink()).map_err(|e| io("the exported tree", e))?;
    if n > MAX_PAD {
        return Err(Refused("the exported tree goes on past its end".into()));
    }
    Ok(())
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
/// Runs the step; with a log, also says whether its output went there (`false`: no pipe could be made).
/// The third value is the script's last `SUMMARY` line, cleaned and bounded ([`SummaryScan`]), when
/// its output was copied.
pub fn execute(p: &Prepared, sudo_user: &str, log: Option<std::fs::File>) -> Result<(std::process::ExitStatus, bool, Option<String>), Refused> {
    if !user_ok(sudo_user) {
        return Err(Refused("SUDO_USER isn't a plain user name".into()));
    }
    let mut cmd = Command::new(BASH);
    cmd.arg(p.tree.join(&p.step.script)).args(&p.step.args).env_clear().env("PATH", STEP_PATH).env("STAGE", &p.tree).env("SUDO_USER", sudo_user).current_dir("/");
    // With a log, stdout and stderr share one pipe, in the order the script wrote them, and
    // a thread copies it to this terminal and the log; stdin stays the terminal. A pipe that can't
    // be made: the script runs as before, without the copy.
    let piped = log.and_then(|log| std::io::pipe().ok().and_then(|(r, w)| w.try_clone().ok().map(|w2| (r, w, w2, log))));
    let copier = piped.map(|(r, w, w2, log)| {
        cmd.stdout(w).stderr(w2);
        let (tx, rx) = std::sync::mpsc::channel();
        let slot = std::sync::Arc::new(std::sync::Mutex::new(None));
        let seen = slot.clone();
        std::thread::spawn(move || {
            let last = copy_out(r, std::io::stdout(), log, slot);
            let _ = tx.send(last);
        });
        (rx, seen)
    });
    // SAFETY: umask has no preconditions; set for the child and put back after.
    let old = unsafe { libc::umask(0o022) };
    let r = cmd.spawn().and_then(|mut child| {
        crate::helper::forward_to(child.id());
        let r = child.wait();
        crate::helper::forward_to(0);
        r
    });
    // SAFETY: as above.
    unsafe { libc::umask(old) };
    // Our copies of the pipe's write end go with the command, so the copy ends when the script
    // and anything it left holding the pipe are done; something it left running gets 5 s.
    drop(cmd);
    let copied = copier.is_some();
    // The flush only once the copy has ended: a copier stuck on a stalled terminal holds stdout's
    // lock, and the ending must still be recorded.
    let mut last = None;
    if let Some((rx, seen)) = copier {
        match rx.recv_timeout(std::time::Duration::from_secs(5)) {
            Ok(l) => {
                last = l;
                let _ = std::io::stdout().flush();
            }
            // Something it left still holds the pipe: the last SUMMARY line seen so far stands.
            Err(_) => last = seen.lock().unwrap_or_else(|e| e.into_inner()).clone(),
        }
    }
    r.map(|s| (s, copied, last)).map_err(|e| io("bash", e))
}

/// The most a step's log keeps; past it, the terminal still gets everything.
pub const LOG_MAX: u64 = 64 << 20;

/// Copy the script's output to the terminal and the log, as it comes. A terminal that has gone
/// (a dropped session) stops only the terminal's copy; the log keeps going, up to [`LOG_MAX`].
/// Returns the last `SUMMARY` line of the whole output.
fn copy_out(mut from: impl Read, mut term: impl Write, mut log: impl Write, slot: std::sync::Arc<std::sync::Mutex<Option<String>>>) -> Option<String> {
    let (mut buf, mut logged, mut term_ok, mut log_ok) = ([0u8; 8192], 0u64, true, true);
    let mut scan = SummaryScan::sharing(slot);
    loop {
        let n = match from.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        scan.feed(&buf[..n]);
        if term_ok {
            term_ok = term.write_all(&buf[..n]).and_then(|()| term.flush()).is_ok();
        }
        if log_ok {
            let take = (n as u64).min(LOG_MAX - logged) as usize;
            log_ok = log.write_all(&buf[..take]).is_ok();
            logged += take as u64;
            if logged == LOG_MAX && log_ok {
                let _ = log.write_all(b"\n(gshank-apply-root: the log stops here, at 64 MiB; the terminal had the rest)\n");
                log_ok = false;
            }
        }
    }
    let _ = log.flush();
    scan.finish()
}

/// The most bytes of a `SUMMARY` line passed back to the server: the rest of the line goes.
pub const SUMMARY_MAX: usize = 300;
/// A line longer than this is read no further: only its start can be a `SUMMARY` line's.
const LINE_HOLD: usize = 4096;

/// Finds the last line of a step's output that starts with `SUMMARY`, as a terminal shows it:
/// escape sequences (7-bit and 8-bit C1 forms) are followed byte by byte across reads, so their
/// payload never counts, and a `\r` keeps only what follows it. Control characters are then taken
/// out. Nothing else from the output is kept: a script's SUMMARY line must hold no secret
/// (docs/runbook.md).
#[derive(Default)]
pub struct SummaryScan {
    /// The line's visible bytes so far (at most [`LINE_HOLD`]).
    line: Vec<u8>,
    /// Where the scan is in an escape sequence; driven by every byte, held or not (a
    /// `\r` inside an OSC past the held length is payload, not a new line).
    esc: EscState,
    /// A `\r` came in plain text: the next visible byte starts the line afresh (a `\n` ends it).
    cr: bool,
    /// The last byte was 0xC2: the next may make an 8-bit C1 control (N3).
    c2: bool,
    last: Option<String>,
    /// Where the last line found is also kept, so a caller that stops waiting for the scan still
    /// has it.
    shared: Option<std::sync::Arc<std::sync::Mutex<Option<String>>>>,
}

/// The escape state of [`SummaryScan`], as a terminal keeps it.
#[derive(Default, Clone, Copy, PartialEq)]
enum EscState {
    #[default]
    Ground,
    /// After ESC: intermediate bytes (0x20–0x2F), then one final byte (N2).
    Esc,
    /// A control sequence, through its final byte (0x40–0x7E).
    Csi,
    /// An OSC, DCS, SOS, PM or APC string, through BEL or ST.
    Str,
    /// ESC inside a string: `\` ends it.
    StrEsc,
}

impl SummaryScan {
    /// A scan that also keeps each line it finds in `slot`.
    pub fn sharing(slot: std::sync::Arc<std::sync::Mutex<Option<String>>>) -> Self {
        SummaryScan { shared: Some(slot), ..Default::default() }
    }
    pub fn feed(&mut self, bytes: &[u8]) {
        for &b in bytes {
            if std::mem::take(&mut self.c2) {
                match (self.esc, b) {
                    (EscState::Ground | EscState::Esc, 0x9b) => {
                        self.esc = EscState::Csi;
                        continue;
                    }
                    (EscState::Ground | EscState::Esc, 0x90 | 0x98 | 0x9d | 0x9e | 0x9f) => {
                        self.esc = EscState::Str;
                        continue;
                    }
                    (EscState::Str | EscState::StrEsc, 0x9c) => {
                        self.esc = EscState::Ground;
                        continue;
                    }
                    (EscState::Ground, _) => self.visible(0xc2),
                    _ => {}
                }
            }
            if b == 0xc2 {
                self.c2 = true;
                continue;
            }
            match self.esc {
                EscState::Ground => match b {
                    0x1b => self.esc = EscState::Esc,
                    b'\r' => self.cr = true,
                    b'\n' => self.end_line(),
                    _ => self.visible(b),
                },
                EscState::Esc => match b {
                    0x20..=0x2f => {}
                    b'[' => self.esc = EscState::Csi,
                    b']' | b'P' | b'X' | b'^' | b'_' => self.esc = EscState::Str,
                    b'\n' => {
                        self.esc = EscState::Ground;
                        self.end_line();
                    }
                    _ => self.esc = EscState::Ground,
                },
                EscState::Csi => match b {
                    0x40..=0x7e => self.esc = EscState::Ground,
                    b'\n' => self.end_line(),
                    b'\r' => self.cr = true,
                    _ => {}
                },
                EscState::Str => match b {
                    0x07 => self.esc = EscState::Ground,
                    0x1b => self.esc = EscState::StrEsc,
                    _ => {}
                },
                EscState::StrEsc => match b {
                    b'\\' => self.esc = EscState::Ground,
                    0x1b => {}
                    _ => self.esc = EscState::Str,
                },
            }
        }
    }
    /// A byte the terminal shows: after a `\r`, it starts the line afresh.
    fn visible(&mut self, b: u8) {
        if std::mem::take(&mut self.cr) {
            self.line.clear();
        }
        if self.line.len() < LINE_HOLD {
            self.line.push(b);
        }
    }
    fn end_line(&mut self) {
        self.cr = false;
        let line = std::mem::take(&mut self.line);
        if let Some(s) = summary_of(&line) {
            if let Some(slot) = &self.shared {
                *slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(s.clone());
            }
            self.last = Some(s);
        }
    }
    pub fn finish(mut self) -> Option<String> {
        if !self.line.is_empty() {
            self.end_line();
        }
        self.last
    }
}

/// The line, cleaned, if it is a `SUMMARY` line; bounded to [`SUMMARY_MAX`] bytes.
pub fn summary_of(line: &[u8]) -> Option<String> {
    // Escape sequences out first, so a \r inside one (an OSC title, say) can't choose what counts.
    let line = strip_ansi(line);
    let line = &line[..];
    let visible = match line.iter().rposition(|&b| b == b'\r') {
        // A trailing \r (CRLF) ends the line; any other shows only what follows it.
        Some(i) if i + 1 == line.len() => match line[..i].iter().rposition(|&b| b == b'\r') {
            Some(j) => &line[j + 1..i],
            None => &line[..i],
        },
        Some(i) => &line[i + 1..],
        None => line,
    };
    let text = clean_text(&String::from_utf8_lossy(visible));
    let text = text.trim();
    if !is_summary(text) {
        return None;
    }
    Some(bounded(text, SUMMARY_MAX))
}

/// `SUMMARY` followed by `:`, a space, `(` or nothing: `SUMMARYX` is not one.
pub fn is_summary(s: &str) -> bool {
    s.strip_prefix("SUMMARY").is_some_and(|rest| rest.is_empty() || rest.starts_with([':', ' ', '(']))
}

/// `s` cut to at most `max` bytes at a character boundary, with `…` when cut.
pub fn bounded(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max - '…'.len_utf8();
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

/// Takes out ANSI escape sequences: CSI (`ESC [` … final byte); OSC (`ESC ]`), DCS (`ESC P`), SOS
/// (`ESC X`), PM (`ESC ^`) and APC (`ESC _`), each through BEL or `ESC \\`, payload and all; their
/// 8-bit C1 forms; and any other `ESC` with its intermediate bytes and final byte.
fn strip_ansi(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        // 8-bit C1 forms, as UTF-8 (N3): CSI, and the strings through BEL or ST.
        if b[i] == 0xc2 && matches!(b.get(i + 1), Some(0x9b | 0x90 | 0x98 | 0x9d | 0x9e | 0x9f)) {
            let csi = b[i + 1] == 0x9b;
            i += 2;
            if csi {
                while i < b.len() && !(0x40..=0x7e).contains(&b[i]) {
                    i += 1;
                }
                i += 1;
            } else {
                while i < b.len() && b[i] != 0x07 && !(b[i] == 0x1b && b.get(i + 1) == Some(&b'\\')) && !(b[i] == 0xc2 && b.get(i + 1) == Some(&0x9c)) {
                    i += 1;
                }
                i += if b.get(i) == Some(&0x07) { 1 } else { 2 };
            }
            continue;
        }
        if b[i] != 0x1b {
            out.push(b[i]);
            i += 1;
            continue;
        }
        match b.get(i + 1) {
            Some(b'[') => {
                i += 2;
                while i < b.len() && !(0x40..=0x7e).contains(&b[i]) {
                    i += 1;
                }
                i += 1;
            }
            Some(b']' | b'P' | b'X' | b'^' | b'_') => {
                i += 2;
                while i < b.len() && b[i] != 0x07 && !(b[i] == 0x1b && b.get(i + 1) == Some(&b'\\')) {
                    i += 1;
                }
                i += if b.get(i) == Some(&0x1b) { 2 } else { 1 };
            }
            _ => {
                // nF: intermediate bytes, then one final byte (N2).
                i += 1;
                while i < b.len() && (0x20..=0x2f).contains(&b[i]) {
                    i += 1;
                }
                i += 1;
            }
        }
    }
    out
}

/// Every character [`gshank_core::text::is_invisible`] marks out (controls, direction and format
/// marks, line separators, variation selectors, tag characters that can carry hidden text to an
/// agent); a tab becomes a space.
pub fn clean_text(s: &str) -> String {
    s.chars()
        .filter_map(|c| match c {
            '\t' => Some(' '),
            c if gshank_core::text::is_invisible(c) => None,
            c => Some(c),
        })
        .collect()
}

/// The folder has an ACL (POSIX access or default), which would widen who reads what goes in it.
fn has_acl(f: &std::fs::File) -> bool {
    use std::os::fd::AsRawFd;
    let mut buf = [0u8; 4096];
    // SAFETY: a valid descriptor and buffer.
    let n = unsafe { libc::flistxattr(f.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
    if n < 0 {
        // A list too long to read is treated as having one.
        return std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOTSUP);
    }
    buf[..n as usize].split(|b| *b == 0).any(|a| a == b"system.posix_acl_access" || a == b"system.posix_acl_default")
}

/// Where a step's output goes when `[root]` names no `log_dir`.
pub const LOG_DIR: &str = "/var/log/gshank-root-steps";

/// Open the log for step `n`: in `dir` (directly under /var/log), made root's
/// and checked through a descriptor, never a path a group that writes /var/log could swap. With
/// `group`, the folder is root:<group> 0750 and the log root:<group> 0640 (root's, so nobody can
/// rewrite what the step printed); else 0700 and 0600.
/// A new file each time: an existing name gets the time added. The typed code never reaches it:
/// it is read before the script starts.
pub fn open_log(dir: &str, n: u64, group: Option<u32>) -> Result<(std::fs::File, PathBuf), Refused> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::fs::MetadataExt;
    let name = dir.strip_prefix("/var/log/").filter(|n| crate::privileged::plain_name(n)).ok_or_else(|| Refused(format!("{dir} isn't a folder directly under /var/log")))?;
    let c = |s: &str| CString::new(s).map_err(|_| Refused("a name with a NUL".into()));
    let at = |fd: libc::c_int, what: &str| -> Result<OwnedFd, Refused> {
        if fd < 0 {
            return Err(Refused(format!("{what}: {}", std::io::Error::last_os_error())));
        }
        // SAFETY: a descriptor just opened by us and owned by nothing else.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    };
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: valid C strings.
    let varlog = at(unsafe { libc::open(c("/var/log")?.as_ptr(), flags) }, "/var/log")?;
    let cname = c(name)?;
    let (dmode, fmode, fgid) = match group {
        Some(g) => (0o750, 0o640, g),
        None => (0o700, 0o600, 0),
    };
    // /var/log is writable by its group (syslog on Ubuntu), which can rename entries there: a folder
    // found under this name may be someone else's moved in. So an existing folder is never changed,
    // only taken if it is exactly as this makes it; a new one is made 0700, and given to the group
    // only once it is open and seen to be that new folder: root's, 0700, empty, no ACL.
    // SAFETY: as above.
    let t0 = std::time::SystemTime::now() - std::time::Duration::from_secs(1);
    let made = unsafe { libc::mkdirat(varlog.as_raw_fd(), cname.as_ptr(), 0o700) } == 0;
    let d = at(unsafe { libc::openat(varlog.as_raw_fd(), cname.as_ptr(), flags) }, dir)?;
    let df = std::fs::File::from(d);
    let md = df.metadata().map_err(|e| io(dir, e))?;
    let acl = has_acl(&df);
    if made {
        let empty = std::fs::read_dir(format!("/proc/self/fd/{}", df.as_raw_fd())).map(|mut r| r.next().is_none()).unwrap_or(false);
        // Born now: a folder renamed in after mkdirat keeps its older birth time (statx; no birth
        // time on this filesystem counts as not new).
        let born_now = md.created().map(|b| b >= t0).unwrap_or(false);
        if md.uid() != 0 || md.gid() != 0 || md.mode() & 0o7777 != 0o700 || !empty || acl || !born_now {
            return Err(Refused(format!("{dir} changed between making and opening it; left alone")));
        }
        // SAFETY: a valid descriptor.
        if unsafe { libc::fchown(df.as_raw_fd(), 0, fgid) } != 0 || unsafe { libc::fchmod(df.as_raw_fd(), dmode) } != 0 {
            return Err(Refused(format!("{dir}: {}", std::io::Error::last_os_error())));
        }
    } else if md.uid() != 0 || md.gid() != fgid || md.mode() & 0o7777 != dmode || acl {
        return Err(Refused(format!("{dir} is there but isn't as gshank-apply-root makes it (root:{fgid} {dmode:o}, no ACL); left alone")));
    }
    let mut file = format!("step-{n}.log");
    for _ in 0..2 {
        let cf = c(&file)?;
        // SAFETY: valid descriptor and C string; a new plain file only.
        let fd = unsafe { libc::openat(df.as_raw_fd(), cf.as_ptr(), libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC, 0o600) };
        if fd < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EEXIST) {
            file = format!("step-{n}.{}.log", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0));
            continue;
        }
        let f = std::fs::File::from(at(fd, &format!("{dir}/{file}"))?);
        // SAFETY: a valid descriptor.
        if unsafe { libc::fchown(f.as_raw_fd(), 0, fgid) } != 0 || unsafe { libc::fchmod(f.as_raw_fd(), fmode) } != 0 {
            return Err(Refused(format!("{dir}/{file}: {}", std::io::Error::last_os_error())));
        }
        return Ok((f, Path::new(dir).join(file)));
    }
    Err(Refused(format!("{dir}: step-{n}.log is there already, twice over")))
}

/// Where `gshank-apply-root` records how root steps ended (docs/root-step-done.md):
/// root's folder (0755) and file (0644), so the receiver reports it but can't write it.
pub const DONE_FILE: &str = "/services/greenshank-receive/root-steps/done.json";
/// [`DONE_FILE`] under the receiver's folder `root` (the same path when `root` is the real one).
pub fn done_file(root: &Path) -> std::path::PathBuf {
    root.join("root-steps/done.json")
}
/// The most endings kept.
pub const DONE_KEEP: usize = 20;
/// The largest record read.
const DONE_MAX: u64 = 16 * 1024;

/// How one root step ended on this host.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Ending {
    pub step: u64,
    /// `shown` (used up and shown; no answer yet, or the session was lost), `declined`, `ran`
    /// or `failed`.
    pub outcome: String,
    pub at: u64,
    /// How the script ended, for `ran` and `failed`: `exit <n>` or `signal <n>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit: Option<String>,
    /// Its last `SUMMARY` line, cleaned and at most [`SUMMARY_MAX`] bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    /// `false` when the script's output wasn't copied (no log could be made), so no `SUMMARY`
    /// line could be looked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub copied: Option<bool>,
}

/// The words an ending may have.
pub const OUTCOMES: [&str; 4] = ["shown", "declined", "ran", "failed"];

/// The record's endings: only from a plain file owned by `owner` (root; None in tests), at
/// most [`DONE_MAX`] bytes, and only entries with a known outcome. Anything else: none.
pub fn read_endings(p: &Path, owner: Option<u32>) -> Vec<Ending> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let Ok(f) = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(p) else { return vec![] };
    let Ok(md) = f.metadata() else { return vec![] };
    if !md.is_file() || owner.is_some_and(|o| md.uid() != o) {
        return vec![];
    }
    let mut text = String::new();
    if f.take(DONE_MAX).read_to_string(&mut text).is_err() {
        return vec![];
    }
    let mut v: Vec<Ending> = serde_json::from_str(&text).unwrap_or_default();
    v.retain(|e| OUTCOMES.contains(&e.outcome.as_str()));
    // Root wrote them cleaned; cleaned again here, as the receiver passes them on.
    for e in &mut v {
        e.exit = e.exit.take().filter(|x| exit_ok(x));
        e.summary = e.summary.take().map(|s| bounded(clean_text(&s).trim(), SUMMARY_MAX)).filter(|s| is_summary(s));
    }
    v.truncate(DONE_KEEP);
    v
}

/// `exit <n>` or `signal <n>`, nothing else.
pub fn exit_ok(x: &str) -> bool {
    let n = x.strip_prefix("exit ").or_else(|| x.strip_prefix("signal "));
    n.is_some_and(|n| (1..=3).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()))
}

/// How a script's status reads in an [`Ending`].
pub fn exit_word(s: std::process::ExitStatus) -> String {
    use std::os::unix::process::ExitStatusExt;
    match (s.code(), s.signal()) {
        (Some(c), _) => format!("exit {c}"),
        (None, Some(n)) => format!("signal {n}"),
        _ => "exit 255".into(),
    }
}

/// Record that step `step` ended with `outcome` at `at`: replaces that step's earlier entry,
/// keeps the newest [`DONE_KEEP`], and writes the file whole (0644) in its folder (0755, made
/// if missing). Root only.
pub fn note_ending(p: &Path, step: u64, outcome: &str, at: u64) -> Result<(), Refused> {
    note_ending_with(p, Ending { step, outcome: outcome.to_string(), at, exit: None, summary: None, copied: None })
}

/// [`note_ending`] with how the script ended and its `SUMMARY` line. The file stays under
/// [`DONE_MAX`] (the oldest go first), so every receiver can read it whole.
pub fn note_ending_with(p: &Path, e: Ending) -> Result<(), Refused> {
    let step = e.step;
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let dir = p.parent().ok_or_else(|| Refused("the endings record has no folder".into()))?;
    std::fs::DirBuilder::new().recursive(true).mode(0o755).create(dir).map_err(|e| io("the endings folder", e))?;
    // Root's own plain folder that only it writes, and 0755 whatever the umask (sudo keeps the
    // caller's, often 027, which would hide the record from the receiver for good).
    let md = std::fs::symlink_metadata(dir).map_err(|e| io("the endings folder", e))?;
    // SAFETY: geteuid has no preconditions and can't fail.
    let me = unsafe { libc::geteuid() };
    if !md.is_dir() || md.uid() != me {
        return Err(Refused(format!("{} isn't a folder of this account's own", dir.display())));
    }
    if md.mode() & 0o7777 != 0o755 {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).map_err(|e| io("the endings folder", e))?;
    }
    let mut v = read_endings(p, None);
    v.retain(|e| e.step != step);
    let e = Ending { exit: e.exit.filter(|x| exit_ok(x)), summary: e.summary.map(|s| bounded(clean_text(&s).trim(), SUMMARY_MAX)), ..e };
    v.insert(0, e);
    v.truncate(DONE_KEEP);
    while v.len() > 1 && serde_json::to_string(&v).expect("plain").len() as u64 >= DONE_MAX {
        v.pop();
    }
    let tmp = dir.join(".done.json.new");
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o644).custom_flags(libc::O_NOFOLLOW).open(&tmp).map_err(|e| io("the endings record", e))?;
    f.set_permissions(std::fs::Permissions::from_mode(0o644)).map_err(|e| io("the endings record", e))?;
    f.write_all(serde_json::to_string(&v).expect("plain").as_bytes()).and_then(|()| f.sync_all()).map_err(|e| io("the endings record", e))?;
    std::fs::rename(&tmp, p).map_err(|e| io("the endings record", e))
}

#[cfg(test)]
mod tests {
    /// A scripted terminal for [`ask_tries`].
    struct Script(Vec<Option<&'static str>>, String, usize);
    impl super::Asker for Script {
        fn ask(&mut self, q: &str) -> Result<Option<String>, crate::Refused> {
            self.1.push_str(q);
            self.2 += 1;
            Ok(if self.0.is_empty() { None } else { self.0.remove(0).map(str::to_string) })
        }
        fn say(&mut self, s: &str) -> Result<(), crate::Refused> {
            self.1.push_str(s);
            Ok(())
        }
    }

    fn tries(answers: Vec<Option<&'static str>>, fresh_until: usize) -> (Result<bool, crate::Refused>, Script) {
        let mut t = Script(answers, String::new(), 0);
        let checks = std::cell::Cell::new(0);
        let r = super::ask_tries(
            &mut t,
            "Q? ",
            "Again: ",
            "the code",
            || {
                checks.set(checks.get() + 1);
                if checks.get() > fresh_until { Err(crate::Refused("the approval window has closed".into())) } else { Ok(()) }
            },
            |a| a == "right",
        );
        (r, t)
    }

    #[test]
    fn the_code_prompt_takes_three_tries_and_says_what_was_wrong() {
        // An Enter before the paste, then the code: it runs.
        let (r, t) = tries(vec![Some(""), Some("right")], 9);
        assert!(r.unwrap(), "{}", t.1);
        assert!(t.1.contains("Nothing was typed. 2 tries left.\nAgain: "), "{}", t.1);
        // Wrong, wrong, right.
        let (r, t) = tries(vec![Some("x"), Some("y"), Some("right")], 9);
        assert!(r.unwrap(), "{}", t.1);
        assert!(t.1.contains("That isn't the code. 2 tries left.") && t.1.contains("That isn't the code. 1 try left."), "{}", t.1);
        // Three wrong: no more questions, not run.
        let (r, t) = tries(vec![Some("x"), Some(""), Some("z"), Some("right")], 9);
        assert!(!r.unwrap(), "{}", t.1);
        assert_eq!(t.2, 3, "asked three times only");
        assert!(t.1.ends_with("That isn't the code.\n"), "{}", t.1);
        // End of input: stops at once, no more questions.
        let (r, t) = tries(vec![None, Some("right")], 9);
        assert!(!r.unwrap(), "{}", t.1);
        assert_eq!(t.2, 1);
        // The window closes between tries: refused, not asked again.
        let (r, t) = tries(vec![Some("x"), Some("right")], 0);
        assert!(r.unwrap_err().0.contains("window has closed"), "{}", t.1);
        assert_eq!(t.2, 1);
        // The right code at once: no check needed before the first.
        let (r, t) = tries(vec![Some("right")], 0);
        assert!(r.unwrap() && t.2 == 1);
        // A terminal that closed: end of input, and the write after it fails; still a plain
        // "not run", so the step ends declined.
        struct Closed;
        impl Asker for Closed {
            fn ask(&mut self, _: &str) -> Result<Option<String>, crate::Refused> {
                Ok(None)
            }
            fn say(&mut self, _: &str) -> Result<(), crate::Refused> {
                Err(crate::Refused("/dev/tty: EIO".into()))
            }
        }
        assert!(!ask_tries(&mut Closed, "q", "again", "the code", || Ok(()), |_| true).unwrap());
    }

    /// A terminal that went away (a dropped session) after its first write.
    struct Gone(usize);
    impl Write for Gone {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            if self.0 == 0 {
                return Err(std::io::Error::other("EIO"));
            }
            self.0 -= 1;
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_steps_output_goes_to_the_terminal_and_the_log_and_the_log_outlasts_the_terminal() {
        // Small reads, as a pipe gives them.
        struct Drip(Vec<u8>, usize);
        impl Read for Drip {
            fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
                let n = (self.0.len() - self.1).min(3).min(b.len());
                b[..n].copy_from_slice(&self.0[self.1..self.1 + n]);
                self.1 += n;
                Ok(n)
            }
        }
        let text = b"ok 1/2 first\nSTOP: second\nSUMMARY: STOP x\n".to_vec();
        let (mut term, mut log) = (vec![], vec![]);
        let _ = copy_out(Drip(text.clone(), 0), &mut term, &mut log, Default::default());
        assert_eq!((term.as_slice(), log.as_slice()), (text.as_slice(), text.as_slice()));
        let mut log = vec![];
        let _ = copy_out(Drip(text.clone(), 0), Gone(2), &mut log, Default::default());
        assert_eq!(log, text, "the log has everything after the terminal went");
    }

    use super::*;

    /// A writer that is still sending after the tar's end marker, as git's padding can be.
    fn late_writer(tar: &Path) -> std::process::Child {
        std::process::Command::new("sh").args(["-c", "cat \"$1\"; sleep 0.3; head -c 262144 /dev/zero", "sh"]).arg(tar).stdout(Stdio::piped()).spawn().unwrap()
    }

    #[test]
    fn the_whole_export_is_read_so_git_never_dies_of_a_closed_pipe() {
        let t = tempfile::tempdir().unwrap();
        let mut b = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_gnu();
        h.set_size(5);
        h.set_mode(0o644);
        h.set_cksum();
        b.append_data(&mut h, "a.txt", &b"hello"[..]).unwrap();
        std::fs::write(t.path().join("t.tar"), b.into_inner().unwrap()).unwrap();
        // Reading only to the end marker closes the pipe early: the writer dies of SIGPIPE.
        let (d1, d2) = (t.path().join("d1"), t.path().join("d2"));
        std::fs::create_dir(&d1).unwrap();
        let mut c = late_writer(&t.path().join("t.tar"));
        unpack_tree(c.stdout.take().unwrap(), &d1).unwrap();
        assert!(!c.wait().unwrap().success(), "the old way leaves the writer to fail");
        std::fs::create_dir(&d2).unwrap();
        let mut c = late_writer(&t.path().join("t.tar"));
        unpack_all(c.stdout.take().unwrap(), &d2).unwrap();
        assert!(c.wait().unwrap().success());
        assert_eq!(std::fs::read(d2.join("a.txt")).unwrap(), b"hello");
        // git's output is bytes, and endless output is refused without being held.
        assert_eq!(run_git(Command::new("printf").arg("a\\0b"), "t").unwrap(), b"a\0b");
        let e = run_git(Command::new("sh").args(["-c", "cat /dev/zero"]), "endless").unwrap_err();
        assert!(e.0.contains("endless said too much"), "{}", e.0);
        assert!(run_git(Command::new("sh").args(["-c", "echo no >&2; exit 3"]), "t").unwrap_err().0.contains("t failed: no"));
        // A refusal mid-tree reads no further, and endless bytes after the marker are refused.
        let mut raw = tar::Header::new_gnu();
        raw.as_mut_bytes()[..4].copy_from_slice(b"../x");
        raw.set_size(0);
        raw.set_entry_type(tar::EntryType::Regular);
        raw.set_cksum();
        std::fs::write(t.path().join("odd.tar"), raw.as_bytes()).unwrap();
        for (tar, d, why) in [("odd.tar", "d3", "odd path"), ("t.tar", "d4", "past its end")] {
            std::fs::create_dir(t.path().join(d)).unwrap();
            let mut c = std::process::Command::new("sh").args(["-c", "cat \"$1\"; cat /dev/zero", "sh"]).arg(t.path().join(tar)).stdout(Stdio::piped()).spawn().unwrap();
            let e = unpack_all(c.stdout.take().unwrap(), &t.path().join(d)).unwrap_err();
            assert!(e.0.contains(why), "{tar}: {}", e.0);
            c.wait().unwrap();
        }
    }

    #[test]
    fn the_last_summary_line_is_kept_cleaned_and_bounded_and_nothing_else() {
        let scan = |chunks: &[&[u8]]| {
            let mut s = SummaryScan::default();
            for c in chunks {
                s.feed(c);
            }
            s.finish()
        };
        assert_eq!(scan(&[b"step 1\nSUMMARY: first\nsecret=abc\n", b"SUMMARY: OK sec", b"ond\nafter\n"]), Some("SUMMARY: OK second".into()));
        assert_eq!(scan(&[b"no summary here\n  SUMMARY (paste this back): later\n"]), Some("SUMMARY (paste this back): later".into()), "starts with the word after trimming");
        assert_eq!(scan(&[b"SUMMARYish later\nSUMMARYX: forged\n"]), None, "the word must end: ':', a space, '(' or the line's end");
        assert_eq!(scan(&[b"SUMMARY\n"]), Some("SUMMARY".into()));
        assert_eq!(scan(&[b"nothing\nat all"]), None);
        assert_eq!(scan(&[b"x\nSUMMARY: at the end without a newline"]), Some("SUMMARY: at the end without a newline".into()));
        assert_eq!(scan(&[b"\x1b[1;32mSUMMARY\x1b[0m: OK\x1b]0;title\x07 done\r\n"]), Some("SUMMARY: OK done".into()), "ANSI and CRLF out");
        assert_eq!(scan(&[b"SUMMARY: overwritten\rprogress 50%\n"]), None, "a \\r shows only what follows it");
        assert_eq!(scan(&[b"SUMMARY:\x07 bell\x00 nul\x7f del\x1b\n"]), Some("SUMMARY: bell nul del".into()), "C0, DEL and a lone ESC out");
        let s = scan(&["SUMMARY: bidi \u{202e}gnp.exe\u{202c} ok\n".as_bytes()]).unwrap();
        assert_eq!(s, "SUMMARY: bidi gnp.exe ok");
        let long = format!("SUMMARY: {}\n", "é".repeat(400));
        let s = scan(&[long.as_bytes()]).unwrap();
        assert!(s.len() <= SUMMARY_MAX && s.ends_with('…'), "{}", s.len());
        let huge = format!("{}\nSUMMARY: short\n", "x".repeat(100_000));
        assert_eq!(scan(&[huge.as_bytes()]), Some("SUMMARY: short".into()));
        // What the scan reports is what a terminal shows.
        let past = format!("SUMMARY: forged {}\rSUMMARY: real\n", "x".repeat(5000));
        assert_eq!(scan(&[past.as_bytes()]), Some("SUMMARY: real".into()), "a \\r past the held length still starts the line afresh");
        let past_crlf = format!("SUMMARY: long {}\r\n", "x".repeat(5000));
        assert!(scan(&[past_crlf.as_bytes()]).is_some_and(|s| s.starts_with("SUMMARY: long")), "CRLF past the held length keeps the line");
        assert_eq!(scan(&[b"\x1b]0;\rSUMMARY: invisible\x07\n"]), None, "an OSC payload, with a \\r inside, is no line");
        assert_eq!(scan(&[b"\x1bPSUMMARY: in dcs\x1b\\\n"]), None, "DCS");
        assert_eq!(scan(&[b"\x1bXSUMMARY: sos\x1b\\\n\x1b^SUMMARY: pm\x1b\\\n\x1b_SUMMARY: apc\x07\n"]), None, "SOS, PM and APC");
        assert_eq!(scan(&[b"\x1b_hidden\x1b\\SUMMARY: shown\n"]), Some("SUMMARY: shown".into()), "what follows the string stays");
        let hidden = scan(&["SUMMARY: OK\u{e0049}\u{e0067}\u{e006e} \u{2028}a\u{061c}b\u{00ad}c\u{206a}d\u{fe0f}\n".as_bytes()]).unwrap();
        assert_eq!(hidden, "SUMMARY: OK abcd", "tag characters, separators, marks and selectors go");
        // Escape sequences that hide a SUMMARY line.
        let osc = format!("\x1b]0;{}\rSUMMARY: forged\x07\n", "x".repeat(5000));
        assert_eq!(scan(&[osc.as_bytes()]), None, "a \\r inside an OSC past the held length is payload");
        let split: Vec<&[u8]> = osc.as_bytes().chunks(7).collect();
        assert_eq!(scan(&split), None, "the same, a few bytes a read");
        assert_eq!(scan(&[b"\x1b(SUMMARY: forged\n"]), None, "ESC ( takes its final byte");
        assert_eq!(scan(&["\u{9d}0;\rSUMMARY: c1\x07\n".as_bytes()]), None, "an 8-bit OSC");
        assert_eq!(scan(&["\u{90}SUMMARY: dcs\u{9c}\n".as_bytes()]), None, "an 8-bit DCS through an 8-bit ST");
        assert_eq!(scan(&["\u{9b}31mSUMMARY: OK c1\u{9b}0m\n".as_bytes()]), Some("SUMMARY: OK c1".into()), "an 8-bit CSI goes, the text stays");
        assert_eq!(scan(&[b"\x1b[32mSUMMARY: OK", b" green\x1b[0m\n"]), Some("SUMMARY: OK green".into()), "colour split across reads");
        assert_eq!(scan(&["SUMMARY: £5 ok\n".as_bytes()]), Some("SUMMARY: £5 ok".into()), "0xC2 in plain text stays");
        assert_eq!(summary_of(b"\x1b(SUMMARY: forged"), None, "ESC ( in summary_of");
        assert_eq!(summary_of("\u{9d}0;\rSUMMARY: c1\x07".as_bytes()), None, "N3 in summary_of");
    }

    #[test]
    fn a_shared_scan_keeps_what_it_found_for_a_caller_that_stops_waiting() {
        let slot = std::sync::Arc::new(std::sync::Mutex::new(None));
        let mut s = SummaryScan::sharing(slot.clone());
        s.feed(b"SUMMARY: OK one\nstill going");
        assert_eq!(slot.lock().unwrap().as_deref(), Some("SUMMARY: OK one"), "seen before the copy ends");
        drop(s);
    }

    #[test]
    fn copy_out_returns_the_summary_and_still_copies_everything() {
        let (mut term, mut log) = (Vec::new(), Vec::new());
        let text = b"a\nSUMMARY: OK it\nb\n".to_vec();
        let got = copy_out(std::io::Cursor::new(text.clone()), &mut term, &mut log, Default::default());
        assert_eq!((got.as_deref(), term, log), (Some("SUMMARY: OK it"), text.clone(), text));
    }

    #[test]
    fn an_ending_carries_its_exit_and_summary_and_the_record_stays_readable() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("root-steps/done.json");
        note_ending_with(
            &p,
            Ending { step: 7, outcome: "ran".into(), at: 3, exit: Some("exit 0".into()), summary: Some("SUMMARY: OK \x1b[31mred\x1b[0m".into()), copied: Some(true) },
        )
        .unwrap();
        let got = read_endings(&p, None);
        assert_eq!((got[0].exit.as_deref(), got[0].summary.as_deref()), (Some("exit 0"), Some("SUMMARY: OK [31mred[0m")), "control characters out (ESC); the rest stays as text");
        note_ending_with(&p, Ending { step: 8, outcome: "failed".into(), at: 4, exit: Some("exit 1; rm -rf /".into()), summary: Some("not a summary".into()), copied: Some(true) })
            .unwrap();
        let got = read_endings(&p, None);
        assert_eq!((got[0].step, got[0].exit.as_deref(), got[0].summary.as_deref()), (8, None, None));
        // Twenty endings, each with the longest summary of characters JSON escapes: still under the cap.
        for n in 0..25 {
            note_ending_with(
                &p,
                Ending {
                    step: 100 + n,
                    outcome: "ran".into(),
                    at: n,
                    exit: Some("signal 15".into()),
                    summary: Some(format!("SUMMARY: {}", "\"\\".repeat(200))),
                    copied: Some(true),
                },
            )
            .unwrap();
        }
        assert!(std::fs::metadata(&p).unwrap().len() < DONE_MAX);
        let got = read_endings(&p, None);
        assert!(!got.is_empty() && got[0].step == 124 && got.iter().all(|e| e.summary.as_ref().is_none_or(|s| s.len() <= SUMMARY_MAX)));
        // An older record (no exit, no summary) still reads.
        std::fs::write(&p, r#"[{"step":1,"outcome":"ran","at":1}]"#).unwrap();
        assert_eq!(read_endings(&p, None)[0].summary, None);
        assert!(exit_ok("exit 0") && exit_ok("signal 9") && !exit_ok("exit") && !exit_ok("exit -1") && !exit_ok("exit 1234"));
    }

    #[test]
    fn endings_keep_the_newest_one_per_step_and_drop_unknown_words() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("root-steps/done.json");
        assert!(read_endings(&p, None).is_empty());
        note_ending(&p, 59, "shown", 10).unwrap();
        note_ending(&p, 59, "ran", 11).unwrap();
        note_ending(&p, 60, "declined", 12).unwrap();
        assert_eq!(
            read_endings(&p, None),
            vec![
                Ending { step: 60, outcome: "declined".into(), at: 12, exit: None, summary: None, copied: None },
                Ending { step: 59, outcome: "ran".into(), at: 11, exit: None, summary: None, copied: None }
            ]
        );
        for n in 0..30 {
            note_ending(&p, 100 + n, "failed", n).unwrap();
        }
        assert_eq!(read_endings(&p, None).len(), DONE_KEEP);
        std::fs::write(&p, r#"[{"step":1,"outcome":"approved","at":1},{"step":2,"outcome":"ran","at":2}]"#).unwrap();
        assert_eq!(read_endings(&p, None).len(), 1, "an unknown word is dropped");
        // SAFETY: getuid has no preconditions.
        let me = unsafe { libc::getuid() };
        assert!(read_endings(&p, Some(me + 1)).is_empty(), "only root's file counts");
        std::fs::write(&p, "not json").unwrap();
        assert!(read_endings(&p, None).is_empty());
    }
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
    const SCRIPT: &str = "#!/bin/bash\nset -eu\nout=$1; shift\n{ env | sort; echo \"args=$*\"; echo \"pwd=$(pwd)\"; echo \"umask=$(umask)\"; } > \"$out\"\necho said; echo warned >&2; echo \"SUMMARY: OK $out\"\n";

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
            root_steps_done: dir.join("root-steps/done.json"),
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
        assert!(execute(&p, "alice", None).unwrap().0.success());
        let out = std::fs::read_to_string(r.dir.join("out-1")).unwrap();
        let env: Vec<&str> = out.lines().filter(|l| !l.starts_with("args=") && !l.starts_with("pwd=") && !l.starts_with("umask=")).collect();
        // bash itself adds PWD, SHLVL and _; nothing else of the caller's gets through.
        let names: Vec<&str> = env.iter().map(|l| l.split('=').next().unwrap()).collect();
        assert_eq!(names, ["PATH", "PWD", "SHLVL", "STAGE", "SUDO_USER", "_"], "{out}");
        assert!(out.contains(&format!("PATH={STEP_PATH}\n")) && out.contains("SUDO_USER=alice\n"), "{out}");
        assert!(out.contains(&format!("STAGE={}\n", p.tree.display())), "{out}");
        assert!(out.contains("args=--check a=b\npwd=/\numask=0022\n"), "{out}");
        assert_eq!(std::fs::read_to_string(p.tree.join("scripts/x.sh")).unwrap(), SCRIPT, "STAGE holds the commit's tree");
        // With a log: stdout and stderr, in the order written, and the script still runs as it did.
        let log = tempfile::tempfile().unwrap();
        let mut back = log.try_clone().unwrap();
        let (ran, copied, last) = execute(&p, "alice", Some(log)).unwrap();
        assert!(ran.success() && copied);
        let mut kept = String::new();
        std::io::Seek::rewind(&mut back).unwrap();
        back.read_to_string(&mut kept).unwrap();
        let sum = format!("SUMMARY: OK {}", r.dir.join("out-1").display());
        assert_eq!(kept, format!("said\nwarned\n{sum}\n"));
        assert_eq!(last.as_deref(), Some(bounded(&sum, SUMMARY_MAX).as_str()), "the step's last SUMMARY line comes back");
        assert!(std::fs::read_to_string(r.dir.join("out-1")).unwrap().contains("args=--check a=b\n"));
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
        assert_eq!(d["root_projects"], serde_json::Value::Null, "no list: any project");
        assert_eq!(d["takes_root"], serde_json::Value::Bool(true), "the rig's root section is there");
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
        // The status says the list, so the server can refuse such a step when it is asked for.
        let status = serve(&r.p, "status", &mut std::io::Cursor::new(vec![]), NOW, true);
        assert_eq!(status.detail.unwrap()["root_projects"], serde_json::json!(["greenshank"]));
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
