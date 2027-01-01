//! Greenshank's statements: the exact text the approver approves (and, from v1, their passkey
//! signs), which every target checks line by line before it acts.
//!
//! One strict parser, used by the server and every target. A statement is ASCII, one
//! `key=value` per line in a fixed order, each value matching its own pattern, ending with
//! a newline. Nothing else is accepted: no repeated, missing, unknown or reordered lines,
//! no carriage returns, no trailing spaces. Parsing then re-serialising always gives back
//! the same bytes, so there is exactly one way to write each statement.
//!
//! ```text
//! greenshank-deploy/1            greenshank-lock/1        greenshank-unlock/1
//! target_seq=17                  target_seq=18            target_seq=19
//! deployment=1042                env=web1               env=web1
//! project=shop           host=web1              host=web1
//! env=web1                     reason=clean-run period  lock_seq=18
//! host=web1                    until=2026-11-10T00:00:00Z
//! app=shop               not_before=…             not_before=…
//! release=v39                    not_after=…              not_after=…
//! commit=<40 or 64 hex>          nonce=<32 hex>           nonce=<32 hex>
//! artifact=blake3:<64 hex>
//! from=blake3:<64 hex> | none
//! not_before=2026-11-12T10:00:00Z
//! not_after=2026-11-12T11:00:00Z
//! lock_override=none | hotfix
//! nonce=<32 hex>
//! ```

use std::fmt;

/// The longest statement accepted, in bytes.
pub const MAX_LEN: usize = 4096;
/// The longest approval window a target accepts.
pub const MAX_WINDOW_SECS: u64 = 3600;
/// How far ahead of the target's clock a window may start.
pub const MAX_LEAD_SECS: u64 = 300;
/// How far beyond the target's last sequence number a statement may jump.
pub const MAX_SEQ_JUMP: u64 = 1000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Statement {
    Deploy(Deploy),
    Lock(Lock),
    Unlock(Unlock),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deploy {
    pub target_seq: u64,
    pub deployment: u64,
    pub project: String,
    pub env: String,
    pub host: String,
    pub app: String,
    pub release: String,
    pub commit: String,
    /// `blake3:<64 hex>`.
    pub artifact: String,
    /// `blake3:<64 hex>`, or `None` for a target's very first deploy.
    pub from: Option<String>,
    pub not_before: u64,
    pub not_after: u64,
    pub hotfix: bool,
    pub nonce: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lock {
    pub target_seq: u64,
    pub env: String,
    pub host: String,
    pub reason: String,
    pub until: u64,
    pub not_before: u64,
    pub not_after: u64,
    pub nonce: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unlock {
    pub target_seq: u64,
    pub env: String,
    pub host: String,
    /// The sequence number of the lock this clears.
    pub lock_seq: u64,
    pub not_before: u64,
    pub not_after: u64,
    pub nonce: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(pub String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

fn err<T>(msg: impl Into<String>) -> Result<T, Error> {
    Err(Error(msg.into()))
}

impl Statement {
    pub fn target_seq(&self) -> u64 {
        match self {
            Statement::Deploy(d) => d.target_seq,
            Statement::Lock(l) => l.target_seq,
            Statement::Unlock(u) => u.target_seq,
        }
    }

    pub fn env(&self) -> &str {
        match self {
            Statement::Deploy(d) => &d.env,
            Statement::Lock(l) => &l.env,
            Statement::Unlock(u) => &u.env,
        }
    }

    pub fn host(&self) -> &str {
        match self {
            Statement::Deploy(d) => &d.host,
            Statement::Lock(l) => &l.host,
            Statement::Unlock(u) => &u.host,
        }
    }

    fn window(&self) -> (u64, u64) {
        match self {
            Statement::Deploy(d) => (d.not_before, d.not_after),
            Statement::Lock(l) => (l.not_before, l.not_after),
            Statement::Unlock(u) => (u.not_before, u.not_after),
        }
    }

    /// The canonical text.
    pub fn to_text(&self) -> String {
        let mut o = String::new();
        let mut kv = |k: &str, v: &str| {
            o.push_str(k);
            o.push('=');
            o.push_str(v);
            o.push('\n');
        };
        match self {
            Statement::Deploy(d) => {
                // The header line is written below; kv only writes key=value lines.
                kv("target_seq", &d.target_seq.to_string());
                kv("deployment", &d.deployment.to_string());
                kv("project", &d.project);
                kv("env", &d.env);
                kv("host", &d.host);
                kv("app", &d.app);
                kv("release", &d.release);
                kv("commit", &d.commit);
                kv("artifact", &d.artifact);
                kv("from", d.from.as_deref().unwrap_or("none"));
                kv("not_before", &format_time(d.not_before));
                kv("not_after", &format_time(d.not_after));
                kv("lock_override", if d.hotfix { "hotfix" } else { "none" });
                kv("nonce", &d.nonce);
                format!("greenshank-deploy/1\n{o}")
            }
            Statement::Lock(l) => {
                kv("target_seq", &l.target_seq.to_string());
                kv("env", &l.env);
                kv("host", &l.host);
                kv("reason", &l.reason);
                kv("until", &format_time(l.until));
                kv("not_before", &format_time(l.not_before));
                kv("not_after", &format_time(l.not_after));
                kv("nonce", &l.nonce);
                format!("greenshank-lock/1\n{o}")
            }
            Statement::Unlock(u) => {
                kv("target_seq", &u.target_seq.to_string());
                kv("env", &u.env);
                kv("host", &u.host);
                kv("lock_seq", &u.lock_seq.to_string());
                kv("not_before", &format_time(u.not_before));
                kv("not_after", &format_time(u.not_after));
                kv("nonce", &u.nonce);
                format!("greenshank-unlock/1\n{o}")
            }
        }
    }

    /// Parse exactly one canonical statement. Anything else is an error.
    pub fn parse(text: &str) -> Result<Statement, Error> {
        if text.len() > MAX_LEN {
            return err(format!("statement is longer than {MAX_LEN} bytes"));
        }
        if !text.is_ascii() {
            return err("statement contains non-ASCII characters");
        }
        if text.contains('\r') {
            return err("statement contains a carriage return");
        }
        let Some(body) = text.strip_suffix('\n') else {
            return err("statement must end with a newline");
        };
        let mut lines = body.split('\n');
        let header = lines.next().unwrap_or("");
        let mut r = Reader { lines, n: 1 };
        let st = match header {
            "greenshank-deploy/1" => Statement::Deploy(Deploy {
                target_seq: r.seq("target_seq")?,
                deployment: r.seq("deployment")?,
                project: r.name("project")?,
                env: r.name("env")?,
                host: r.host("host")?,
                app: r.name("app")?,
                release: r.release("release")?,
                commit: r.commit("commit")?,
                artifact: r.hash("artifact")?,
                from: {
                    let v = r.raw("from")?;
                    if v == "none" { None } else { Some(check_hash("from", v)?) }
                },
                not_before: r.time("not_before")?,
                not_after: r.time("not_after")?,
                hotfix: match r.raw("lock_override")? {
                    "none" => false,
                    "hotfix" => true,
                    v => return err(format!("lock_override must be none or hotfix, not {v:?}")),
                },
                nonce: r.nonce("nonce")?,
            }),
            "greenshank-lock/1" => Statement::Lock(Lock {
                target_seq: r.seq("target_seq")?,
                env: r.name("env")?,
                host: r.host("host")?,
                reason: r.reason("reason")?,
                until: r.time("until")?,
                not_before: r.time("not_before")?,
                not_after: r.time("not_after")?,
                nonce: r.nonce("nonce")?,
            }),
            "greenshank-unlock/1" => Statement::Unlock(Unlock {
                target_seq: r.seq("target_seq")?,
                env: r.name("env")?,
                host: r.host("host")?,
                lock_seq: r.seq("lock_seq")?,
                not_before: r.time("not_before")?,
                not_after: r.time("not_after")?,
                nonce: r.nonce("nonce")?,
            }),
            other => return err(format!("unknown statement type {other:?}")),
        };
        if let Some(extra) = r.lines.next() {
            return err(format!("unexpected line after the statement: {extra:?}"));
        }
        let (nb, na) = st.window();
        if na <= nb {
            return err("not_after must be later than not_before");
        }
        // Canonical form: the text must be exactly what we would write.
        if st.to_text() != text {
            return err("statement is not in canonical form");
        }
        Ok(st)
    }

    /// The target-side freshness checks: the window is open by the target's own clock, no
    /// longer than an hour and not starting far ahead, and the sequence number is new but
    /// not wildly ahead of the last one used.
    pub fn check_fresh(&self, now: u64, last_seq: u64) -> Result<(), Error> {
        let (nb, na) = self.window();
        if na - nb > MAX_WINDOW_SECS {
            return err("the approval window is longer than one hour");
        }
        if nb > now + MAX_LEAD_SECS {
            return err("the approval window starts more than five minutes from now");
        }
        if now < nb || now >= na {
            return err("the approval window is not open now");
        }
        let seq = self.target_seq();
        if seq <= last_seq {
            return err(format!("sequence {seq} was already used (last {last_seq})"));
        }
        if seq > last_seq.saturating_add(MAX_SEQ_JUMP) {
            return err(format!("sequence {seq} is too far ahead of the last one ({last_seq})"));
        }
        Ok(())
    }
}

/// Adding a passkey (docs/passkey-add.md): one text for every machine, approved by a touch of
/// a key pinned there by hand. Not a [`Statement`]: it has no host, env or sequence number,
/// and [`Statement::parse`] refuses its header. Adding a key that is already there changes
/// nothing, so a replay inside its window is harmless; a cancelled key is refused for good.
///
/// ```text
/// greenshank-addkey/1
/// origin=https://greenshank.example.com
/// key=es256:<base64url SPKI>
/// name=Desk1
/// made=2026-10-29T09:00:00Z
/// not_before=2026-10-29T09:00:00Z
/// not_after=2026-10-29T10:00:00Z
/// nonce=<32 hex>
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddKey {
    pub origin: String,
    pub key: String,
    pub name: String,
    pub made: u64,
    pub not_before: u64,
    pub not_after: u64,
    pub nonce: String,
}

impl AddKey {
    pub const HEADER: &'static str = "greenshank-addkey/1";

    pub fn to_text(&self) -> String {
        format!(
            "{}\norigin={}\nkey={}\nname={}\nmade={}\nnot_before={}\nnot_after={}\nnonce={}\n",
            Self::HEADER,
            self.origin,
            self.key,
            self.name,
            format_time(self.made),
            format_time(self.not_before),
            format_time(self.not_after),
            self.nonce
        )
    }

    /// Parse exactly one canonical add-key text, by the same rules as [`Statement::parse`].
    pub fn parse(text: &str) -> Result<AddKey, Error> {
        if text.len() > MAX_LEN || !text.is_ascii() || text.contains('\r') {
            return err("an add-key must be ASCII, without carriage returns, at most 4096 bytes");
        }
        let Some(body) = text.strip_suffix('\n') else {
            return err("an add-key must end with a newline");
        };
        let mut lines = body.split('\n');
        if lines.next() != Some(Self::HEADER) {
            return err(format!("an add-key starts with {}", Self::HEADER));
        }
        let mut r = Reader { lines, n: 1 };
        let a = AddKey {
            origin: r.origin("origin")?,
            key: r.key("key")?,
            name: r.key_name("name")?,
            made: r.time("made")?,
            not_before: r.time("not_before")?,
            not_after: r.time("not_after")?,
            nonce: r.nonce("nonce")?,
        };
        if let Some(extra) = r.lines.next() {
            return err(format!("unexpected line after the add-key: {extra:?}"));
        }
        if a.not_after <= a.not_before {
            return err("not_after must be later than not_before");
        }
        if a.to_text() != text {
            return err("add-key is not in canonical form");
        }
        Ok(a)
    }

    /// The machine's own checks, by its own clock: the window is open, at most an hour long,
    /// and started no more than five minutes ahead. (No sequence number: see the type.)
    pub fn check_fresh(&self, now: u64) -> Result<(), Error> {
        if self.not_after - self.not_before > MAX_WINDOW_SECS {
            return err("the approval window is longer than one hour");
        }
        if self.not_before > now + MAX_LEAD_SECS {
            return err("the approval window starts more than five minutes from now");
        }
        if now < self.not_before || now >= self.not_after {
            return err("the approval window is not open now");
        }
        Ok(())
    }
}

/// A root step ("Root steps approved by the approver's passkey"): one script
/// at one commit, with its arguments, for one host, run by `gshank-apply-root run <step>`
/// once the approver has typed the step number on that host. Not a [`Statement`]: its own header,
/// so no deploy, lock, unlock or add-key signature can be taken for one, nor one for them.
///
/// ```text
/// greenshank-rootstep/1
/// step=12
/// project=auth
/// host=build1
/// commit=<40 or 64 hex>
/// script=scripts/install/authelia-look.sh
/// args=--check name=value          (tokens of [A-Za-z0-9._:/=-], one space apart; may be empty)
/// not_before=2026-10-31T10:00:00Z
/// not_after=2026-11-01T10:00:00Z
/// nonce=<32 hex>
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootStep {
    /// The server's number for the step: what the approver types on the host.
    pub step: u64,
    pub project: String,
    pub host: String,
    pub commit: String,
    /// The script's path in the repo.
    pub script: String,
    pub args: Vec<String>,
    pub not_before: u64,
    pub not_after: u64,
    pub nonce: String,
}

/// The longest a root step's approval may last.
pub const MAX_ROOT_WINDOW_SECS: u64 = 24 * 3600;
/// At most this many arguments, each at most this long.
pub const MAX_ROOT_ARGS: usize = 32;
const MAX_ROOT_ARG_LEN: usize = 200;

impl RootStep {
    pub const HEADER: &'static str = "greenshank-rootstep/1";

    pub fn to_text(&self) -> String {
        format!(
            "{}\nstep={}\nproject={}\nhost={}\ncommit={}\nscript={}\nargs={}\nnot_before={}\nnot_after={}\nnonce={}\n",
            Self::HEADER,
            self.step,
            self.project,
            self.host,
            self.commit,
            self.script,
            self.args.join(" "),
            format_time(self.not_before),
            format_time(self.not_after),
            self.nonce
        )
    }

    /// Parse exactly one canonical root step, by the same rules as [`Statement::parse`].
    pub fn parse(text: &str) -> Result<RootStep, Error> {
        if text.len() > MAX_LEN || !text.is_ascii() || text.contains('\r') {
            return err("a root step must be ASCII, without carriage returns, at most 4096 bytes");
        }
        let Some(body) = text.strip_suffix('\n') else {
            return err("a root step must end with a newline");
        };
        let mut lines = body.split('\n');
        if lines.next() != Some(Self::HEADER) {
            return err(format!("a root step starts with {}", Self::HEADER));
        }
        let mut r = Reader { lines, n: 1 };
        let s = RootStep {
            step: r.seq("step")?,
            project: r.name("project")?,
            host: r.host("host")?,
            commit: r.commit("commit")?,
            script: r.script("script")?,
            args: r.args("args")?,
            not_before: r.time("not_before")?,
            not_after: r.time("not_after")?,
            nonce: r.nonce("nonce")?,
        };
        if let Some(extra) = r.lines.next() {
            return err(format!("unexpected line after the root step: {extra:?}"));
        }
        if s.not_after <= s.not_before {
            return err("not_after must be later than not_before");
        }
        if s.to_text() != text {
            return err("root step is not in canonical form");
        }
        Ok(s)
    }

    /// The host's own checks, by its own clock: the window is open, at most 24 hours long,
    /// and started no more than five minutes ahead. (The nonce is the host's record's to check.)
    pub fn check_fresh(&self, now: u64) -> Result<(), Error> {
        if self.not_after - self.not_before > MAX_ROOT_WINDOW_SECS {
            return err("the approval window is longer than 24 hours");
        }
        if self.not_before > now + MAX_LEAD_SECS {
            return err("the approval window starts more than five minutes from now");
        }
        if now < self.not_before {
            return err("the approval window is not open yet");
        }
        if now >= self.not_after {
            return err("the approval has expired; approve the step again on your phone");
        }
        Ok(())
    }
}

/// One argument of a root step: 1-200 of `[A-Za-z0-9._:/=-]`.
pub fn root_arg_ok(a: &str) -> bool {
    (1..=MAX_ROOT_ARG_LEN).contains(&a.len()) && a.bytes().all(|b| b.is_ascii_alphanumeric() || b"._:/=-".contains(&b))
}

/// A script's path in a repo: 1-200 bytes of plain components (`[A-Za-z0-9._-]`, none `.`
/// or `..`, none starting with `-`), no leading or trailing `/`, no empty component.
pub fn script_path_ok(p: &str) -> bool {
    (1..=200).contains(&p.len())
        && p.split('/').all(|c| !c.is_empty() && c != "." && c != ".." && !c.starts_with('-') && c.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)))
}

/// Root's build line (docs/cedar-signer-receiver.md §1b): what root's signer on the build host
/// derived for one release build, from root's own copies of what each step ran and left. Signed
/// by the build-line key (ed25519) in a unit of its own; the signature travels beside the text.
///
/// ```text
/// greenshank-build-line/1
/// key=<16 hex>                     the build-line key's id: sha256 of its public key, first 16 hex
/// project=shop
/// build=412
/// tag=412-<12 hex>                 the operation's folder name on the build host
/// release=v39
/// commit=<40 or 64 hex>
/// on_main=yes | no
/// main_gen=<n> | none              the commit's first-parent count, when it is on main's first-parent chain
/// artifact=blake3:<64 hex>
/// jobs=sha256:<64 hex>             of every step's job.json as root kept it, in order
/// checks=sha256:<64 hex>           of the checks as JSON (beside the line)
/// checks_ok=yes | no               every check passed or covered
/// check_fp=<64 hex> | none
/// tests=sha256:<64 hex> | none     the test list at the commit (a project-written hint)
/// envs=<0-32>
/// base=<env>:<L | none>:<yes | no | none>:<diff>:<notes>:<subjects>:<tests at L>:<L's build | none>
/// ```
///
/// One `base=` line per env, by env name, each hash 64 lowercase hex or `none`: L is the last
/// release the approver let out there, `yes` that L is an ancestor of the commit, and the diff,
/// notes (whole messages) and subjects of L..commit as the fetch step made them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildLine {
    pub key: String,
    pub project: String,
    pub build: u64,
    pub tag: String,
    pub release: String,
    pub commit: String,
    pub on_main: bool,
    pub main_gen: Option<u64>,
    pub artifact: String,
    pub jobs: String,
    pub checks: String,
    pub checks_ok: bool,
    pub check_fp: Option<String>,
    pub tests: Option<String>,
    pub bases: Vec<LineBase>,
}

/// One env's entry in a [`BuildLine`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineBase {
    pub env: String,
    pub base: Option<String>,
    pub ancestor: Option<bool>,
    pub diff: Option<String>,
    pub notes: Option<String>,
    pub subjects: Option<String>,
    pub tests_base: Option<String>,
    /// The server's build of L that the test list at L was looked for under: given with L only.
    pub base_build: Option<u64>,
}

/// At most this many envs on one line.
pub const MAX_LINE_ENVS: usize = 32;
/// The longest build line accepted.
pub const MAX_LINE_LEN: usize = 16 * 1024;

impl BuildLine {
    pub const HEADER: &'static str = "greenshank-build-line/1";

    pub fn to_text(&self) -> String {
        let yn = |b: bool| if b { "yes" } else { "no" };
        let opt = |o: &Option<String>| o.clone().unwrap_or_else(|| "none".into());
        let mut s = format!(
            "{}\nkey={}\nproject={}\nbuild={}\ntag={}\nrelease={}\ncommit={}\non_main={}\nmain_gen={}\nartifact={}\njobs={}\nchecks={}\nchecks_ok={}\ncheck_fp={}\ntests={}\nenvs={}\n",
            Self::HEADER,
            self.key,
            self.project,
            self.build,
            self.tag,
            self.release,
            self.commit,
            yn(self.on_main),
            self.main_gen.map_or_else(|| "none".to_string(), |g| g.to_string()),
            self.artifact,
            self.jobs,
            self.checks,
            yn(self.checks_ok),
            opt(&self.check_fp),
            opt(&self.tests),
            self.bases.len()
        );
        for b in &self.bases {
            s.push_str(&format!(
                "base={}:{}:{}:{}:{}:{}:{}:{}\n",
                b.env,
                opt(&b.base),
                b.ancestor.map_or("none", yn),
                opt(&b.diff),
                opt(&b.notes),
                opt(&b.subjects),
                opt(&b.tests_base),
                b.base_build.map_or_else(|| "none".to_string(), |n| n.to_string())
            ));
        }
        s
    }

    /// Parse exactly one canonical build line: every line in order, each value its own pattern,
    /// and re-serialising gives back the same bytes.
    pub fn parse(text: &str) -> Result<BuildLine, Error> {
        if text.len() > MAX_LINE_LEN || !text.is_ascii() || text.contains('\r') {
            return err("a build line must be ASCII, without carriage returns, at most 16 KiB");
        }
        let Some(body) = text.strip_suffix('\n') else {
            return err("a build line must end with a newline");
        };
        let mut lines = body.split('\n');
        if lines.next() != Some(Self::HEADER) {
            return err(format!("a build line starts with {}", Self::HEADER));
        }
        let mut r = Reader { lines, n: 1 };
        let key = r.raw("key")?;
        if key.len() != 16 || !is_lower_hex(key) {
            return err("key must be 16 lowercase hex characters");
        }
        let key = key.to_string();
        let project = r.name("project")?;
        let build = r.seq("build")?;
        let tag = r.raw("tag")?.to_string();
        let ok_tag = tag.split_once('-').is_some_and(|(n, h)| n == build.to_string() && h.len() == 12 && is_lower_hex(h));
        if !ok_tag {
            return err("tag must be the build number, '-' and 12 lowercase hex characters");
        }
        let release = r.release("release")?;
        let commit = r.commit("commit")?;
        let on_main = r.yes_no("on_main")?;
        let main_gen = match r.raw("main_gen")? {
            "none" => None,
            v if !v.is_empty() && v.len() <= 19 && v.bytes().all(|b| b.is_ascii_digit()) && !v.starts_with('0') => {
                Some(v.parse().map_err(|_| Error("main_gen is too large".into()))?)
            }
            _ => return err("main_gen must be a positive whole number or none"),
        };
        let artifact = r.hash("artifact")?;
        let jobs = r.sha256("jobs")?;
        let checks = r.sha256("checks")?;
        let checks_ok = r.yes_no("checks_ok")?;
        let check_fp = match r.raw("check_fp")? {
            "none" => None,
            v if v.len() == 64 && is_lower_hex(v) => Some(v.to_string()),
            _ => return err("check_fp must be 64 lowercase hex characters or none"),
        };
        let tests = match r.raw("tests")? {
            "none" => None,
            v => Some(check_sha256("tests", v)?),
        };
        let envs = r.raw("envs")?;
        let count: usize = match envs.parse::<usize>() {
            Ok(n) if n <= MAX_LINE_ENVS && n.to_string() == envs => n,
            _ => return err(format!("envs must be a whole number from 0 to {MAX_LINE_ENVS}")),
        };
        let mut bases: Vec<LineBase> = Vec::with_capacity(count);
        for _ in 0..count {
            let v = r.raw("base")?;
            let f: Vec<&str> = v.split(':').collect();
            let [env, base, anc, diff, notes, subjects, tests_base, base_build] = f.as_slice() else {
                return err("base must be env:L:ancestor:diff:notes:subjects:tests_base:base_build");
            };
            let env_ok = (1..=64).contains(&env.len())
                && env.bytes().next().is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                && env.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
            if !env_ok {
                return err("a base's env must be 1-64 lowercase letters, digits, '-' or '_'");
            }
            if bases.last().is_some_and(|p| p.env.as_str() >= *env) {
                return err("bases must be in env order, each env once");
            }
            let base = match *base {
                "none" => None,
                c if (c.len() == 40 || c.len() == 64) && is_lower_hex(c) => Some(c.to_string()),
                _ => return err("a base's L must be a full commit id or none"),
            };
            let ancestor = match *anc {
                "yes" => Some(true),
                "no" => Some(false),
                "none" => None,
                _ => return err("a base's ancestor must be yes, no or none"),
            };
            let hex = |what: &str, v: &str| -> Result<Option<String>, Error> {
                match v {
                    "none" => Ok(None),
                    h if h.len() == 64 && is_lower_hex(h) => Ok(Some(h.to_string())),
                    _ => err(format!("a base's {what} must be 64 lowercase hex characters or none")),
                }
            };
            let base_build = match *base_build {
                "none" => None,
                n => match n.parse::<u64>() {
                    Ok(v) if v >= 1 && v.to_string() == n && base.is_some() => Some(v),
                    _ => return err("a base's build must be a whole number from 1, given only with L, or none"),
                },
            };
            bases.push(LineBase {
                env: env.to_string(),
                base,
                ancestor,
                diff: hex("diff", diff)?,
                notes: hex("notes", notes)?,
                subjects: hex("subjects", subjects)?,
                tests_base: hex("tests_base", tests_base)?,
                base_build,
            });
        }
        if let Some(extra) = r.lines.next() {
            return err(format!("unexpected line after the build line: {extra:?}"));
        }
        if main_gen.is_some() != on_main {
            return err("main_gen is there exactly when on_main=yes");
        }
        let l = BuildLine { key, project, build, tag, release, commit, on_main, main_gen, artifact, jobs, checks, checks_ok, check_fp, tests, bases };
        if l.to_text() != text {
            return err("build line is not in canonical form");
        }
        Ok(l)
    }
}

struct Reader<'a> {
    lines: std::str::Split<'a, char>,
    n: usize,
}

impl<'a> Reader<'a> {
    fn raw(&mut self, key: &str) -> Result<&'a str, Error> {
        self.n += 1;
        let Some(line) = self.lines.next() else {
            return err(format!("line {}: missing {key}", self.n));
        };
        match line.split_once('=') {
            Some((k, v)) if k == key => Ok(v),
            _ => err(format!("line {}: expected {key}=…, found {line:?}", self.n)),
        }
    }

    fn seq(&mut self, key: &str) -> Result<u64, Error> {
        let v = self.raw(key)?;
        let ok = !v.is_empty() && v.len() <= 19 && v.bytes().all(|b| b.is_ascii_digit()) && !v.starts_with('0');
        if !ok {
            return err(format!("{key} must be a positive whole number without leading zeros"));
        }
        v.parse().map_err(|_| Error(format!("{key} is too large")))
    }

    fn name(&mut self, key: &str) -> Result<String, Error> {
        let v = self.raw(key)?;
        let ok = (1..=64).contains(&v.len())
            && v.bytes().next().is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            && v.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
        if !ok {
            return err(format!("{key} must be 1-64 lowercase letters, digits, '-' or '_'"));
        }
        Ok(v.to_string())
    }

    fn host(&mut self, key: &str) -> Result<String, Error> {
        let v = self.raw(key)?;
        let ok = (1..=64).contains(&v.len())
            && v.bytes().next().is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            && v.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.');
        if !ok {
            return err(format!("{key} must be a lowercase host name"));
        }
        Ok(v.to_string())
    }

    fn release(&mut self, key: &str) -> Result<String, Error> {
        let v = self.raw(key)?;
        // It becomes a folder name and a program argument: no "..", nothing that starts
        // like an option or a hidden file.
        let ok = (1..=64).contains(&v.len())
            && v.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
            && v.bytes().all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
            && !v.contains("..");
        if !ok {
            return err(format!("{key} must be 1-64 letters, digits or . _ + -, start with a letter or digit, and not contain .."));
        }
        Ok(v.to_string())
    }

    fn commit(&mut self, key: &str) -> Result<String, Error> {
        let v = self.raw(key)?;
        if !(v.len() == 40 || v.len() == 64) || !is_lower_hex(v) {
            return err(format!("{key} must be a full git commit id (40 or 64 lowercase hex)"));
        }
        Ok(v.to_string())
    }

    fn yes_no(&mut self, key: &str) -> Result<bool, Error> {
        match self.raw(key)? {
            "yes" => Ok(true),
            "no" => Ok(false),
            _ => err(format!("{key} must be yes or no")),
        }
    }

    fn sha256(&mut self, key: &str) -> Result<String, Error> {
        let v = self.raw(key)?;
        check_sha256(key, v)
    }

    fn hash(&mut self, key: &str) -> Result<String, Error> {
        let v = self.raw(key)?;
        check_hash(key, v)
    }

    fn nonce(&mut self, key: &str) -> Result<String, Error> {
        let v = self.raw(key)?;
        if v.len() != 32 || !is_lower_hex(v) {
            return err(format!("{key} must be 32 lowercase hex characters"));
        }
        Ok(v.to_string())
    }

    fn reason(&mut self, key: &str) -> Result<String, Error> {
        let v = self.raw(key)?;
        let ok = (1..=200).contains(&v.len()) && v.bytes().all(|b| (0x20..0x7f).contains(&b)) && !v.starts_with(' ') && !v.ends_with(' ');
        if !ok {
            return err(format!("{key} must be 1-200 printable characters, not starting or ending with a space"));
        }
        Ok(v.to_string())
    }

    /// `https://` and a lowercase host name: the site passkeys are bound to.
    fn origin(&mut self, key: &str) -> Result<String, Error> {
        let v = self.raw(key)?;
        let host = v.strip_prefix("https://").unwrap_or("");
        let ok = (1..=253).contains(&host.len())
            && host.bytes().next().is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            && host.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
            && !host.contains("..")
            && !host.ends_with('.');
        if !ok {
            return err(format!("{key} must be https:// and a lowercase host name"));
        }
        Ok(v.to_string())
    }

    /// `es256:` and base64url (no padding): the key's form only; the machine parses the key.
    fn key(&mut self, key: &str) -> Result<String, Error> {
        let v = self.raw(key)?;
        let b = v.strip_prefix("es256:").unwrap_or("");
        if !(80..=200).contains(&b.len()) || !b.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_') {
            return err(format!("{key} must be es256: and a base64url key"));
        }
        Ok(v.to_string())
    }

    /// A passkey's name: 1-60 of letters, digits, space, '.', '_' or '-', no space at either end.
    fn key_name(&mut self, key: &str) -> Result<String, Error> {
        let v = self.raw(key)?;
        let ok = (1..=60).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_alphanumeric() || b" ._-".contains(&b)) && !v.starts_with(' ') && !v.ends_with(' ');
        if !ok {
            return err(format!("{key} must be 1-60 letters, digits, spaces, '.', '_' or '-'"));
        }
        Ok(v.to_string())
    }

    fn time(&mut self, key: &str) -> Result<u64, Error> {
        let v = self.raw(key)?;
        parse_time(v).ok_or_else(|| Error(format!("{key} must look like 2026-11-12T10:00:00Z")))
    }

    fn script(&mut self, key: &str) -> Result<String, Error> {
        let v = self.raw(key)?;
        if !script_path_ok(v) {
            return err(format!("{key} must be a plain path in the repo (letters, digits, . _ - and /; no .. or leading -)"));
        }
        Ok(v.to_string())
    }

    /// Tokens one space apart, or nothing at all. Splitting on one space makes a double,
    /// leading or trailing space an empty token, which is refused.
    fn args(&mut self, key: &str) -> Result<Vec<String>, Error> {
        let v = self.raw(key)?;
        if v.is_empty() {
            return Ok(vec![]);
        }
        let args: Vec<String> = v.split(' ').map(str::to_string).collect();
        if args.len() > MAX_ROOT_ARGS || !args.iter().all(|a| root_arg_ok(a)) {
            return err(format!("{key} must be at most {MAX_ROOT_ARGS} tokens of 1-{MAX_ROOT_ARG_LEN} letters, digits or . _ : / = -, one space apart"));
        }
        Ok(args)
    }
}

fn check_hash(key: &str, v: &str) -> Result<String, Error> {
    match v.strip_prefix("blake3:") {
        Some(h) if h.len() == 64 && is_lower_hex(h) => Ok(v.to_string()),
        _ => err(format!("{key} must be blake3: followed by 64 lowercase hex characters")),
    }
}

fn check_sha256(key: &str, v: &str) -> Result<String, Error> {
    match v.strip_prefix("sha256:") {
        Some(h) if h.len() == 64 && is_lower_hex(h) => Ok(v.to_string()),
        _ => err(format!("{key} must be sha256: followed by 64 lowercase hex characters")),
    }
}

fn is_lower_hex(s: &str) -> bool {
    s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `YYYY-MM-DDTHH:MM:SSZ` (UTC) to Unix seconds. Strict: exactly that shape, real dates.
pub fn parse_time(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    if b.len() != 20 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' || b[19] != b'Z' {
        return None;
    }
    let num = |r: std::ops::Range<usize>| -> Option<u64> {
        let part = &s[r];
        part.bytes().all(|c| c.is_ascii_digit()).then(|| part.parse().ok())?
    };
    let (y, mo, d) = (num(0..4)? as i64, num(5..7)? as u32, num(8..10)? as u32);
    let (h, mi, se) = (num(11..13)?, num(14..16)?, num(17..19)?);
    if !(1970..=9999).contains(&y) || !(1..=12).contains(&mo) || d == 0 || d > days_in_month(y, mo) || h > 23 || mi > 59 || se > 59 {
        return None;
    }
    let days = days_from_civil(y, mo, d);
    Some(days as u64 * 86_400 + h * 3600 + mi * 60 + se)
}

pub fn format_time(t: u64) -> String {
    let days = (t / 86_400) as i64;
    let rem = t % 86_400;
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3600, (rem % 3600) / 60, rem % 60)
}

fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        _ => 28,
    }
}

// Howard Hinnant's algorithms.
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    (y, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASH: &str = "blake3:9f2c41d70b88e81abcf815325242c586636d56a7d60a45e2490f2ce83279a3de";
    const FROM: &str = "blake3:77d0f9c4987336991c60f3fbab3f311bd0c053906831d7fa9268a127e0448604";

    fn deploy_text() -> String {
        format!(
            "greenshank-deploy/1\ntarget_seq=17\ndeployment=1042\nproject=shop\nenv=web1\nhost=web1\napp=shop\nrelease=v39\ncommit=a91e3c24e3257fb6677e111ac1c179b028581415\nartifact={HASH}\nfrom={FROM}\nnot_before=2026-11-12T10:02:00Z\nnot_after=2026-11-12T11:02:00Z\nlock_override=none\nnonce=33e80f836e5904ba28c5676d6f48d894\n"
        )
    }

    #[test]
    fn deploy_round_trips() {
        let t = deploy_text();
        let s = Statement::parse(&t).unwrap();
        assert_eq!(s.to_text(), t);
        let Statement::Deploy(d) = &s else { panic!() };
        assert_eq!(d.target_seq, 17);
        assert_eq!(d.from.as_deref(), Some(FROM));
        assert!(!d.hotfix);
        assert_eq!(format_time(d.not_before), "2026-11-12T10:02:00Z");
    }

    const KEY: &str = "es256:MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEf1GjJbRCUVe6hRmfhEF8ndbGWB2Ycege3Ua022UByiTHfqfMjVCnJyrQk8DpVZsxVQTYqaW341g98epMhjHLfA";

    fn addkey_text() -> String {
        format!(
            "greenshank-addkey/1\norigin=https://greenshank.example.com\nkey={KEY}\nname=Desk1 desktop\nmade=2026-10-29T09:00:00Z\nnot_before=2026-10-29T09:00:00Z\nnot_after=2026-10-29T10:00:00Z\nnonce=0123456789abcdef0123456789abcdef\n"
        )
    }

    #[test]
    fn an_addkey_round_trips_and_is_no_statement() {
        let t = addkey_text();
        let a = AddKey::parse(&t).unwrap();
        assert_eq!(a.to_text(), t);
        assert_eq!((a.key.as_str(), a.name.as_str()), (KEY, "Desk1 desktop"));
        assert!(Statement::parse(&t).is_err(), "no statement parser takes it");
        assert!(AddKey::parse(&deploy_text()).is_err(), "nor does it take a deploy");
        let at = |s: &str| parse_time(s).unwrap();
        a.check_fresh(at("2026-10-29T09:30:00Z")).unwrap();
        assert!(a.check_fresh(at("2026-10-29T10:00:00Z")).is_err(), "closed at not_after");
        assert!(a.check_fresh(at("2026-10-29T08:54:00Z")).is_err(), "not open yet");
        let long = t.replace("not_after=2026-10-29T10:00:00Z", "not_after=2026-10-29T10:00:01Z");
        assert!(AddKey::parse(&long).unwrap().check_fresh(at("2026-10-29T09:30:00Z")).is_err(), "over an hour");
    }

    #[test]
    fn an_addkey_refuses_every_kind_of_tampering() {
        let t = addkey_text();
        for bad in [
            t.replace("origin=https://", "origin=http://"),
            t.replace("origin=https://greenshank.example.com", "origin=https://Greenshank.home"),
            t.replace("origin=https://greenshank.example.com", "origin=https://a..b"),
            t.replace("key=es256:", "key=rs256:"),
            t.replace("key=es256:MFkw", "key=es256:MF+w"),
            t.replace("name=Desk1 desktop", "name=Desk1<script>"),
            t.replace("name=Desk1 desktop", "name= Desk1"),
            t.replace("name=Desk1 desktop", &format!("name={}", "a".repeat(61))),
            t.replace("made=", "maid="),
            t.replace("nonce=0123456789abcdef0123456789abcdef\n", "nonce=0123456789abcdef0123456789abcdef\nextra=1\n"),
            t.replace("not_after=2026-10-29T10:00:00Z", "not_after=2026-10-29T09:00:00Z"),
            t.replace("\n", "\r\n"),
            t.trim_end().to_string(),
            t.replace("greenshank-addkey/1", "greenshank-addkey/2"),
        ] {
            assert!(AddKey::parse(&bad).is_err(), "{bad}");
        }
    }

    const ROOT_STEP: &str = "greenshank-rootstep/1\nstep=12\nproject=auth\nhost=build1\ncommit=a91e3c24e3257fb6677e111ac1c179b028581415\nscript=scripts/install/look.sh\nargs=--check name=v1.2:x/y\nnot_before=2026-10-31T10:00:00Z\nnot_after=2026-11-01T10:00:00Z\nnonce=0123456789abcdef0123456789abcdef\n";

    #[test]
    fn a_root_step_round_trips_and_is_no_other_kind() {
        let s = RootStep::parse(ROOT_STEP).unwrap();
        assert_eq!(s.to_text(), ROOT_STEP);
        assert_eq!((s.step, s.script.as_str(), s.args.clone()), (12, "scripts/install/look.sh", vec!["--check".to_string(), "name=v1.2:x/y".to_string()]));
        let none = ROOT_STEP.replace("args=--check name=v1.2:x/y", "args=");
        assert_eq!(RootStep::parse(&none).unwrap().args, Vec::<String>::new(), "no arguments");
        assert_eq!(RootStep::parse(&none).unwrap().to_text(), none);
        let long = ROOT_STEP.replace("a91e3c24e3257fb6677e111ac1c179b028581415", &"ab".repeat(32));
        assert_eq!(RootStep::parse(&long).unwrap().commit.len(), 64, "a sha256 commit, as Deploy takes");
        // No other parser takes it, and it takes no other kind.
        assert!(Statement::parse(ROOT_STEP).is_err());
        assert!(AddKey::parse(ROOT_STEP).is_err());
        for other in [deploy_text(), addkey_text()] {
            assert!(RootStep::parse(&other).is_err(), "{other}");
        }
        // A deploy's lines under a root step's header are still a deploy's lines.
        assert!(RootStep::parse(&deploy_text().replace("greenshank-deploy/1", RootStep::HEADER)).is_err());
    }

    #[test]
    fn a_root_step_refuses_every_kind_of_tampering() {
        let t = ROOT_STEP;
        let bad = [
            t.replace("step=12", "step=012"),
            t.replace("step=12", "step=0"),
            t.replace("project=auth", "project=Auth"),
            t.replace("host=build1", "host=build1;rm"),
            t.replace("a91e3c24e3257fb6677e111ac1c179b028581415", "a91e3c24"),
            t.replace("a91e3c24e3257fb6677e111ac1c179b028581415", "A91E3C24E3257FB6677E111AC1C179B028581415"),
            t.replace("script=scripts/install/look.sh", "script=/etc/look.sh"),
            t.replace("script=scripts/install/look.sh", "script=scripts/../look.sh"),
            t.replace("script=scripts/install/look.sh", "script=scripts//look.sh"),
            t.replace("script=scripts/install/look.sh", "script=scripts/install/"),
            t.replace("script=scripts/install/look.sh", "script=-x.sh"),
            t.replace("script=scripts/install/look.sh", "script=a b.sh"),
            t.replace("args=--check name=v1.2:x/y", "args=--check  name=v1.2:x/y"),
            t.replace("args=--check name=v1.2:x/y", "args= --check"),
            t.replace("args=--check name=v1.2:x/y", "args=--check "),
            t.replace("args=--check name=v1.2:x/y", "args=$(id)"),
            t.replace("args=--check name=v1.2:x/y", "args=a;b"),
            t.replace("args=--check name=v1.2:x/y", "args=a'b"),
            t.replace("args=--check name=v1.2:x/y", "args=a\tb"),
            t.replace("args=--check name=v1.2:x/y", "args=~/x"),
            t.replace("args=--check name=v1.2:x/y", &format!("args={}", vec!["a"; 33].join(" "))),
            t.replace("args=--check name=v1.2:x/y", &format!("args={}", "a".repeat(201))),
            t.replace("not_after=2026-11-01T10:00:00Z", "not_after=2026-10-31T10:00:00Z"),
            t.replace("nonce=0123456789abcdef0123456789abcdef", "nonce=0123"),
            t.replace("host=build1\n", ""),
            t.replace("project=auth\nhost=build1", "host=build1\nproject=auth"),
            format!("{t}extra=1\n"),
            t.replace('\n', "\r\n"),
            t.trim_end().to_string(),
            t.replace("greenshank-rootstep/1", "greenshank-rootstep/2"),
        ];
        for (i, b) in bad.iter().enumerate() {
            assert!(RootStep::parse(b).is_err(), "case {i} was accepted:\n{b}");
        }
        assert!(RootStep::parse(&t.replace("args=--check name=v1.2:x/y", &format!("args={}", vec!["a"; 32].join(" ")))).is_ok(), "32 arguments");
    }

    #[test]
    fn a_root_step_is_fresh_for_up_to_a_day_by_the_hosts_clock() {
        let s = RootStep::parse(ROOT_STEP).unwrap();
        let at = |x: &str| parse_time(x).unwrap();
        s.check_fresh(at("2026-10-31T10:00:00Z")).unwrap();
        s.check_fresh(at("2026-11-01T09:59:59Z")).unwrap();
        assert!(s.check_fresh(at("2026-11-01T10:00:00Z")).unwrap_err().0.contains("expired"));
        assert!(s.check_fresh(at("2026-10-31T09:59:59Z")).unwrap_err().0.contains("not open yet"));
        assert!(s.check_fresh(at("2026-10-31T09:54:59Z")).unwrap_err().0.contains("five minutes"), "over five minutes ahead");
        let long = RootStep::parse(&ROOT_STEP.replace("not_after=2026-11-01T10:00:00Z", "not_after=2026-11-01T10:00:01Z")).unwrap();
        assert!(long.check_fresh(at("2026-10-31T12:00:00Z")).unwrap_err().0.contains("24 hours"));
    }

    #[test]
    fn lock_and_unlock_round_trip() {
        let lock = "greenshank-lock/1\ntarget_seq=18\nenv=web1\nhost=web1\nreason=shop clean-run period\nuntil=2026-11-10T00:00:00Z\nnot_before=2026-10-10T08:00:00Z\nnot_after=2026-10-10T08:30:00Z\nnonce=0123456789abcdef0123456789abcdef\n";
        assert_eq!(Statement::parse(lock).unwrap().to_text(), lock);
        let unlock = "greenshank-unlock/1\ntarget_seq=19\nenv=web1\nhost=web1\nlock_seq=18\nnot_before=2026-11-10T08:00:00Z\nnot_after=2026-11-10T08:30:00Z\nnonce=0123456789abcdef0123456789abcdef\n";
        assert_eq!(Statement::parse(unlock).unwrap().to_text(), unlock);
    }

    #[test]
    fn rejects_every_kind_of_tampering() {
        let t = deploy_text();
        let bad = [
            t.replace("env=web1\n", "env=web1\nenv=build1\n"),           // repeated key
            t.replace("host=web1\n", ""),                                // missing key
            t.replace("project=", "projekt="),                           // unknown key
            t.replace("env=web1\nhost=web1\n", "host=web1\nenv=web1\n"), // reordered
            t.replace('\n', "\r\n"),                                     // CRLF
            t.trim_end().to_string(),                                    // no final newline
            format!("{t}extra=1\n"),                                     // extra line
            t.replace("release=v39", "release=v39 "),                    // trailing space
            t.replace("target_seq=17", "target_seq=017"),                // leading zero
            t.replace("target_seq=17", "target_seq=0"),                  // zero
            t.replace("env=web1", "env=Web1"),                           // case
            t.replace("env=web1", "env=../etc"),                         // path
            t.replace("lock_override=none", "lock_override=yes"),
            t.replace("not_after=2026-11-12T11:02:00Z", "not_after=2026-11-12T10:02:00Z"), // empty window
            t.replace("not_before=2026-11-12T10:02:00Z", "not_before=2026-02-30T10:02:00Z"), // no such date
            t.replace(HASH, &HASH.to_uppercase()),
            t.replace("greenshank-deploy/1", "greenshank-deploy/2"),
            t.replace("release=v39", "release=v39\u{2028}"), // non-ASCII
            t.replace("nonce=33e80f836e5904ba28c5676d6f48d894", "nonce=33e8"),
            t.replace("release=v39", "release=.."),
            t.replace("release=v39", "release=-rf"),
            t.replace("release=v39", "release=.hidden"),
            t.replace("release=v39", "release=v1..2"),
        ];
        for (i, b) in bad.iter().enumerate() {
            assert!(Statement::parse(b).is_err(), "case {i} was accepted:\n{b}");
        }
        assert!(Statement::parse(&t.replace(&format!("from={FROM}"), "from=none")).is_ok());
    }

    #[test]
    fn freshness_rules() {
        let s = Statement::parse(&deploy_text()).unwrap();
        let nb = parse_time("2026-11-12T10:02:00Z").unwrap();
        assert!(s.check_fresh(nb + 60, 16).is_ok());
        assert!(s.check_fresh(nb - 1, 16).is_err(), "before the window");
        assert!(s.check_fresh(nb + 3600, 16).is_err(), "after the window");
        assert!(s.check_fresh(nb + 60, 17).is_err(), "replay");
        assert!(s.check_fresh(nb + 60, 0).is_ok());
        let far = Statement::parse(&deploy_text().replace("target_seq=17", "target_seq=5000")).unwrap();
        assert!(far.check_fresh(nb + 60, 16).is_err(), "too far ahead");
        let long = Statement::parse(&deploy_text().replace("not_after=2026-11-12T11:02:00Z", "not_after=2026-11-12T12:02:00Z")).unwrap();
        assert!(long.check_fresh(nb + 60, 16).is_err(), "window over an hour");
    }

    #[test]
    fn time_round_trips() {
        for t in ["1970-01-01T00:00:00Z", "2024-02-29T23:59:59Z", "2026-11-12T10:02:00Z", "2099-12-31T00:00:00Z"] {
            assert_eq!(format_time(parse_time(t).unwrap()), t);
        }
        assert_eq!(parse_time("2026-10-09T22:15:30Z"), Some(1_791_584_130));
        assert!(parse_time("2026-10-09 22:15:30Z").is_none());
        assert!(parse_time("2023-02-29T00:00:00Z").is_none());
    }

    #[test]
    fn a_deploy_with_every_field_round_trips_in_order() {
        let d = Deploy {
            target_seq: 17,
            deployment: 1042,
            project: "shop".into(),
            env: "web1".into(),
            host: "web1".into(),
            app: "shop".into(),
            release: "v39".into(),
            commit: "a91e3c24e3257fb6677e111ac1c179b028581415".into(),
            artifact: HASH.into(),
            from: Some(FROM.into()),
            not_before: parse_time("2026-11-12T10:02:00Z").unwrap(),
            not_after: parse_time("2026-11-12T11:02:00Z").unwrap(),
            hotfix: false,
            nonce: "33e80f836e5904ba28c5676d6f48d894".into(),
        };
        // The struct's own text is the canonical one, and the text's parse is the struct.
        assert_eq!(Statement::Deploy(d.clone()).to_text(), deploy_text());
        assert_eq!(Statement::parse(&deploy_text()).unwrap(), Statement::Deploy(d));
    }

    #[test]
    fn a_first_deploy_and_a_hotfix_round_trip_their_special_values() {
        // A target's very first deploy has no from; that is written as the word none.
        let t = deploy_text().replace(&format!("from={FROM}"), "from=none");
        let s = Statement::parse(&t).unwrap();
        let Statement::Deploy(d) = &s else { panic!() };
        assert_eq!(d.from, None, "from=none parses to no previous artifact");
        assert_eq!(s.to_text(), t, "from=none is its own canonical form");
        // A hotfix is the lock_override value hotfix, nothing else.
        let h = deploy_text().replace("lock_override=none", "lock_override=hotfix");
        let s = Statement::parse(&h).unwrap();
        let Statement::Deploy(d) = &s else { panic!() };
        assert!(d.hotfix);
        assert_eq!(s.to_text(), h);
    }

    #[test]
    fn lock_and_unlock_round_trip_all_their_fields_in_order() {
        let nonce = "0123456789abcdef0123456789abcdef";
        let lock = Lock {
            target_seq: 18,
            env: "web1".into(),
            host: "web1".into(),
            reason: "shop clean-run period".into(),
            until: parse_time("2026-11-10T00:00:00Z").unwrap(),
            not_before: parse_time("2026-10-10T08:00:00Z").unwrap(),
            not_after: parse_time("2026-10-10T08:30:00Z").unwrap(),
            nonce: nonce.into(),
        };
        let lt = format!(
            "greenshank-lock/1\ntarget_seq=18\nenv=web1\nhost=web1\nreason=shop clean-run period\nuntil=2026-11-10T00:00:00Z\nnot_before=2026-10-10T08:00:00Z\nnot_after=2026-10-10T08:30:00Z\nnonce={nonce}\n"
        );
        assert_eq!(Statement::Lock(lock.clone()).to_text(), lt);
        assert_eq!(Statement::parse(&lt).unwrap(), Statement::Lock(lock));
        // Reordered lines are not the same statement, for a lock and for an unlock.
        assert!(Statement::parse(&lt.replace("target_seq=18\nenv=web1", "env=web1\ntarget_seq=18")).is_err(), "reordered lock");
        let unlock = Unlock {
            target_seq: 19,
            env: "web1".into(),
            host: "web1".into(),
            lock_seq: 18,
            not_before: parse_time("2026-11-10T08:00:00Z").unwrap(),
            not_after: parse_time("2026-11-10T08:30:00Z").unwrap(),
            nonce: nonce.into(),
        };
        let ut = format!("greenshank-unlock/1\ntarget_seq=19\nenv=web1\nhost=web1\nlock_seq=18\nnot_before=2026-11-10T08:00:00Z\nnot_after=2026-11-10T08:30:00Z\nnonce={nonce}\n");
        assert_eq!(Statement::Unlock(unlock.clone()).to_text(), ut);
        assert_eq!(Statement::parse(&ut).unwrap(), Statement::Unlock(unlock));
        assert!(Statement::parse(&ut.replace("env=web1\nhost=web1", "host=web1\nenv=web1")).is_err(), "reordered unlock");
    }

    #[test]
    fn a_statement_is_at_most_4096_bytes() {
        let long = format!(
            "greenshank-lock/1\ntarget_seq=18\nenv=web1\nhost=web1\nreason={}\nuntil=2026-11-10T00:00:00Z\nnot_before=2026-10-10T08:00:00Z\nnot_after=2026-10-10T08:30:00Z\nnonce=0123456789abcdef0123456789abcdef\n",
            "x".repeat(4000)
        );
        assert!(long.len() > MAX_LEN);
        let e = Statement::parse(&long).unwrap_err().to_string();
        assert!(e.contains("longer than"), "{e}");
    }

    #[test]
    fn a_window_starting_too_far_ahead_is_not_fresh() {
        let mk = |lead: u64| {
            Statement::Deploy(Deploy {
                target_seq: 17,
                deployment: 1042,
                project: "shop".into(),
                env: "web1".into(),
                host: "web1".into(),
                app: "shop".into(),
                release: "v39".into(),
                commit: "a91e3c24e3257fb6677e111ac1c179b028581415".into(),
                artifact: HASH.into(),
                from: None,
                not_before: 1_000_000 + lead,
                not_after: 1_000_000 + lead + 1800,
                hotfix: false,
                nonce: "33e80f836e5904ba28c5676d6f48d894".into(),
            })
        };
        let now = 1_000_000u64;
        let e = mk(301).check_fresh(now, 0).unwrap_err().to_string();
        assert!(e.contains("five minutes"), "{e}");
        // Exactly five minutes ahead is not too far; the window just is not open yet.
        let e = mk(300).check_fresh(now, 0).unwrap_err().to_string();
        assert!(e.contains("not open now"), "{e}");
        // In the window, fresh.
        assert!(mk(0).check_fresh(now + 60, 0).is_ok());
    }

    fn a_line() -> BuildLine {
        BuildLine {
            key: "0123456789abcdef".into(),
            project: "shop".into(),
            build: 412,
            tag: "412-a1b2c3d4e5f6".into(),
            release: "v39".into(),
            commit: "a".repeat(40),
            on_main: true,
            main_gen: Some(118),
            artifact: format!("blake3:{}", "b".repeat(64)),
            jobs: format!("sha256:{}", "c".repeat(64)),
            checks: format!("sha256:{}", "d".repeat(64)),
            checks_ok: true,
            check_fp: Some("e".repeat(64)),
            tests: Some(format!("sha256:{}", "f".repeat(64))),
            bases: vec![
                LineBase {
                    env: "live".into(),
                    base: Some("1".repeat(40)),
                    ancestor: Some(true),
                    diff: Some("2".repeat(64)),
                    notes: Some("3".repeat(64)),
                    subjects: Some("4".repeat(64)),
                    tests_base: None,
                    base_build: Some(77),
                },
                LineBase { env: "test".into(), base: None, ancestor: None, diff: None, notes: None, subjects: None, tests_base: None, base_build: None },
            ],
        }
    }

    #[test]
    fn a_build_line_round_trips_and_only_its_canonical_form_parses() {
        let l = a_line();
        let t = l.to_text();
        assert_eq!(BuildLine::parse(&t).unwrap(), l);
        assert!(t.contains("\nbase=test:none:none:none:none:none:none:none\n"), "{t}");
        // Any changed byte that still parses must re-serialise to the same text; these don't.
        for (from, to) in [
            ("on_main=yes", "on_main=Yes"),
            ("main_gen=118", "main_gen=0118"),
            ("envs=2", "envs=02"),
            ("envs=2", "envs=3"),
            ("envs=2", "envs=1"),
            ("tag=412-", "tag=413-"),
            ("key=0123456789abcdef", "key=0123456789ABCDEF"),
            ("check_fp=eee", "check_fp=sha256:eee"),
            ("base=test", "base=Test"),
            (":none:77\n", ":none:077\n"),
            (":none:77\n", ":none:0\n"),
            ("base=test:none:none:none:none:none:none:none", "base=test:none:none:none:none:none:none:5"),
            ("tests=sha256:", "tests=blake3:"),
        ] {
            let bad = t.replacen(from, to, 1);
            assert_ne!(bad, t, "{from}");
            assert!(BuildLine::parse(&bad).is_err(), "{from} -> {to} parsed");
        }
        // Envs out of order, or twice.
        let swapped = t.replace("base=live", "base=zz");
        assert!(BuildLine::parse(&swapped).unwrap_err().0.contains("env order"));
        // main_gen only on main.
        let mut off = a_line();
        off.on_main = false;
        assert!(BuildLine::parse(&off.to_text()).is_err());
        off.main_gen = None;
        assert!(BuildLine::parse(&off.to_text()).is_ok());
        off.on_main = true;
        assert!(BuildLine::parse(&off.to_text()).unwrap_err().0.contains("exactly when"));
        // An extra line, a missing newline, a carriage return.
        assert!(BuildLine::parse(&format!("{t}x=1\n")).is_err());
        assert!(BuildLine::parse(t.trim_end()).is_err());
        assert!(BuildLine::parse(&t.replace('\n', "\r\n")).is_err());
        // At most 32 envs.
        let mut many = a_line();
        many.bases = (0..33)
            .map(|i| LineBase { env: format!("e{i:02}"), base: None, ancestor: None, diff: None, notes: None, subjects: None, tests_base: None, base_build: None })
            .collect();
        assert!(BuildLine::parse(&many.to_text()).is_err());
        many.bases.pop();
        assert!(BuildLine::parse(&many.to_text()).is_ok());
    }
}
