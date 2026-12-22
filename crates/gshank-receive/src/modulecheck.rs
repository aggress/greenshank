//! A module env's preflight (docs/module-envs.md, "A deploy, step by step", step 2): copy the
//! release's module file once into root's own folder, stage a copy of the live modules folder
//! with it swapped in, run the live program's `doctor` on it in the hook sandbox, and judge the
//! answer. Everything here is pure or works only inside folders it is handed; the root helper
//! makes the folders, holds the host lock and runs the command.
//!
//! Every function re-checks what it builds from (`service`, paths, `check_net`) even though
//! `envs.toml` was checked when loaded: root acts on these values.

use std::ffi::CString;
use std::fs::Permissions;
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::Refused;
use crate::settings::ModuleSettings;

/// The largest module file, staged file or doctor output read.
pub const MAX_BYTES: u64 = 1 << 20;
/// The most `*.toml` files the staged folder may hold, the new module included.
pub const MAX_FILES: usize = 64;
/// The longest line of doctor's or stderr's text shown in a refusal.
pub const MAX_SHOWN: usize = 300;
/// Why keys from the module env's `env_only` refuse, and what to do. It names the keys,
/// never their values.
pub fn env_only_refusal(keys: &[String], where_: &str, config: &Path) -> String {
    format!("{where_} sets {}, which doctor can't see; move it to {}", keys.join(", "), config.display())
}

/// A service or env name: 1–64 of `a-z 0-9 - _`, starting with a letter or digit.
fn plain_name(n: &str) -> bool {
    (1..=64).contains(&n.len())
        && n.bytes().next().is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && n.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// A staged module file name: `[A-Za-z0-9._-]`, not starting with `.`.
fn plain_toml_name(n: &[u8]) -> bool {
    !n.is_empty() && !n.first().is_some_and(|b| *b == b'.') && n.iter().all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'.' | b'_' | b'-'))
}

/// An absolute, plain path: no empty, `.` or `..` components, of `[A-Za-z0-9/._-]` only.
fn plain_abs(p: &Path) -> bool {
    let s = p.to_str().unwrap_or_default();
    if !s.starts_with('/') {
        return false;
    }
    s.chars().all(|c| c.is_ascii_alphanumeric() || "./_-".contains(c)) && !s[1..].split('/').any(|c| c.is_empty() || c == "." || c == "..")
}

/// Open `name` in the open folder `dir`; a link is never followed.
fn openat(dir: i32, name: &CString, flags: libc::c_int) -> Result<std::fs::File, Refused> {
    // SAFETY: name is NUL-terminated and dir is an open folder; the result is checked.
    let fd = unsafe { libc::openat(dir, name.as_ptr(), flags | libc::O_CLOEXEC | libc::O_NOFOLLOW) };
    if fd < 0 {
        return Err(Refused(format!("open {}: {}", name.to_string_lossy(), std::io::Error::last_os_error())));
    }
    // SAFETY: fd is a fresh descriptor we own.
    Ok(std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) }))
}

/// `fstat` on the open descriptor: the checks are made on what was opened, never the path.
fn stat_of<T: AsRawFd>(fd: &T) -> Result<libc::stat, Refused> {
    // SAFETY: an all-zero stat is a valid value to be overwritten; fd is open.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
        return Err(Refused(format!("fstat: {}", std::io::Error::last_os_error())));
    }
    Ok(st)
}

/// Create `p` exclusively without following links, write `bytes`, set mode 0644 on the open
/// descriptor (the umask would otherwise change it) and sync. An existing entry refuses.
fn write_new(p: &Path, bytes: &[u8]) -> Result<(), Refused> {
    use std::io::Write;
    let mut f =
        std::fs::OpenOptions::new().write(true).create_new(true).mode(0o644).custom_flags(libc::O_NOFOLLOW).open(p).map_err(|e| Refused(format!("create {}: {e}", p.display())))?;
    let r = f.write_all(bytes).and_then(|()| f.set_permissions(Permissions::from_mode(0o644))).and_then(|()| f.sync_all());
    if let Err(e) = r {
        // We made it, so it is ours to remove: nothing half-written is left behind.
        drop(f);
        let _ = std::fs::remove_file(p);
        return Err(Refused(format!("write {}: {e}", p.display())));
    }
    Ok(())
}

/// Copy `<release_dir>/<m.release_dir>/<service>.toml` to `dest` (a file that must not exist
/// yet) and return its bytes. Refused unless: `service` and `m.release_dir` are each 1–64 of
/// `a-z 0-9 - _` starting with a letter or digit; `<m.release_dir>/` and the file are each opened without following links (`openat` from
/// `release_dir`, `O_NOFOLLOW`, the file also `O_NONBLOCK` so a fifo never blocks); the open
/// file (`fstat` on the descriptor, never the path) is a regular file with one link
/// (`st_nlink == 1`); reading stops at [`MAX_BYTES`] + 1 and more is refused; the bytes are
/// UTF-8. `dest` is created exclusively without following links, then set to mode 0644 on the
/// open descriptor (whatever the umask). Nothing is written when refused.
pub fn copy_once(release_dir: &Path, m: &ModuleSettings, dest: &Path) -> Result<Vec<u8>, Refused> {
    if !plain_name(&m.service) {
        return Err(Refused(format!("service {:?} is not a plain name (1-64 of a-z 0-9 - _, starting with a letter or digit)", m.service)));
    }
    if !plain_name(&m.release_dir) {
        return Err(Refused(format!("release_dir {:?} is not a plain name (1-64 of a-z 0-9 - _, starting with a letter or digit)", m.release_dir)));
    }
    // The release folder itself is gshank-recv's to name: never a link, never a fifo.
    let rel = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(release_dir)
        .map_err(|e| Refused(format!("{}: {e}", release_dir.display())))?;
    if !rel.metadata().map_err(|e| Refused(format!("{}: {e}", release_dir.display())))?.is_dir() {
        return Err(Refused(format!("{} is not a folder", release_dir.display())));
    }
    let sub = openat(rel.as_raw_fd(), &CString::new(m.release_dir.as_str()).expect("plain name"), libc::O_RDONLY | libc::O_DIRECTORY)
        .map_err(|e| Refused(format!("{}: {}", release_dir.join(&m.release_dir).display(), e.0)))?;
    let name = CString::new(format!("{}.toml", m.service)).expect("plain name");
    let f = openat(sub.as_raw_fd(), &name, libc::O_RDONLY | libc::O_NONBLOCK)
        .map_err(|e| Refused(format!("{}: {}", release_dir.join(&m.release_dir).join(format!("{}.toml", m.service)).display(), e.0)))?;
    let st = stat_of(&f)?;
    if st.st_mode & libc::S_IFMT != libc::S_IFREG {
        return Err(Refused(format!("{} is there but isn't a plain file", name.to_string_lossy())));
    }
    if st.st_nlink != 1 {
        return Err(Refused(format!("{} has {} hard links; refusing to copy it", name.to_string_lossy(), st.st_nlink)));
    }
    let mut bytes = vec![];
    f.take(MAX_BYTES + 1).read_to_end(&mut bytes).map_err(|e| Refused(format!("read {}: {e}", name.to_string_lossy())))?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(Refused(format!("{} is bigger than {MAX_BYTES} bytes", name.to_string_lossy())));
    }
    if String::from_utf8(bytes.clone()).is_err() {
        return Err(Refused(format!("{} is not UTF-8 text", name.to_string_lossy())));
    }
    write_new(dest, &bytes)?;
    Ok(bytes)
}

/// Fill `staged` (an empty folder root just made) from `live_dir`, and return the names it
/// skipped. Each entry of `live_dir`, looked at without following links:
/// - its name doesn't end in `.toml` (compared as bytes; names need not be UTF-8): skipped;
/// - it ends in `.toml` but isn't a plain name (`[A-Za-z0-9._-]`, not starting with `.`), or
///   isn't a regular file (a link, a folder, a fifo): **refused**, because the program would load
///   it and the check wouldn't see it;
/// - `<service>.toml`: not copied; written instead from `module`;
/// - any other regular file: refused unless world-readable and at most [`MAX_BYTES`]; copied by
///   descriptor (opened `O_NOFOLLOW|O_NONBLOCK`, checked with `fstat`), never by path.
///
/// Every file in `staged` is created exclusively without following links (an existing entry
/// refuses) and set to 0644 on its descriptor. More than [`MAX_FILES`] files, the module
/// included, refuses. `service` is re-checked as in [`copy_once`].
pub fn stage(live_dir: &Path, m: &ModuleSettings, module: &[u8], staged: &Path) -> Result<Vec<String>, Refused> {
    if !plain_name(&m.service) {
        return Err(Refused(format!("service {:?} is not a plain name (1-64 of a-z 0-9 - _, starting with a letter or digit)", m.service)));
    }
    // The folder opened once, never through a link; its entries listed and opened through
    // that descriptor, so a rename of the path mid-way changes nothing.
    let dir = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(live_dir)
        .map_err(|e| Refused(format!("{}: {e}", live_dir.display())))?;
    let entries = std::fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd())).map_err(|e| Refused(format!("{}: {e}", live_dir.display())))?;
    let module_name = format!("{}.toml", m.service);
    let mut skipped = vec![];
    let mut files: Vec<(String, Vec<u8>)> = vec![];
    for e in entries {
        let e = e.map_err(|e| Refused(format!("{}: {e}", live_dir.display())))?;
        let name = e.file_name();
        if !name.as_bytes().ends_with(b".toml") {
            skipped.push(name.to_string_lossy().into_owned());
            continue;
        }
        if !plain_toml_name(name.as_bytes()) {
            return Err(Refused(format!("{} is not a plain module file name", name.to_string_lossy())));
        }
        let name_s = name.to_str().expect("checked above").to_string();
        if name_s == module_name {
            continue; // written from `module` below
        }
        let ft = e.file_type().map_err(|e| Refused(format!("{}: {e}", name_s)))?;
        if !ft.is_file() {
            return Err(Refused(format!("{name_s} is not a plain file (a link or a folder?); the program would load it but the check wouldn't see it")));
        }
        if files.len() + 1 >= MAX_FILES {
            return Err(Refused(format!("more than {MAX_FILES} module files, the new one included")));
        }
        let cname = CString::new(name.as_bytes()).map_err(|_| Refused(format!("{name_s}: a NUL in its name")))?;
        let f = openat(dir.as_raw_fd(), &cname, libc::O_RDONLY | libc::O_NONBLOCK).map_err(|e| Refused(format!("open {name_s}: {}", e.0)))?;
        // Every check on what was opened, not on the path: the path can change in between.
        let st = stat_of(&f)?;
        if st.st_mode & libc::S_IFMT != libc::S_IFREG {
            return Err(Refused(format!("{name_s} is not a plain file (a link?)")));
        }
        if st.st_mode & 0o004 == 0 {
            return Err(Refused(format!("{name_s} is not world-readable")));
        }
        let mut b = vec![];
        f.take(MAX_BYTES + 1).read_to_end(&mut b).map_err(|e| Refused(format!("read {name_s}: {e}")))?;
        if b.len() as u64 > MAX_BYTES {
            return Err(Refused(format!("{name_s} is bigger than {MAX_BYTES} bytes")));
        }
        files.push((name_s, b));
    }
    if files.len() + 1 > MAX_FILES {
        return Err(Refused(format!("{} module files ({} copied plus the new one) is more than {MAX_FILES}", files.len() + 1, files.len())));
    }
    for (name, bytes) in files {
        write_new(&staged.join(name), &bytes)?;
    }
    write_new(&staged.join(module_name), module)?;
    Ok(skipped)
}

/// The exact `systemd-run` command for one doctor run: `/usr/bin/systemd-run --wait --pipe
/// --collect --quiet --service-type=exec`, `--unit=gshank-modcheck-<env>`,
/// `--property=DynamicUser=yes` and **no** `User=`/`--uid=`, `--working-directory=/`,
/// `--property=RuntimeMaxSec=120`, every [`crate::hookcmd::sandbox_properties`] as
/// `--property=`, `IPAddressDeny=any`, `IPAddressAllow=localhost` and one
/// `IPAddressAllow=<addr>` per `check_net` entry, `InaccessiblePaths=-/run/<unit's stem>`,
/// `TemporaryFileSystem=/services:ro`, no `--setenv`, then `--` and
/// `<program> -c <config> doctor --modules-dir <folder> [--only-module <service>] --json`
/// (`--only-module` only when `only`). Refused unless `env` is 1–64 of `a-z 0-9 - _`,
/// `service` passes [`copy_once`]'s rule, every `check_net` entry parses as an IPv4 address
/// (nothing else: systemd reads a space-separated list there), `unit` is a plain
/// `<stem>.service`, and `folder`, `program` and `config` are absolute, with no `.`/`..` or empty components, of `[A-Za-z0-9/._-]` only.
pub fn check_argv(env: &str, m: &ModuleSettings, folder: &Path, only: bool) -> Result<Vec<String>, Refused> {
    check_argv_with(env, m, &LiveProgram { bin: m.program.clone(), bind: None }, folder, only)
}

/// The program binary a check runs, and the folder it must see under the hidden `/services`
/// when the program itself deploys through Greenshank (`program_env`): its env's `releases`
/// folder, whose parent is root's (see [`crate::moduleenv::live_release`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveProgram {
    pub bin: PathBuf,
    pub bind: Option<PathBuf>,
}

/// [`check_argv`], running `live.bin` and, if `live.bind` is set, with
/// `BindReadOnlyPaths=<bind>` after `TemporaryFileSystem=/services:ro`. Both paths follow the
/// same plain-path rule as `program`.
pub fn check_argv_with(env: &str, m: &ModuleSettings, live: &LiveProgram, folder: &Path, only: bool) -> Result<Vec<String>, Refused> {
    if !plain_abs(&live.bin) || live.bind.as_deref().is_some_and(|b| !plain_abs(b)) {
        return Err(Refused(format!("{}: the live program must be an absolute path of [A-Za-z0-9/._-] with no empty, . or .. component", live.bin.display())));
    }
    if !plain_name(env) {
        return Err(Refused(format!("env {env:?} is not a plain name (1-64 of a-z 0-9 - _, starting with a letter or digit)")));
    }
    if !plain_name(&m.service) {
        return Err(Refused(format!("service {:?} is not a plain name (1-64 of a-z 0-9 - _, starting with a letter or digit)", m.service)));
    }
    for a in &m.check_net {
        if a.parse::<std::net::Ipv4Addr>().is_err() {
            return Err(Refused(format!("check_net entry {a:?} is not an IPv4 address")));
        }
    }
    if !crate::settings::plain_service_unit(&m.unit) {
        return Err(Refused(format!("unit {:?} is not a plain <name>.service", m.unit)));
    }
    if !plain_abs(folder) || !plain_abs(&m.program) || !plain_abs(&m.config) {
        return Err(Refused(format!(
            "{} / {} / {}: each must be an absolute path of [A-Za-z0-9/._-] with no empty, . or .. component",
            folder.display(),
            m.program.display(),
            m.config.display()
        )));
    }
    let mut a: Vec<String> = ["/usr/bin/systemd-run", "--wait", "--pipe", "--collect", "--quiet", "--service-type=exec"].map(String::from).to_vec();
    a.push(format!("--unit=gshank-modcheck-{env}"));
    a.push("--property=DynamicUser=yes".into());
    a.push("--working-directory=/".into());
    a.push("--property=RuntimeMaxSec=120".into());
    a.extend(crate::hookcmd::sandbox_properties().into_iter().map(|p| format!("--property={p}")));
    a.push("--property=IPAddressDeny=any".into());
    a.push("--property=IPAddressAllow=localhost".into());
    for addr in &m.check_net {
        a.push(format!("--property=IPAddressAllow={addr}"));
    }
    a.push(format!("--property=InaccessiblePaths=-/run/{}", m.stem()));
    a.push("--property=TemporaryFileSystem=/services:ro".into());
    if let Some(b) = &live.bind {
        a.push(format!("--property=BindReadOnlyPaths={}", b.display()));
    }
    a.extend([
        "--".to_string(),
        live.bin.display().to_string(),
        "-c".to_string(),
        m.config.display().to_string(),
        "doctor".to_string(),
        "--modules-dir".to_string(),
        folder.display().to_string(),
    ]);
    if only {
        a.extend(["--only-module".to_string(), m.service.clone()]);
    }
    a.push("--json".into());
    Ok(a)
}

/// What one doctor run said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    /// `(key, text)` of every `lines` entry whose `level` is `"FAIL"`, in order (cleaned as
    /// [`clean`]).
    pub fails: Vec<(String, String)>,
    /// `(key, text)` of every `"ignored"` entry: other modules' FAILs, which `--only-module`
    /// doesn't count. Compared with a whole-folder run of the live folder by [`new_fails`].
    pub others: Vec<(String, String)>,
}

/// Parse doctor's `--json` stdout: exactly one JSON object (surrounding whitespace allowed),
/// at most [`MAX_BYTES`], with a boolean `ok` and an array `lines`; each entry an object with
/// string `level` (one of `ok`, `warn`, `FAIL`, `ignored`), string `key` and string `text`
/// (other fields, such as `module`, are allowed and ignored, even twice). A duplicate `ok`,
/// `lines`, `level`, `key` or `text` refuses. Returns `ok` and the FAILs.
pub fn parse_report(stdout: &[u8]) -> Result<(bool, Verdict), Refused> {
    // Typed, so serde refuses a duplicate `ok`, `lines`, `level`, `key` or `text` itself
    // (and other fields, such as `module`, are allowed).
    #[derive(serde::Deserialize)]
    struct Report {
        ok: bool,
        lines: Vec<Line>,
    }
    #[derive(serde::Deserialize)]
    struct Line {
        level: String,
        key: String,
        text: String,
    }
    if stdout.len() as u64 > MAX_BYTES {
        return Err(Refused(format!("doctor's output is bigger than {MAX_BYTES} bytes")));
    }
    let text = std::str::from_utf8(stdout).map_err(|e| Refused(format!("doctor's output is not UTF-8: {e}")))?;
    let r: Report = serde_json::from_str(text.trim()).map_err(|e| Refused(format!("doctor's output is not one report object: {}", clean(&e.to_string()))))?;
    let (mut fails, mut others) = (vec![], vec![]);
    for l in r.lines {
        if !matches!(l.level.as_str(), "ok" | "warn" | "FAIL" | "ignored") {
            return Err(Refused(format!("a line in doctor's output has level {:?}, not ok, warn, FAIL or ignored", clean(&l.level))));
        }
        match l.level.as_str() {
            "FAIL" => fails.push((clean(&l.key), clean(&l.text))),
            "ignored" => others.push((clean(&l.key), clean(&l.text))),
            _ => {}
        }
    }
    Ok((r.ok, Verdict { fails, others }))
}

/// Judge one `--only-module` run. Ok only if `status` is 0 and [`parse_report`] gives
/// `ok == true` with no FAIL. Otherwise refused, saying which: a non-zero exit (with the last
/// line of `stderr` that starts `Error:`, if any: a load error), output that doesn't parse
/// (and why), `ok: false`, or FAILs (up to 20 shown as `key: text`). All shown text through
/// [`clean`].
pub fn judge(status: i32, stdout: &[u8], stderr: &[u8]) -> Result<(), Refused> {
    let report = parse_report(stdout);
    if status != 0 {
        // When the output still parses and says something wrong, say that; the exit is the
        // refusal only when the output gives no better reason.
        match report {
            Ok((ok, v)) if !(ok && v.fails.is_empty()) => return Err(bad_report(ok, &v)),
            _ => {}
        }
        // A load error: anyhow's `Error: …` and the cause lines after it (the reason is
        // usually there). Else the last thing it said; else a guess (killed at the limit).
        let err = String::from_utf8_lossy(stderr);
        let lines: Vec<&str> = err.lines().collect();
        let why = match lines.iter().rposition(|l| l.starts_with("Error:")) {
            Some(i) => lines[i..].iter().map(|l| clean(l.trim())).filter(|l| !l.is_empty()).collect::<Vec<_>>().join(" / "),
            None => lines.iter().rev().map(|l| clean(l.trim())).find(|l| !l.is_empty()).unwrap_or_default(),
        };
        let why: String = why.chars().take(MAX_SHOWN).collect();
        return Err(Refused(match (why.is_empty(), report.is_err()) {
            (false, _) => format!("doctor exited {status}: {why}"),
            (true, true) => format!("doctor exited {status} with no report (killed, or over the 120 s limit?)"),
            (true, false) => format!("doctor exited {status}"),
        }));
    }
    let (ok, v) = report.map_err(|e| Refused(format!("doctor's output doesn't parse: {}", e.0)))?;
    if ok && v.fails.is_empty() {
        return Ok(());
    }
    Err(bad_report(ok, &v))
}

/// The refusal for a parsed report that isn't ok with no FAIL.
fn bad_report(ok: bool, v: &Verdict) -> Refused {
    if !ok && v.fails.is_empty() {
        return Refused("doctor said ok: false".into());
    }
    let shown = v.fails.iter().take(20).map(|(k, t)| format!("{k}: {t}")).collect::<Vec<_>>().join("; ");
    Refused(format!("doctor reported {} FAIL{}: {}", v.fails.len(), if v.fails.len() == 1 { "" } else { "s" }, shown))
}

/// The other modules' FAILs that the new module causes: `staged` is the `--only-module` run
/// on the staged folder (its [`Verdict::others`] are other modules' FAILs) and `live` a
/// whole-folder run (`only = false`) on the live folder (its [`Verdict::fails`]). Compared as
/// a multiset of `(key, text)` (the program reuses keys such as `other`), with each run of ASCII
/// digits counted as equal (texts carry ages and timings that change between runs): each
/// live FAIL cancels one matching staged one. Returned as `key: text`, as staged said it.
pub fn new_fails(live: &Verdict, staged: &Verdict) -> Vec<String> {
    fn shape(s: &str) -> String {
        let mut out = String::new();
        for c in s.chars() {
            if c.is_ascii_digit() {
                if !out.ends_with('#') {
                    out.push('#');
                }
            } else {
                out.push(c);
            }
        }
        out
    }
    let mut live: Vec<(String, String)> = live.fails.iter().map(|(k, t)| (shape(k), shape(t))).collect();
    let mut out = vec![];
    for (k, t) in &staged.others {
        let f = (shape(k), shape(t));
        if let Some(pos) = live.iter().position(|l| *l == f) {
            live.remove(pos);
        } else {
            out.push(format!("{k}: {t}"));
        }
    }
    out
}

/// A Unicode format character (category Cf): the ranges with no crate to look them up.
fn is_format_char(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}' | '\u{0600}'..='\u{0605}' | '\u{061C}' | '\u{06DD}' | '\u{070F}' | '\u{180E}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{206F}' | '\u{FEFF}' | '\u{FFF9}'..='\u{FFFB}'
            | '\u{2028}' | '\u{2029}' | '\u{110BD}' | '\u{110CD}' | '\u{13430}'..='\u{1343F}' | '\u{1BCA0}'..='\u{1BCA3}' | '\u{1D173}'..='\u{1D17A}' | '\u{E0001}' | '\u{E0020}'..='\u{E007F}'
    )
}

/// Text from doctor, stderr or a file name, made safe to show: control characters and
/// Unicode format characters (category Cf, such as U+202E) removed, at most [`MAX_SHOWN`]
/// characters.
pub fn clean(s: &str) -> String {
    s.chars().filter(|c| !c.is_control() && !is_format_char(*c)).take(MAX_SHOWN).collect()
}

/// `modules_dir` as the program's config (`config_text`) sets it: the top-level key, a string.
/// `None` when unset (the program then loads no modules at all, so the caller refuses that too). Refused
/// if the text isn't TOML or the key isn't a string.
pub fn configured_modules_dir(config_text: &str) -> Result<Option<PathBuf>, Refused> {
    let v: toml::Table = toml::from_str(config_text).map_err(|e| Refused(format!("the program's config is not TOML: {e}")))?;
    match v.get("modules_dir") {
        None => Ok(None),
        Some(x) => x.as_str().map(PathBuf::from).map(Some).ok_or_else(|| Refused("the program's config's modules_dir is not a string".into())),
    }
}

/// The names in `keys` (a module env's `env_only`) that an `EnvironmentFile`'s text sets: per line, after
/// leading whitespace and an optional `export `, the name is everything before the first `=`
/// with surrounding whitespace removed. Comment (`#`) and blank lines are ignored. Only names
/// are returned; nothing after the `=` is looked at.
pub fn env_only_keys_set(env_file_text: &str, keys: &[String]) -> Vec<String> {
    let mut out = vec![];
    // systemd ends a line at a CR as well as a LF.
    for line in env_file_text.split(['\n', '\r']) {
        let t = line.trim_start();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let t = match t.strip_prefix("export") {
            Some(rest) if rest.starts_with(char::is_whitespace) => rest.trim_start(),
            _ => t,
        };
        let Some((name, _)) = t.split_once('=') else {
            continue;
        };
        let name = name.trim();
        if keys.iter().any(|k| k == name) {
            out.push(name.to_string());
        }
    }
    out
}

/// The names in `keys` a unit passes from systemd's own environment
/// (`PassEnvironment=`, plain names), which doctor's unit doesn't get.
pub fn unit_pass_keys_set(show: &str, keys: &[String]) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    for name in show.lines().filter_map(|l| l.strip_prefix("PassEnvironment=")).flat_map(|v| v.split(' ')) {
        if keys.iter().any(|k| k == name) && !out.iter().any(|o| o == name) {
            out.push(name.to_string());
        }
    }
    out
}

/// The names in `keys` that a unit's `Environment=` sets, from `systemctl show`'s
/// `Environment=` lines: words split at spaces, a word in double quotes kept whole (with `\`
/// escapes), each name the part before its first `=`. Only names are returned.
pub fn unit_env_keys_set(show: &str, keys: &[String]) -> Vec<String> {
    let mut out = vec![];
    for v in show.lines().filter_map(|l| l.strip_prefix("Environment=")) {
        let mut words = vec![];
        let mut w = String::new();
        let (mut quoted, mut escaped, mut started) = (false, false, false);
        for c in v.chars() {
            match c {
                _ if escaped => {
                    w.push(c);
                    escaped = false;
                }
                '\\' if quoted => escaped = true,
                '"' => {
                    quoted = !quoted;
                    started = true;
                }
                ' ' if !quoted => {
                    if started || !w.is_empty() {
                        words.push(std::mem::take(&mut w));
                    }
                    started = false;
                }
                _ => w.push(c),
            }
        }
        if started || !w.is_empty() {
            words.push(w);
        }
        for word in words {
            if let Some((name, _)) = word.split_once('=')
                && keys.iter().any(|k| k == name)
                && !out.iter().any(|o| o == name)
            {
                out.push(name.to_string());
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::ModuleSettings;

    /// The example program's env-only keys.
    fn keys() -> Vec<String> {
        ["MON_METRICS_URL", "MON_BIND", "MON_DATA_DIR", "MON_PUBLIC_URL", "MON_METRICS_AUTH_FILE"].map(String::from).to_vec()
    }

    #[test]
    fn unit_environment_names_are_read_quoted_or_not_and_values_never() {
        let k = keys();
        let show = "Id=mon.service\nEnvironment=A=1 \"MON_BIND=two words\" MON_METRICS_AUTH_FILE=/run/credentials/mon.service/metrics X=MON_DATA_DIR=y\n";
        assert_eq!(unit_env_keys_set(show, &k), ["MON_BIND", "MON_METRICS_AUTH_FILE"], "a value naming a key is a value");
        assert!(unit_env_keys_set("Environment=\n", &k).is_empty());
        assert!(unit_env_keys_set("Environment=\"A=x \\\" MON_BIND=y\"\n", &k).is_empty(), "an escaped quote stays inside the word");
        assert_eq!(unit_env_keys_set("Environment=MON_PUBLIC_URL=\nEnvironment=MON_PUBLIC_URL=x\n", &k), ["MON_PUBLIC_URL"], "each name once");
        // systemd 259's own output: a backslash just before the closing quote.
        assert_eq!(unit_env_keys_set("Environment=\"F=x\\\\\" MON_BIND=1\n", &k), ["MON_BIND"]);
        assert_eq!(unit_pass_keys_set("PassEnvironment=LANG MON_BIND\nEnvironment=MON_DATA_DIR=x\n", &k), ["MON_BIND"]);
        // Only the env's own keys count: with none listed, nothing is refused.
        assert!(unit_env_keys_set("Environment=MON_BIND=1\n", &[]).is_empty());
        assert!(env_only_keys_set("MON_BIND=1\n", &[]).is_empty());
        assert_eq!(env_only_keys_set("export MON_BIND=1\nOTHER=2\n", &k), ["MON_BIND"]);
    }

    #[test]
    fn the_env_only_refusal_is_one_message_for_every_key() {
        let c = Path::new("/etc/mon/mon.toml");
        let e = env_only_refusal(&["MON_BIND".into()], "/etc/mon/env", c);
        assert_eq!(e, "/etc/mon/env sets MON_BIND, which doctor can't see; move it to /etc/mon/mon.toml");
        let e = env_only_refusal(&["MON_BIND".into(), "MON_METRICS_AUTH_FILE".into()], "x", c);
        assert_eq!(e, "x sets MON_BIND, MON_METRICS_AUTH_FILE, which doctor can't see; move it to /etc/mon/mon.toml");
    }

    #[test]
    fn systemd_environment_lines_give_exactly_their_key_names() {
        let k = keys();
        let cases: &[(&str, &[&str])] = &[
            // Empty and plain values, and values that name nothing.
            ("Environment=A=1 \"B=two words\" C=x=y D=\n", &[]),
            // A URL with ? and & stays inside the quoted word.
            ("Environment=\"E=q\\\"uo\" \"MON_PUBLIC_URL=http://x/?a=1&b\"\n", &["MON_PUBLIC_URL"]),
            // The backslash-n is two characters, as systemd prints it; the = inside the
            // quoted word does not name MON_BIND.
            ("Environment=\"J=line1\\nMON_BIND=fake\" MON_DATA_DIR=/d\n", &["MON_DATA_DIR"]),
            ("Environment=\"G=\\$HOME\" MON_METRICS_URL=http://m\n", &["MON_METRICS_URL"]),
            ("Environment=H=caf\u{e9} MON_BIND=1\n", &["MON_BIND"]),
            // An EnvironmentFiles= line never counts, on its own or beside a real one.
            ("EnvironmentFiles=/run/mon/env\n", &[]),
            ("EnvironmentFiles=/run/mon/env\nEnvironment=MON_BIND=1\n", &["MON_BIND"]),
        ];
        for (line, want) in cases {
            assert_eq!(unit_env_keys_set(line, &k), *want, "line: {line}");
        }
        assert!(unit_pass_keys_set("PassEnvironment=LANG TERM\n", &k).is_empty());
        assert_eq!(unit_pass_keys_set("PassEnvironment=MON_METRICS_AUTH_FILE\n", &k), ["MON_METRICS_AUTH_FILE"]);
    }

    #[test]
    fn the_env_only_refusal_names_the_keys_not_their_values() {
        let c = Path::new("/etc/mon/mon.toml");
        let where_ = "mon.service's Environment=";
        let keys = unit_env_keys_set("Environment=MON_BIND=secret-123 MON_METRICS_AUTH_FILE=secret-123\n", &keys());
        assert_eq!(keys, ["MON_BIND", "MON_METRICS_AUTH_FILE"]);
        let e = env_only_refusal(&keys, where_, c);
        assert!(e.contains("MON_BIND") && e.contains("MON_METRICS_AUTH_FILE") && e.contains("move it to /etc/mon/mon.toml") && !e.contains("secret-123"), "{e}");
    }

    fn m() -> ModuleSettings {
        ModuleSettings {
            service: "auth".into(),
            modules_dir: PathBuf::from("/etc/mon/modules.d"),
            program: PathBuf::from("/usr/local/bin/mon"),
            program_env: None,
            unit: "mon.service".into(),
            release_dir: "mon".into(),
            config: PathBuf::from("/etc/mon/mon.toml"),
            check_net: vec![],
            health: "http://127.0.0.1:8787/healthz".into(),
            pass_metric: "mon_last_pass_timestamp_seconds".into(),
            env_only: vec![],
        }
    }

    fn doc(v: serde_json::Value) -> Vec<u8> {
        serde_json::to_vec(&v).unwrap()
    }

    #[test]
    fn plain_names_are_one_to_sixty_four_styled_letters_digits_and_marks() {
        for ok in ["a", "1", "mon1", "a-b_c9", &"a".repeat(64)] {
            assert!(plain_name(ok), "{ok:?}");
        }
        for bad in ["", &"a".repeat(65), "_x", "-x", "a b", "A", "a/b", "a:b", "x\n"] {
            assert!(!plain_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn plain_paths_must_be_absolute_and_ordinary() {
        for ok in [Path::new("/etc/mon/mon.toml"), Path::new("/a/b-.c_d")] {
            assert!(plain_abs(ok), "{ok:?}");
        }
        for bad in [Path::new("etc/x"), Path::new("/"), Path::new("/a//b"), Path::new("/a/./b"), Path::new("/a/../b"), Path::new("/a b"), Path::new("/a:b")] {
            assert!(!plain_abs(bad), "{bad:?}");
        }
    }

    #[test]
    fn module_file_names_are_ordinary_bytes() {
        for ok in [b"shop.toml".as_slice(), b"auth-2.x_y.toml".as_slice(), b"-x.toml".as_slice()] {
            assert!(plain_toml_name(ok), "{ok:?}");
        }
        for bad in [b"".as_slice(), b".hidden.toml".as_slice(), b"a b.toml".as_slice(), b"a\nb.toml".as_slice(), b"a:b.toml".as_slice()] {
            assert!(!plain_toml_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn a_name_over_sixty_four_is_refused_everywhere_it_is_checked() {
        let long = "a".repeat(65);
        assert!(check_argv(&long, &m(), Path::new("/run/x"), true).is_err(), "env over 64");
        let mut b = m();
        b.service = long;
        assert!(check_argv("mon1", &b, Path::new("/run/x"), true).is_err(), "service over 64");
        // And 64 passes.
        assert!(check_argv(&"a".repeat(64), &m(), Path::new("/run/x"), true).is_ok());
    }

    #[test]
    fn the_check_hides_the_units_own_run_folder_and_refuses_a_bad_unit() {
        let a = check_argv("mon1", &m(), Path::new("/run/x"), true).unwrap();
        assert!(a.contains(&"--property=InaccessiblePaths=-/run/mon".to_string()), "{a:?}");
        for bad in ["mon", "mon@x.service", "../x.service", ".service", "Mon.service", "a b.service"] {
            let mut b = m();
            b.unit = bad.into();
            assert!(check_argv("mon1", &b, Path::new("/run/x"), true).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_module_is_read_from_its_release_dir_only() {
        let t = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(t.path().join("rel/mon")).unwrap();
        std::fs::write(t.path().join("rel/mon/auth.toml"), "x = 1\n").unwrap();
        assert_eq!(copy_once(&t.path().join("rel"), &m(), &t.path().join("d1")).unwrap(), b"x = 1\n");
        let mut other = m();
        other.release_dir = "other".into();
        assert!(copy_once(&t.path().join("rel"), &other, &t.path().join("d2")).is_err(), "another folder");
        for bad in ["", "..", "a/b", "A"] {
            let mut b = m();
            b.release_dir = bad.into();
            assert!(copy_once(&t.path().join("rel"), &b, &t.path().join("d3")).unwrap_err().0.contains("release_dir"), "{bad}");
        }
        assert!(!t.path().join("d2").exists() && !t.path().join("d3").exists(), "nothing written");
    }

    #[test]
    fn the_release_folder_must_be_a_folder_and_nothing_is_written_when_it_is_not() {
        let t = tempfile::tempdir().unwrap();
        assert!(copy_once(&t.path().join("nope"), &m(), &t.path().join("d1")).is_err(), "missing");
        std::fs::write(t.path().join("file"), "x").unwrap();
        assert!(copy_once(&t.path().join("file"), &m(), &t.path().join("d2")).is_err(), "a file is not a folder");
        assert!(!t.path().join("d1").exists() && !t.path().join("d2").exists(), "nothing written");
    }

    #[test]
    fn a_fifo_where_a_module_should_be_is_refused_without_blocking() {
        let t = tempfile::tempdir().unwrap();
        let live = t.path().join("live");
        std::fs::create_dir(&live).unwrap();
        let fifo = live.join("pipe.toml");
        assert!(std::process::Command::new("mkfifo").arg(&fifo).status().unwrap().success());
        let staged = t.path().join("staged");
        std::fs::create_dir(&staged).unwrap();
        let started = std::time::Instant::now();
        let e = stage(&live, &m(), b"x", &staged).unwrap_err().0;
        assert!(e.contains("not a plain file"), "{e}");
        assert!(started.elapsed() < std::time::Duration::from_secs(2), "never blocks");
    }

    #[test]
    fn judge_counts_the_fail_lines_in_speech() {
        let one = doc(serde_json::json!({"ok": false, "lines": [{"level": "FAIL", "key": "k", "text": "t"}]}));
        let e = judge(0, &one, b"").unwrap_err().0;
        assert!(e.contains("1 FAIL: k: t") && !e.contains("FAILs"), "{e}");
        let two = doc(serde_json::json!({"ok": false, "lines": [{"level": "FAIL", "key": "k", "text": "t"}, {"level": "FAIL", "key": "k2", "text": "t2"}]}));
        let e = judge(0, &two, b"").unwrap_err().0;
        assert!(e.contains("2 FAILs: k: t; k2: t2"), "{e}");
    }

    #[test]
    fn a_report_that_is_not_utf8_is_refused() {
        let out = vec![0xffu8, 0xfe, b'{'];
        assert!(parse_report(&out).is_err(), "parse");
        assert!(judge(0, &out, b"").is_err(), "judge");
    }
}
