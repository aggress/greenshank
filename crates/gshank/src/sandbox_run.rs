//! The bwrap sandbox's runner-side pieces (`docs/check-sandbox.md`): the toolchain
//! rule, sandboxed-or-not, the crate cache before a fetch, checked bind descriptors and the
//! bwrap argv, and the run's own folders. This module only prepares; nothing here runs bwrap.

use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};

use crate::sandbox::{Mount, Plan, VENDOR};

/// Text from the repo (its `rust-toolchain.toml`, its `Cargo.lock`), made safe to print:
/// newlines become spaces, other control and invisible characters (terminal escapes) `?`.
/// Also for names read from the crate cache, which anything unsandboxed can write.
fn shown(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c == '\n' {
                ' '
            } else if gshank_core::text::is_invisible(c) {
                '?'
            } else {
                c
            }
        })
        .collect()
}

fn shown_path(p: &Path) -> String {
    shown(&p.display().to_string())
}

/// The repo's `rust-toolchain.toml` (its text, `None` when the commit has none) must name the
/// same toolchain as gshank's configured one, or the check fails, saying which (design,
/// "The toolchain"). The legacy one-line `rust-toolchain` file format is not accepted.
pub fn toolchain_matches(rust_toolchain_toml: Option<&str>, configured: &str) -> Result<(), String> {
    let Some(text) = rust_toolchain_toml else {
        return Ok(());
    };
    let doc: toml::Table =
        text.parse().map_err(|e: toml::de::Error| format!("rust-toolchain.toml is not valid TOML (configured toolchain is {configured}): {}", shown(&e.to_string())))?;
    let Some(table) = doc.get("toolchain") else {
        return Ok(());
    };
    let Some(channel_v) = table.get("channel") else {
        return Ok(());
    };
    let channel = channel_v.as_str().ok_or_else(|| format!("rust-toolchain.toml's [toolchain] channel is not a string (configured toolchain is {configured})"))?;
    let triple = configured.split_once('-').map(|(_, t)| t).unwrap_or_default();
    // Never split or rebuild the channel itself: a dated channel (nightly-2026-01-01) has
    // dashes of its own, so only the host triple is added, after it.
    if channel == configured || format!("{channel}-{triple}") == configured {
        Ok(())
    } else {
        Err(format!("rust-toolchain.toml's toolchain is {}, the configured toolchain is {configured}", shown(channel)))
    }
}

/// Whether a run's steps run in the bwrap sandbox, and why not (the reason is printed on
/// the run's first line and recorded in the run record, design, "`--no-sandbox`").
#[derive(Debug, Clone, PartialEq)]
pub enum Mode {
    Sandboxed,
    Unsandboxed(&'static str),
}

/// The sandboxed-or-not decision (design, "`--no-sandbox`" and "Projects not yet
/// supported"). When several reasons for running without a sandbox apply, the first in the
/// order `--no-sandbox`, inside a sandbox, `sandbox = false` wins. Every unsandboxed mode,
/// whatever its reason, is refused when `GSHANK_REQUIRE_SANDBOX` is exactly `1`.
/// `GSHANK_SANDBOXED` counts only when its value is exactly `1`.
pub fn mode(no_sandbox_flag: bool, env: &dyn Fn(&str) -> Option<String>, policy_sandbox: bool) -> Result<Mode, String> {
    let reason = if no_sandbox_flag {
        Some("--no-sandbox")
    } else if env("GSHANK_SANDBOXED").as_deref() == Some("1") {
        Some("inside a sandbox (GSHANK_SANDBOXED=1)")
    } else if !policy_sandbox {
        Some("sandbox = false in sandbox.toml")
    } else {
        None
    };
    let m = match reason {
        None => Mode::Sandboxed,
        Some(r) => Mode::Unsandboxed(r),
    };
    match &m {
        Mode::Unsandboxed(r) if env("GSHANK_REQUIRE_SANDBOX").as_deref() == Some("1") => Err(format!("refused: the run is unsandboxed ({r}) but GSHANK_REQUIRE_SANDBOX=1")),
        _ => Ok(m),
    }
}

/// [`mode`] while sandboxing is opt-in (design, "Wiring"): a run that would be sandboxed is
/// only when `asked` (`--sandbox`). "Not asked" comes after every other reason, and
/// `GSHANK_REQUIRE_SANDBOX=1` refuses it like any other.
pub fn mode_opt_in(asked: bool, no_sandbox_flag: bool, env: &dyn Fn(&str) -> Option<String>, policy_sandbox: bool) -> Result<Mode, String> {
    match mode(no_sandbox_flag, env, policy_sandbox)? {
        Mode::Sandboxed if !asked => {
            if env("GSHANK_REQUIRE_SANDBOX").as_deref() == Some("1") {
                Err("refused: the run is unsandboxed (not asked: --sandbox) but GSHANK_REQUIRE_SANDBOX=1".into())
            } else {
                Ok(Mode::Unsandboxed("not asked (--sandbox)"))
            }
        }
        m => Ok(m),
    }
}

/// The toolchain a sandboxed run uses, by its rustup name, from gshank's own config
/// (design, "Wiring"; the file's parser is `own_config`). Refused when missing, when the file
/// has unknown keys, or when the name could step out of `$RUSTUP_HOME/toolchains`.
pub fn configured_toolchain(text: Option<&str>, path: &Path) -> Result<String, String> {
    let Some(text) = text else {
        return Err(format!("a sandboxed check needs `toolchain = \"<name>\"` in {}, which doesn't exist", path.display()));
    };
    let tc = crate::own_config::parse(Some(text), path)?.toolchain.ok_or_else(|| format!("a sandboxed check needs `toolchain = \"<name>\"` in {}", path.display()))?;
    if tc.is_empty() || tc.starts_with('.') || !tc.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) {
        return Err(format!("{}: toolchain {} is not a toolchain name", path.display(), shown(&tc)));
    }
    Ok(tc)
}

/// The crates.io source name in a `Cargo.lock`.
const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";
/// A `.crate` over this size is deleted unread before it is opened.
const MAX_CRATE: u64 = 100 * 1024 * 1024;

/// gshank's crate cache (`RunPaths::crates`, the fetch's `CARGO_HOME`): every top-level entry
/// must be one of `config.toml`, `registry`, `git`, `advisory-dbs` (a folder), `.global-cache`
/// or `.package-cache*`,
/// else the fetch is refused, naming it (a planted `config` without `.toml` would win over
/// `config.toml`). Entries are read with `symlink_metadata`: a symlink is refused whatever
/// its name, and so is a `config.toml` that isn't a regular file.
pub fn check_crates_dir(dir: &Path) -> Result<(), String> {
    let entries = std::fs::read_dir(dir).map_err(|e| format!("cannot read {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("cannot read an entry of {}: {e}", dir.display()))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let meta = std::fs::symlink_metadata(entry.path()).map_err(|e| format!("cannot stat {}: {e}", shown_path(&entry.path())))?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            return Err(format!("{} has a symlink {}: a symlink is refused, whatever its name", dir.display(), shown(&name)));
        }
        let allowed = matches!(name.as_str(), "config.toml" | "registry" | "git" | "advisory-dbs" | ".global-cache") || name.starts_with(".package-cache");
        if !allowed {
            return Err(format!("{} has an entry {}: only config.toml, registry, git, advisory-dbs, .global-cache and .package-cache* are allowed", dir.display(), shown(&name)));
        }
        if name == "advisory-dbs" && !ft.is_dir() {
            return Err(format!("{}/advisory-dbs is not a folder", dir.display()));
        }
        if name == "config.toml" && !ft.is_file() {
            return Err(format!("{}/config.toml is not a regular file", dir.display()));
        }
    }
    Ok(())
}

/// `Cargo.lock` is the repo's, so a package component is untrusted: only a plain name or
/// version is ever used to build a path (and never one with control or invisible characters,
/// which would reach the deleted list and messages).
fn ok_component(s: &str) -> bool {
    !s.is_empty() && s != "." && s != ".." && !s.contains(['/', '\\']) && !s.chars().any(gshank_core::text::is_invisible)
}

/// The lock's checksums are lowercase sha256 hex, exactly 64 characters.
fn ok_checksum(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Re-check the cached `.crate` files against `Cargo.lock` before a fetch: cargo trusts its
/// cache after a download, and the cache is writable by anything the user runs unsandboxed.
/// Each crates.io package that the lock names is looked for under
/// `<dir>/registry/cache/<any index folder>/`; a tampered, planted or oversized `.crate` is
/// deleted (and returned), so cargo downloads it again and checks it. A missing `.crate` is
/// fine. A package named to walk out of the cache, with a checksum that isn't 64 lowercase
/// hex, or from another source, is left alone.
pub fn recheck_crates(dir: &Path, cargo_lock: &str) -> Result<Vec<PathBuf>, String> {
    let doc: toml::Table = cargo_lock.parse().map_err(|e: toml::de::Error| format!("Cargo.lock is not valid TOML: {}", shown(&e.to_string())))?;
    let packages = doc.get("package").and_then(toml::Value::as_array).cloned().unwrap_or_default();
    let mut wanted: Vec<(String, String, String)> = Vec::new();
    for v in &packages {
        let Some(t) = v.as_table() else {
            continue;
        };
        let get = |k: &str| t.get(k).and_then(toml::Value::as_str);
        if get("source") != Some(CRATES_IO) {
            continue;
        }
        let name = get("name").unwrap_or_default().to_string();
        let version = get("version").unwrap_or_default().to_string();
        let checksum = match get("checksum") {
            Some(c) => c,
            None => continue,
        };
        if !ok_component(&name) || !ok_component(&version) || !ok_checksum(checksum) {
            continue;
        }
        wanted.push((name, version, checksum.to_string()));
    }
    if wanted.is_empty() {
        return Ok(Vec::new());
    }
    let registry = dir.join("registry");
    let cache = registry.join("cache");
    for p in [&registry, &cache] {
        let meta = match std::fs::symlink_metadata(p) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(format!("cannot stat {}: {e}", p.display())),
        };
        let ft = meta.file_type();
        if ft.is_symlink() || !ft.is_dir() {
            return Err(format!("{} must be a real folder, not {}", p.display(), if ft.is_symlink() { "a symlink" } else { "a file or other entry" }));
        }
    }
    let index_dirs = std::fs::read_dir(&cache).map_err(|e| format!("cannot read {}: {e}", cache.display()))?;
    let mut deleted = Vec::new();
    for entry in index_dirs {
        let entry = entry.map_err(|e| format!("cannot read an entry of {}: {e}", cache.display()))?;
        let meta = std::fs::symlink_metadata(entry.path()).map_err(|e| format!("cannot stat {}: {e}", shown_path(&entry.path())))?;
        let ft = meta.file_type();
        if ft.is_symlink() || !ft.is_dir() {
            return Err(format!("{} must be a real folder, not {}", shown_path(&entry.path()), if ft.is_symlink() { "a symlink" } else { "a file or other entry" }));
        }
        // Its name goes into the deleted list and messages: plain names only.
        if !ok_component(&entry.file_name().to_string_lossy()) || entry.file_name().to_str().is_none() {
            return Err(format!("{} has an index folder with an odd name: {}", cache.display(), shown_path(&entry.path())));
        }
        for (name, version, checksum) in &wanted {
            recheck_one(&entry.path(), name, version, checksum, &mut deleted)?;
        }
    }
    Ok(deleted)
}

/// One `<name>-<version>.crate` in one index folder: kept when its sha256 matches the lock,
/// deleted (unread, without following a link) when it doesn't, or isn't a regular file.
fn recheck_one(index: &Path, name: &str, version: &str, checksum: &str, deleted: &mut Vec<PathBuf>) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;
    let path = index.join(format!("{name}-{version}.crate"));
    let pre = match std::fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()), // cargo downloads it
        Err(e) => return Err(format!("cannot stat {}: {e}", path.display())),
    };
    if !pre.file_type().is_file() {
        // A planted symlink or named pipe: deleted, never followed or opened (a plain open
        // of a fifo for reading would block until a writer arrives).
        std::fs::remove_file(&path).map_err(|e| format!("cannot delete {}: {e}", path.display()))?;
        deleted.push(path);
        return Ok(());
    }
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(&path)
        .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let st = file.metadata().map_err(|e| format!("cannot fstat {}: {e}", path.display()))?;
    if !st.is_file() || st.len() > MAX_CRATE {
        drop(file);
        std::fs::remove_file(&path).map_err(|e| format!("cannot delete {}: {e}", path.display()))?;
        deleted.push(path);
        return Ok(());
    }
    if !matches_lock(&mut file, st.len(), checksum).map_err(|e| format!("cannot read {}: {e}", path.display()))? {
        std::fs::remove_file(&path).map_err(|e| format!("cannot delete {}: {e}", path.display()))?;
        deleted.push(path);
    }
    Ok(())
}

/// The sha256 (lowercase hex) of at most `len + 1` bytes of `r`, and how many it read: never
/// more than the size checked plus one, so a file something keeps appending to, or one on a
/// FUSE mount, can't hold the check up, and growth shows as `seen != len`.
fn digest_upto(r: impl std::io::Read, len: u64) -> std::io::Result<(u64, String)> {
    use sha2::Digest;
    use std::io::Read;
    let mut h = sha2::Sha256::new();
    let mut buf = [0u8; 65536];
    let mut seen = 0u64;
    let mut limited = r.take(len + 1);
    loop {
        let n = match limited.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        seen += n as u64;
        h.update(&buf[..n]);
    }
    Ok((seen, h.finalize().iter().map(|b| format!("{b:02x}")).collect()))
}

/// Whether `r`, which fstat says is `len` bytes, is exactly the `.crate` the lock names: its
/// sha256 matches and it is still `len` bytes (one that grew or shrank is tampering).
fn matches_lock(r: impl std::io::Read, len: u64, checksum: &str) -> std::io::Result<bool> {
    let (seen, hex) = digest_upto(r, len)?;
    Ok(seen == len && hex == checksum)
}

/// The kind of bind source the caller expects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Dir,
    File,
}

/// Open a bind source as a checked descriptor: `O_PATH|O_NOFOLLOW|O_CLOEXEC` (and
/// `O_DIRECTORY` for a `Dir`), then `fstat` the descriptor itself — it must be the expected
/// kind and owned by `owner` (the caller says who: root for system paths and `read` extras,
/// `agent` for the run's own folders, the toolchain (or root, for the build host's),
/// `cargo-nextest` and the two named cache
/// exceptions, `systemd-resolve` for `stub-resolv.conf`). `path` must be absolute with no
/// `.` or `..` component, and the descriptor's own path (`readlink /proc/self/fd/<n>`) must
/// equal `path` exactly, so a link *anywhere* in the path — not only its last part — is
/// refused. `path` is never canonicalized: that would resolve the very links the check is
/// for. Every refusal names the path and why.
///
/// The check is on the opened descriptor, and bwrap gets that same descriptor
/// (`--bind-fd`/`--ro-bind-fd`), so a source swapped in after the check changes nothing.
/// The descriptor stays close-on-exec in gshank; [`spawn_bwrap`] hands it to bwrap alone.
/// Drop it once bwrap is spawned, before the next sandbox is.
pub fn open_checked(path: &Path, want: Kind, owner: u32) -> Result<OwnedFd, String> {
    open_checked_by(path, want, &[owner])
}

/// [`open_checked`], owned by any one of `owners`.
pub fn open_checked_by(path: &Path, want: Kind, owners: &[u32]) -> Result<OwnedFd, String> {
    use std::os::unix::ffi::OsStrExt;
    if !path.is_absolute() {
        return Err(format!("{} is not an absolute path", path.display()));
    }
    if path.components().any(|c| matches!(c, std::path::Component::CurDir | std::path::Component::ParentDir)) {
        return Err(format!("{} has a `.` or `..` component", path.display()));
    }
    let cpath = std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(|_| format!("{} contains a NUL byte", path.display()))?;
    let mut flags = libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    if want == Kind::Dir {
        flags |= libc::O_DIRECTORY;
    }
    let fd = unsafe { libc::open(cpath.as_ptr(), flags) };
    if fd < 0 {
        return Err(format!("cannot open {}: {}", path.display(), std::io::Error::last_os_error()));
    }
    // Wrapped right away: every check below fails by returning, and the OwnedFd
    // closes the descriptor on the way out.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut st = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } < 0 {
        return Err(format!("cannot fstat {}: {}", path.display(), std::io::Error::last_os_error()));
    }
    let kind_ok = match want {
        Kind::Dir => st.st_mode & libc::S_IFMT == libc::S_IFDIR,
        Kind::File => st.st_mode & libc::S_IFMT == libc::S_IFREG,
    };
    if !kind_ok {
        let want = match want {
            Kind::Dir => "a folder",
            Kind::File => "a regular file",
        };
        return Err(format!("{} is not {want}", path.display()));
    }
    if !owners.contains(&st.st_uid) {
        let want: Vec<String> = owners.iter().map(u32::to_string).collect();
        return Err(format!("{} is owned by uid {}, not by {}", path.display(), st.st_uid, want.join(" or ")));
    }
    let resolved = std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd())).map_err(|e| format!("cannot readlink /proc/self/fd for {}: {e}", path.display()))?;
    if resolved.as_path() != path {
        return Err(format!("{} resolves to {}: a link anywhere in the path is refused", path.display(), shown_path(&resolved)));
    }
    Ok(fd)
}

/// Hand exactly these descriptors (the bind sources and `--info-fd`) to the program `cmd`
/// starts, bwrap: `FD_CLOEXEC` is cleared in the child only, after the fork and before the
/// exec, so gshank's own copies stay close-on-exec and no other child (another thread's
/// sandbox, a later step) inherits them. bwrap passes on any descriptor it isn't told about,
/// so one left inheritable in gshank would reach the sandboxed program (challenger, 20 Oct).
/// The descriptors must stay open until `cmd` is spawned: [`spawn_bwrap`] makes sure.
fn pass_fds(cmd: &mut std::process::Command, fds: &[&OwnedFd]) {
    use std::os::unix::process::CommandExt;
    let raw: Vec<i32> = fds.iter().map(|f| f.as_fd().as_raw_fd()).collect();
    // Safety: only close_range and fcntl, both async-signal-safe, run between fork and exec.
    unsafe {
        cmd.pre_exec(move || {
            // First mark every descriptor above stdio close-on-exec, so nothing this process
            // inherited from whoever ran `gshank check` (the plain-process fallback, with no
            // user bus) reaches bwrap, which would pass it on (challenger, 21 Oct: a caller's
            // `9<secret` was readable inside). Then clear the flag on the passed ones alone.
            if libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, libc::CLOSE_RANGE_CLOEXEC) != 0 {
                // An older kernel or a seccomp filter: mark each one in turn (fcntl is just as
                // safe here), up to the open-file limit.
                let mut lim: libc::rlimit = std::mem::zeroed();
                let top = if libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) == 0 { lim.rlim_cur.min(1 << 20) as i32 } else { 1 << 16 };
                for fd in 3..top {
                    let flags = libc::fcntl(fd, libc::F_GETFD);
                    if flags >= 0 && libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
            }
            for &fd in &raw {
                let flags = libc::fcntl(fd, libc::F_GETFD);
                if flags < 0 || libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
}

/// The argv after `/usr/bin/bwrap`, in the order bwrap wants it: `plan.flags`, then each
/// mount in `plan.mounts` order (`Ro` → `--ro-bind-fd`, `Rw` → `--bind-fd`, `Tmpfs` →
/// `--tmpfs`, `Proc` → `--proc /proc`, `Dev` → `--dev /dev`, `Symlink` → `--symlink`), then
/// every `plan.env` pair as `--setenv <k> <v>` in order, then `--chdir <plan.chdir>`,
/// `--info-fd <info_fd>` and `--`. The caller appends the command. `fds` maps a mount's
/// index to its checked descriptor: a bind mount with no entry, two entries for one index,
/// or an entry for an index that is not a bind mount is a programming bug, and so panics.
/// [`spawn_bwrap`] takes the numbers from the descriptors it passes.
fn bwrap_args(plan: &Plan, fds: &[(usize, i32)], info_fd: i32) -> Vec<String> {
    for (i, _) in fds {
        match plan.mounts.get(*i) {
            Some(Mount::Ro { .. } | Mount::Rw { .. }) => {}
            other => panic!("bwrap_args: a descriptor is given for mount {i}, which is {other:?}, not a bind mount"),
        }
    }
    let mut a: Vec<String> = plan.flags.clone();
    for (i, m) in plan.mounts.iter().enumerate() {
        match m {
            Mount::Ro { dst, .. } => a.extend(["--ro-bind-fd".into(), fd_for(fds, i).to_string(), dst.display().to_string()]),
            Mount::Rw { dst, .. } => a.extend(["--bind-fd".into(), fd_for(fds, i).to_string(), dst.display().to_string()]),
            Mount::Tmpfs(dst) => a.extend(["--tmpfs".into(), dst.display().to_string()]),
            Mount::Proc => a.extend(["--proc".into(), "/proc".into()]),
            Mount::Dev => a.extend(["--dev".into(), "/dev".into()]),
            Mount::Symlink { target, link } => a.extend(["--symlink".into(), target.clone(), link.display().to_string()]),
        }
    }
    for (k, v) in &plan.env {
        a.extend(["--setenv".into(), k.clone(), v.clone()]);
    }
    a.push("--chdir".into());
    a.push(plan.chdir.display().to_string());
    a.push("--info-fd".into());
    a.push(info_fd.to_string());
    a.push("--".into());
    a
}

/// How bwrap's own process is set up: its stdio, and whether it leads a new process group
/// (so a timeout can kill the whole group).
pub struct Spawn {
    pub stdin: std::process::Stdio,
    pub stdout: std::process::Stdio,
    pub stderr: std::process::Stdio,
    pub new_group: bool,
}

/// Start bwrap for `plan`, running `command` inside. The argv's descriptor numbers and the
/// descriptors handed over come from the same borrowed `fds` and `info`, and the spawn
/// happens here while they are borrowed: so exactly these reach bwrap (which passes on any
/// descriptor it isn't told about), and none can be dropped and its number reused first.
/// bwrap gets no environment at all (`env_clear`): it isn't setuid, so `LD_PRELOAD` or
/// `PATH` on it would act before any namespace exists; the step's environment goes in only
/// as `--setenv`.
pub fn spawn_bwrap(plan: &Plan, fds: &[(usize, &OwnedFd)], info: &OwnedFd, command: &[String], how: Spawn) -> std::io::Result<std::process::Child> {
    let raw: Vec<(usize, i32)> = fds.iter().map(|(i, f)| (*i, f.as_raw_fd())).collect();
    let mut args = bwrap_args(plan, &raw, info.as_raw_fd());
    args.extend(command.iter().cloned());
    let mut passed: Vec<&OwnedFd> = fds.iter().map(|(_, f)| *f).collect();
    passed.push(info);
    spawn_with("/usr/bin/bwrap", &args, &passed, how)
}

/// `spawn_bwrap`'s spawn, for any program (the tests run `/bin/sh` through it). A passed
/// descriptor numbered 0, 1 or 2 is refused: the child's stdio is set up before `pass_fds`
/// runs, so it would no longer be the checked descriptor.
fn spawn_with(program: &str, args: &[String], passed: &[&OwnedFd], how: Spawn) -> std::io::Result<std::process::Child> {
    use std::os::unix::process::CommandExt;
    if let Some(f) = passed.iter().find(|f| f.as_raw_fd() < 3) {
        return Err(std::io::Error::other(format!("descriptor {} would clash with stdio", f.as_raw_fd())));
    }
    let mut cmd = std::process::Command::new(program);
    cmd.env_clear().args(args).stdin(how.stdin).stdout(how.stdout).stderr(how.stderr);
    if how.new_group {
        cmd.process_group(0);
    }
    pass_fds(&mut cmd, passed);
    cmd.spawn()
}

/// The descriptor for mount index `i`: exactly one entry, or a programming bug.
fn fd_for(fds: &[(usize, i32)], i: usize) -> i32 {
    let hits: Vec<&i32> = fds.iter().filter(|(idx, _)| *idx == i).map(|(_, f)| f).collect();
    match hits.as_slice() {
        [f] => **f,
        [] => panic!("bwrap_args: mount {i} has no descriptor"),
        _ => panic!("bwrap_args: mount {i} has {} descriptors", hits.len()),
    }
}

/// The run's own folders and files, all made new for this run (design, "Every bind is
/// made from a checked descriptor", last paragraph, and "The sandbox"). `run_dir` must
/// already exist and be a real folder: `tmp/`, `vendor/` and `cargo-home/` are created
/// mode 0o700 and refuse an existing path, and `cargo-home/config.toml`, `gitconfig` and
/// `nextest.toml` are written 0o600 with `create_new`, so a planted folder, link or file
/// refuses the run. `cargo-home/config.toml` points crates.io at the vendored sources
/// under the fixed inside path [`crate::sandbox::VENDOR`].
pub struct RunDirs {
    pub tmp: PathBuf,
    pub vendor: PathBuf,
    pub cargo_home: PathBuf,
    pub nextest_toml: PathBuf,
    pub gitconfig: PathBuf,
}

pub fn make_run_dirs(run_dir: &Path, gitconfig: &str, nextest_toml: &str) -> Result<RunDirs, String> {
    // symlink_metadata, never create_dir: a symlinked run dir would be followed.
    let ft = std::fs::symlink_metadata(run_dir).map_err(|e| format!("cannot stat {}: {e}", run_dir.display()))?.file_type();
    if ft.is_symlink() {
        return Err(format!("{} is a symlink: the run dir must be a real folder", run_dir.display()));
    }
    if !ft.is_dir() {
        return Err(format!("{} is not a folder", run_dir.display()));
    }
    use std::os::unix::fs::DirBuilderExt;
    // create() fails if the path exists: a planted folder or link refuses the run.
    for name in ["tmp", "vendor", "cargo-home"] {
        let p = run_dir.join(name);
        std::fs::DirBuilder::new().mode(0o700).create(&p).map_err(|e| format!("cannot create {}: {e}", p.display()))?;
    }
    // The mount point for the advisory databases' tmpfs: bwrap can't make one inside the
    // read-only cargo-home bind.
    let adv = run_dir.join("cargo-home").join("advisory-dbs");
    std::fs::DirBuilder::new().mode(0o700).create(&adv).map_err(|e| format!("cannot create {}: {e}", adv.display()))?;
    let config = format!("[source.crates-io]\nreplace-with = \"vendored-sources\"\n\n[source.vendored-sources]\ndirectory = \"{VENDOR}\"\n");
    let cargo_home = run_dir.join("cargo-home");
    let git = run_dir.join("gitconfig");
    let nextest = run_dir.join("nextest.toml");
    write_new(&cargo_home.join("config.toml"), &config)?;
    write_new(&git, gitconfig)?;
    write_new(&nextest, nextest_toml)?;
    Ok(RunDirs { tmp: run_dir.join("tmp"), vendor: run_dir.join("vendor"), cargo_home, nextest_toml: nextest, gitconfig: git })
}

/// Write a file 0o600, failing if it exists: anything gshank writes into the run's own
/// folders is created new, never over a planted file.
fn write_new(path: &Path, contents: &str) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).map_err(|e| format!("cannot create {}: {e}", path.display()))?;
    file.write_all(contents.as_bytes()).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    const CONFIGURED: &str = "1.98.1-x86_64-unknown-linux-gnu";

    #[test]
    fn toolchain_matches_bare_version_and_full_name() {
        for channel in ["1.98.1", CONFIGURED] {
            let text = format!("[toolchain]\nchannel = \"{channel}\"\n");
            assert!(toolchain_matches(Some(&text), CONFIGURED).is_ok(), "{channel} should match");
        }
    }

    #[test]
    fn toolchain_matches_mismatch_names_both() {
        for channel in ["1.97.0", "stable", "nightly", "nightly-2026-01-01"] {
            let text = format!("[toolchain]\nchannel = \"{channel}\"\n");
            let err = toolchain_matches(Some(&text), CONFIGURED).expect_err(&format!("{channel} should not match"));
            assert!(err.contains(channel) && err.contains(CONFIGURED), "message should name both: {err}");
        }
    }

    #[test]
    fn toolchain_matches_non_string_channel_fails() {
        assert!(toolchain_matches(Some("[toolchain]\nchannel = 5\n"), CONFIGURED).is_err());
    }

    #[test]
    fn toolchain_matches_no_file_passes() {
        assert!(toolchain_matches(None, CONFIGURED).is_ok());
    }

    #[test]
    fn toolchain_matches_without_channel_passes() {
        let text = "[toolchain]\ncomponents = [\"rustfmt\"]\n";
        assert!(toolchain_matches(Some(text), CONFIGURED).is_ok());
        let text = "[toolchain]\npath = \"/elsewhere\"\n";
        assert!(toolchain_matches(Some(text), CONFIGURED).is_ok());
    }

    #[test]
    fn repo_text_reaches_messages_without_escapes() {
        let err = toolchain_matches(Some("[toolchain]\nchannel = \"x\\u001b]0;pwned\\u0007\"\n"), CONFIGURED).unwrap_err();
        assert!(!err.chars().any(char::is_control), "{err:?}");
        let err = toolchain_matches(Some("[toolchain\u{1b}[2J"), CONFIGURED).unwrap_err();
        assert!(!err.chars().any(char::is_control), "{err:?}");
        let err = recheck_crates(Path::new("/nonexistent"), "x = \u{1b}[2J").unwrap_err();
        assert!(!err.chars().any(char::is_control), "{err:?}");
        assert!(!ok_component("a\u{1b}b") && !ok_component("a\u{200b}b") && !ok_component("a\0b"));
    }

    #[test]
    fn toolchain_matches_bad_toml_fails() {
        assert!(toolchain_matches(Some("[toolchain"), CONFIGURED).is_err());
    }

    /// (name, value) pairs standing in for the process environment in the tests.
    type Pairs<'a> = [(&'a str, &'a str)];
    /// A test stand-in for the process environment: name to value, if set.
    type Env = Box<dyn Fn(&str) -> Option<String>>;

    fn env_var(pairs: &Pairs<'_>) -> Env {
        let values: Vec<(String, String)> = pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        Box::new(move |k: &str| values.iter().find(|(key, _)| key == k).map(|(_, v)| v.clone()))
    }

    #[test]
    fn mode_every_combination_of_the_three_inputs() {
        let none = env_var(&[]);
        let sandboxed = env_var(&[("GSHANK_SANDBOXED", "1")]);
        let in_sandbox = Mode::Unsandboxed("inside a sandbox (GSHANK_SANDBOXED=1)");
        assert_eq!(mode(false, &none, true), Ok(Mode::Sandboxed));
        assert_eq!(mode(false, &none, false), Ok(Mode::Unsandboxed("sandbox = false in sandbox.toml")));
        assert_eq!(mode(true, &none, true), Ok(Mode::Unsandboxed("--no-sandbox")));
        assert_eq!(mode(true, &none, false), Ok(Mode::Unsandboxed("--no-sandbox")));
        assert_eq!(mode(false, &sandboxed, true), Ok(in_sandbox.clone()));
        assert_eq!(mode(false, &sandboxed, false), Ok(in_sandbox.clone()));
        // The flag beats a nested sandbox, which beats the policy.
        assert_eq!(mode(true, &sandboxed, false), Ok(Mode::Unsandboxed("--no-sandbox")));
        assert_eq!(mode(true, &sandboxed, true), Ok(Mode::Unsandboxed("--no-sandbox")));
    }

    #[test]
    fn mode_require_sandbox_error_names_the_reason() {
        let both = env_var(&[("GSHANK_SANDBOXED", "1"), ("GSHANK_REQUIRE_SANDBOX", "1")]);
        assert!(mode(true, &both, false).unwrap_err().contains("--no-sandbox"));
        assert!(mode(false, &both, false).unwrap_err().contains("inside a sandbox"));
        assert!(mode(false, &env_var(&[("GSHANK_REQUIRE_SANDBOX", "1")]), false).unwrap_err().contains("sandbox = false"));
    }

    #[test]
    fn mode_require_sandbox_refuses_only_exact_1() {
        let require = env_var(&[("GSHANK_REQUIRE_SANDBOX", "1"), ("GSHANK_SANDBOXED", "1")]);
        for v in ["", "0", "true", "2"] {
            let env = env_var(&[("GSHANK_REQUIRE_SANDBOX", v), ("GSHANK_SANDBOXED", "1")]);
            assert!(mode(false, &env, true).is_ok(), "GSHANK_REQUIRE_SANDBOX={v} must not refuse");
        }
        assert!(mode(false, &require, true).is_err(), "GSHANK_REQUIRE_SANDBOX=1 must refuse an unsandboxed run");
        // ... but a sandboxed run is fine under it.
        let none = env_var(&[("GSHANK_REQUIRE_SANDBOX", "1")]);
        assert_eq!(mode(false, &none, true), Ok(Mode::Sandboxed));
    }

    #[test]
    fn mode_sandboxed_counts_only_as_exact_1() {
        for v in ["0", "true", "11"] {
            let env = env_var(&[("GSHANK_SANDBOXED", v)]);
            assert_eq!(mode(false, &env, true), Ok(Mode::Sandboxed), "GSHANK_SANDBOXED={v} must not count");
        }
    }

    #[test]
    fn during_opt_in_only_an_asked_run_is_sandboxed() {
        let none = |_: &str| None;
        assert_eq!(mode_opt_in(true, false, &none, true), Ok(Mode::Sandboxed));
        assert_eq!(mode_opt_in(false, false, &none, true), Ok(Mode::Unsandboxed("not asked (--sandbox)")));
        // Every other reason comes first.
        assert_eq!(mode_opt_in(false, false, &none, false), Ok(Mode::Unsandboxed("sandbox = false in sandbox.toml")));
        assert_eq!(mode_opt_in(true, true, &none, true), Ok(Mode::Unsandboxed("--no-sandbox")));
        let require = |k: &str| (k == "GSHANK_REQUIRE_SANDBOX").then(|| "1".to_string());
        assert!(mode_opt_in(false, false, &require, true).unwrap_err().contains("not asked"));
        assert_eq!(mode_opt_in(true, false, &require, true), Ok(Mode::Sandboxed));
    }

    #[test]
    fn the_configured_toolchain_is_a_plain_rustup_name() {
        let p = Path::new("/home/agent/.config/gshank/config.toml");
        assert_eq!(configured_toolchain(Some("toolchain = \"1.98.1-x86_64-unknown-linux-gnu\"\n"), p).unwrap(), "1.98.1-x86_64-unknown-linux-gnu");
        assert!(configured_toolchain(None, p).unwrap_err().contains("doesn't exist"));
        assert!(configured_toolchain(Some(""), p).unwrap_err().contains("needs `toolchain"));
        assert!(configured_toolchain(Some("toolchain = \"x\"\nother = 1\n"), p).is_err(), "unknown keys are refused");
        // As written in the TOML file (`\u001b` is TOML's escape for ESC).
        for bad in ["../../etc", "a/b", "", "..", ".hidden", "x\\u001b[2J"] {
            let e = configured_toolchain(Some(&format!("toolchain = \"{bad}\"\n")), p).unwrap_err();
            assert!(e.contains("not a toolchain name") && !e.chars().any(char::is_control), "{bad:?}: {e}");
        }
    }

    const CRATES_IO_SRC: &str = "registry+https://github.com/rust-lang/crates.io-index";

    fn sha256_hex(bytes: &[u8]) -> String {
        Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
    }

    /// One `[[package]]` of a `Cargo.lock`; the components are escaped for TOML.
    fn lock_pkg(name: &str, version: &str, source: &str, checksum: &str) -> String {
        let e = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
        format!("[[package]]\nname = \"{}\"\nversion = \"{}\"\nsource = \"{}\"\nchecksum = \"{}\"\n", e(name), e(version), e(source), e(checksum))
    }

    /// A crate cache root with one index folder `ab/` under `registry/cache/`.
    fn cache() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().to_path_buf();
        let idx = root.join("registry").join("cache").join("ab");
        std::fs::create_dir_all(&idx).unwrap();
        (d, root, idx)
    }

    #[test]
    fn recheck_keeps_a_matching_crate() {
        let (_d, root, idx) = cache();
        let content = b"a real crate file";
        let f = idx.join("dep-a-1.2.3.crate");
        std::fs::write(&f, content).unwrap();
        let deleted = recheck_crates(&root, &lock_pkg("dep-a", "1.2.3", CRATES_IO_SRC, &sha256_hex(content))).unwrap();
        assert!(deleted.is_empty(), "a matching crate is kept: {deleted:?}");
        assert_eq!(std::fs::read(&f).unwrap(), content);
    }

    #[test]
    fn recheck_deletes_a_tampered_crate_and_returns_it() {
        let (_d, root, idx) = cache();
        let f = idx.join("dep-a-1.2.3.crate");
        std::fs::write(&f, b"tampered").unwrap();
        let lock = lock_pkg("dep-a", "1.2.3", CRATES_IO_SRC, &sha256_hex(b"the real bytes"));
        let deleted = recheck_crates(&root, &lock).unwrap();
        assert_eq!(deleted, vec![f.clone()]);
        assert!(!f.exists());
    }

    #[test]
    fn recheck_deletes_a_symlinked_crate_without_following() {
        let (d, root, idx) = cache();
        let target = d.path().join("target.crate");
        std::fs::write(&target, b"target bytes").unwrap();
        let f = idx.join("dep-a-1.2.3.crate");
        std::os::unix::fs::symlink(&target, &f).unwrap();
        let lock = lock_pkg("dep-a", "1.2.3", CRATES_IO_SRC, &sha256_hex(b"target bytes"));
        let deleted = recheck_crates(&root, &lock).unwrap();
        assert_eq!(deleted, vec![f.clone()]);
        assert!(!f.exists());
        assert_eq!(std::fs::read(&target).unwrap(), b"target bytes", "the target is untouched");
    }

    #[test]
    fn recheck_deletes_a_named_pipe_without_hanging() {
        let (_d, root, idx) = cache();
        let f = idx.join("dep-a-1.2.3.crate");
        let cf = std::ffi::CString::new(f.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(cf.as_ptr(), 0o600) }, 0);
        let lock = lock_pkg("dep-a", "1.2.3", CRATES_IO_SRC, &sha256_hex(b"whatever"));
        let deleted = recheck_crates(&root, &lock).unwrap();
        assert_eq!(deleted, vec![f.clone()]);
        assert!(!f.exists());
    }

    #[test]
    fn digest_upto_stops_after_the_size_plus_one() {
        // An endless input (a file something keeps appending to): read len + 1, then stop.
        let (seen, _) = digest_upto(std::io::repeat(0), 10).unwrap();
        assert_eq!(seen, 11);
        let (seen, hex) = digest_upto(&b"abc"[..], 3).unwrap();
        assert_eq!((seen, hex), (3, sha256_hex(b"abc")));
    }

    #[test]
    fn matches_lock_wants_the_hash_and_the_size() {
        let abc = sha256_hex(b"abc");
        assert!(matches_lock(&b"abc"[..], 3, &abc).unwrap());
        assert!(!matches_lock(&b"abcX"[..], 3, &abc).unwrap(), "grew after fstat");
        assert!(!matches_lock(&b"ab"[..], 3, &sha256_hex(b"ab")).unwrap(), "shrank after fstat");
        assert!(!matches_lock(&b"abd"[..], 3, &abc).unwrap(), "tampered");
        // Endless input still ends.
        assert!(!matches_lock(std::io::repeat(0), 3, &abc).unwrap());
    }

    #[test]
    fn recheck_refuses_an_index_folder_with_an_odd_name() {
        let (_d, root, _idx) = cache();
        std::fs::create_dir(root.join("registry/cache/a\u{1b}[2Jb")).unwrap();
        let err = recheck_crates(&root, &lock_pkg("dep-a", "1.2.3", CRATES_IO_SRC, &sha256_hex(b"x"))).unwrap_err();
        assert!(err.contains("odd name") && !err.chars().any(char::is_control), "{err:?}");
    }

    #[test]
    fn recheck_checks_every_index_folder() {
        let (_d, root, idx) = cache();
        let other = root.join("registry").join("cache").join("cd");
        std::fs::create_dir_all(&other).unwrap();
        for i in [&idx, &other] {
            std::fs::write(i.join("dep-a-1.2.3.crate"), b"tampered").unwrap();
        }
        let lock = lock_pkg("dep-a", "1.2.3", CRATES_IO_SRC, &sha256_hex(b"the real bytes"));
        let mut deleted = recheck_crates(&root, &lock).unwrap();
        deleted.sort();
        assert_eq!(deleted, vec![idx.join("dep-a-1.2.3.crate"), other.join("dep-a-1.2.3.crate")]);
    }

    #[test]
    fn recheck_ignores_other_sources_and_bad_checksums() {
        let (_d, root, idx) = cache();
        let f = idx.join("dep-a-1.2.3.crate");
        std::fs::write(&f, b"bytes").unwrap();
        let git = lock_pkg("dep-a", "1.2.3", "git+https://example.com/x", &sha256_hex(b"other"));
        assert!(recheck_crates(&root, &git).unwrap().is_empty(), "a git-source package is left alone");
        assert!(f.exists());
        let nocsum = format!("[[package]]\nname = \"dep-a\"\nversion = \"1.2.3\"\nsource = \"{CRATES_IO_SRC}\"\n");
        assert!(recheck_crates(&root, &nocsum).unwrap().is_empty(), "no checksum is left alone");
        assert!(f.exists());
        for bad in ["ABC".repeat(64).leak(), "x".repeat(64).leak(), "", sha256_hex(b"bytes")[..60].to_string().leak()] {
            let lock = lock_pkg("dep-a", "1.2.3", CRATES_IO_SRC, bad);
            assert!(recheck_crates(&root, &lock).unwrap().is_empty(), "checksum {bad:?} is refused");
        }
        assert!(f.exists());
        let none: &str = "";
        assert!(recheck_crates(&root, none).unwrap().is_empty());
    }

    #[test]
    fn recheck_skips_names_that_walk_out_of_the_cache() {
        let (_d, root, _idx) = cache();
        // `<cache>/../../x-1.0.0.crate` is outside the cache: it must not be touched.
        let outside = root.join("x-1.0.0.crate");
        std::fs::write(&outside, b"outside").unwrap();
        for name in ["../../x", "..", ".", "a/b", "a\\b"] {
            let lock = lock_pkg(name, "1.0.0", CRATES_IO_SRC, &sha256_hex(b"outside"));
            let deleted = recheck_crates(&root, &lock).unwrap();
            assert!(deleted.is_empty(), "{name:?} must be skipped: {deleted:?}");
        }
        assert!(outside.exists(), "the file outside the cache is untouched");
    }

    #[test]
    fn recheck_refuses_a_symlinked_cache_folder() {
        for what in ["registry", "registry/cache"] {
            let d = tempfile::tempdir().unwrap();
            let root = d.path().to_path_buf();
            // `registry` is a real folder in both cases, so the check reaches `what`.
            std::fs::create_dir_all(root.join("registry")).unwrap();
            let real = root.join("real");
            std::fs::create_dir_all(&real).unwrap();
            if what == "registry" {
                std::fs::remove_dir(root.join("registry")).unwrap();
            }
            std::os::unix::fs::symlink(&real, root.join(what)).unwrap();
            let lock = lock_pkg("dep-a", "1.2.3", CRATES_IO_SRC, &sha256_hex(b"x"));
            let err = recheck_crates(&root, &lock).expect_err(&format!("{what} must be an Err"));
            assert!(err.contains(what), "error should name the folder: {err}");
        }
    }

    #[test]
    fn check_crates_dir_allows_the_usual_entries() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("config.toml"), "").unwrap();
        std::fs::create_dir_all(d.path().join("registry")).unwrap();
        std::fs::create_dir_all(d.path().join("git")).unwrap();
        std::fs::write(d.path().join(".global-cache"), "").unwrap();
        std::fs::write(d.path().join(".package-cache.lock"), "").unwrap();
        assert!(check_crates_dir(d.path()).is_ok());
    }

    #[test]
    fn check_crates_dir_refuses_planted_entries() {
        for bad in ["config", "credentials", "bin", "env"] {
            let d = tempfile::tempdir().unwrap();
            std::fs::write(d.path().join(bad), "").unwrap();
            assert!(check_crates_dir(d.path()).is_err(), "{bad} accepted");
        }
        // A symlink is refused whatever its name.
        let d = tempfile::tempdir().unwrap();
        let real = d.path().join("real");
        std::fs::create_dir_all(&real).unwrap();
        std::os::unix::fs::symlink(&real, d.path().join("registry")).unwrap();
        let err = check_crates_dir(d.path()).unwrap_err();
        assert!(err.contains("registry"), "{err}");
    }

    #[test]
    fn check_crates_dir_refuses_a_non_regular_config_toml() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("config.toml")).unwrap();
        assert!(check_crates_dir(d.path()).is_err());
    }

    // --- t115: checked descriptors and the bwrap argv ---

    // The store's layout (store.rs), the same fixture as `sandbox.rs`'s tests.
    const LOCAL: &str = "/services/greenshank/local";
    const RUN: &str = "/services/greenshank/local/runs/c-20261020-000000-0000";

    fn paths() -> crate::sandbox::RunPaths {
        crate::sandbox::RunPaths {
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

    fn plans() -> Vec<(&'static str, Plan)> {
        vec![
            ("step", crate::sandbox::step_plan(&paths(), &crate::sandbox::Policy::default(), &allow_env(), &std::collections::BTreeMap::new(), "abc123")),
            ("fetch", crate::sandbox::fetch_plan(&paths()).0),
        ]
    }

    fn fds_for(plan: &Plan) -> Vec<(usize, i32)> {
        plan.mounts.iter().enumerate().filter(|(_, m)| matches!(m, Mount::Ro { .. } | Mount::Rw { .. })).map(|(i, _)| (i, i as i32)).collect()
    }

    fn uid() -> u32 {
        unsafe { libc::getuid() }
    }

    #[test]
    fn open_checked_refuses_links_wrong_kind_wrong_owner_and_bad_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let me = uid();
        let d = root.join("d");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("f2"), b"inside").unwrap();
        let f = root.join("f");
        std::fs::write(&f, b"x").unwrap();
        let to_dir = root.join("to_dir");
        std::os::unix::fs::symlink(&d, &to_dir).unwrap();
        let to_file = root.join("to_file");
        std::os::unix::fs::symlink(&f, &to_file).unwrap();
        // A link, in the last component or anywhere in the path, is refused.
        assert!(open_checked(&to_dir, Kind::Dir, me).is_err(), "a link to a dir is refused");
        assert!(open_checked(&to_file, Kind::File, me).is_err(), "a link to a file is refused");
        let link = root.join("link");
        std::os::unix::fs::symlink(&d, &link).unwrap();
        let err = open_checked(&link.join("f2"), Kind::File, me).unwrap_err();
        assert!(err.contains("link"), "a link in the parent must be refused: {err}");
        // The wrong kind.
        let err = open_checked(&d, Kind::File, me).unwrap_err();
        assert!(err.contains("regular file"), "{err}");
        assert!(open_checked(&f, Kind::Dir, me).is_err(), "a file is not a folder");
        // The wrong owner.
        let other = if me == 0 { 1 } else { 0 };
        assert!(open_checked(&d, Kind::Dir, other).is_err(), "the wrong owner is refused");
        // Any one of several owners: the build host's root-owned toolchain.
        drop(open_checked_by(&d, Kind::Dir, &[other, me]).unwrap());
        let err = open_checked_by(&d, Kind::Dir, &[other]).unwrap_err();
        assert!(err.contains(&format!("not by {other}")), "{err}");
        // A relative path, and one with a `..` component.
        assert!(open_checked(Path::new("d"), Kind::Dir, me).is_err());
        assert!(open_checked(&root.join("d/../../f"), Kind::File, me).is_err());
        // Accepted: a plain dir, a plain file, and /usr as a directory of its own uid.
        drop(open_checked(&d, Kind::Dir, me).unwrap());
        drop(open_checked(&f, Kind::File, me).unwrap());
        let usr_uid = std::fs::metadata("/usr").unwrap().uid();
        drop(open_checked(Path::new("/usr"), Kind::Dir, usr_uid).unwrap());
    }

    #[test]
    fn pass_fds_reaches_only_its_child_and_only_the_named_fds() {
        let usr_uid = std::fs::metadata("/usr").unwrap().uid();
        let passed = open_checked(Path::new("/usr"), Kind::Dir, usr_uid).unwrap();
        let kept = open_checked(Path::new("/usr"), Kind::Dir, usr_uid).unwrap();
        let (p, k) = (passed.as_raw_fd(), kept.as_raw_fd());
        let probe = |cmd: &mut std::process::Command| String::from_utf8(cmd.output().unwrap().stdout).unwrap();
        let script = format!("for f in {p} {k}; do [ -e /proc/self/fd/$f ] && echo has $f; done; true");
        let mut cmd = std::process::Command::new("/bin/sh");
        cmd.args(["-c", &script]);
        pass_fds(&mut cmd, &[&passed]);
        assert_eq!(probe(&mut cmd), format!("has {p}\n"), "the child gets the passed fd and no other");
        let get = |fd: i32| unsafe { libc::fcntl(fd, libc::F_GETFD) };
        assert_ne!(get(p) & libc::FD_CLOEXEC, 0, "gshank's own copy stays close-on-exec");
        // Another child, started later without pass_fds, inherits neither.
        assert_eq!(probe(std::process::Command::new("/bin/sh").args(["-c", &script])), "");
    }

    #[test]
    fn bwrap_args_orders_flags_mounts_env_then_chdir_info() {
        for (name, plan) in plans() {
            let a = bwrap_args(&plan, &fds_for(&plan), 9);
            // 1. The plan's flags, first.
            assert_eq!(a[..plan.flags.len()].to_vec(), plan.flags, "{name}: flags");
            let mut at = plan.flags.len();
            // 2. Every mount once, in the plan's order.
            for (i, m) in plan.mounts.iter().enumerate() {
                let want = match m {
                    Mount::Ro { dst, .. } => vec!["--ro-bind-fd".to_string(), i.to_string(), dst.display().to_string()],
                    Mount::Rw { dst, .. } => vec!["--bind-fd".to_string(), i.to_string(), dst.display().to_string()],
                    Mount::Tmpfs(t) => vec!["--tmpfs".to_string(), t.display().to_string()],
                    Mount::Proc => vec!["--proc".to_string(), "/proc".to_string()],
                    Mount::Dev => vec!["--dev".to_string(), "/dev".to_string()],
                    Mount::Symlink { target, link } => vec!["--symlink".to_string(), target.clone(), link.display().to_string()],
                };
                assert_eq!(a[at..at + want.len()].to_vec(), want, "{name}: mount {i}");
                at += want.len();
            }
            // 3. Every env pair in order; PATH is the last --setenv.
            for (k, v) in &plan.env {
                assert_eq!(&a[at], "--setenv", "{name}");
                assert_eq!(&a[at + 1], k, "{name}");
                assert_eq!(&a[at + 2], v, "{name}");
                at += 3;
            }
            assert_eq!(&a[at - 3], "--setenv", "{name}: PATH is the last --setenv");
            assert_eq!(&a[at - 2], "PATH", "{name}");
            // 4. --chdir, --info-fd, and -- last.
            assert_eq!(a[at..].to_vec(), vec!["--chdir".to_string(), plan.chdir.display().to_string(), "--info-fd".to_string(), "9".to_string(), "--".to_string()], "{name}: tail");
            // Nothing in the argv is an environment string like LD_PRELOAD=...
            assert!(a.iter().all(|x| !x.contains('=')), "{name}: an argv item looks like an environment string: {a:?}");
        }
    }

    fn quiet() -> Spawn {
        use std::process::Stdio;
        Spawn { stdin: Stdio::null(), stdout: Stdio::piped(), stderr: Stdio::null(), new_group: true }
    }

    #[test]
    fn spawn_with_hands_over_exactly_the_passed_fds_and_no_environment() {
        let usr_uid = std::fs::metadata("/usr").unwrap().uid();
        let open = || open_checked(Path::new("/usr"), Kind::Dir, usr_uid).unwrap();
        let (a, b, kept) = (open(), open(), open());
        // The shell's own fds (0-2, and the one its glob uses) are left out of the list.
        let script = format!("for f in {} {} {}; do [ -e /proc/self/fd/$f ] && printf '%s ' $f; done; printf 'HOME=%s' \"$HOME\"", a.as_raw_fd(), b.as_raw_fd(), kept.as_raw_fd());
        let child = spawn_with("/bin/sh", &["-c".into(), script], &[&a, &b], quiet()).unwrap();
        let out = String::from_utf8(child.wait_with_output().unwrap().stdout).unwrap();
        assert_eq!(out, format!("{} {} HOME=", a.as_raw_fd(), b.as_raw_fd()), "only the passed fds, and no environment");
    }

    #[test]
    fn spawn_with_keeps_back_descriptors_it_inherited() {
        // `dup` makes an inheritable copy, as a caller's `9<file` would be.
        let usr_uid = std::fs::metadata("/usr").unwrap().uid();
        let passed = open_checked(Path::new("/usr"), Kind::Dir, usr_uid).unwrap();
        let held = open_checked(Path::new("/usr"), Kind::Dir, usr_uid).unwrap();
        let inherited = unsafe { OwnedFd::from_raw_fd(libc::dup(held.as_raw_fd())) };
        assert_eq!(unsafe { libc::fcntl(inherited.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC, 0, "the copy is inheritable");
        let script = format!("for f in {} {}; do [ -e /proc/self/fd/$f ] && printf '%s ' $f; done", passed.as_raw_fd(), inherited.as_raw_fd());
        let child = spawn_with("/bin/sh", &["-c".into(), script], &[&passed], quiet()).unwrap();
        let out = String::from_utf8(child.wait_with_output().unwrap().stdout).unwrap();
        assert_eq!(out, format!("{} ", passed.as_raw_fd()), "an inherited descriptor never reaches the child");
    }

    #[test]
    fn spawn_with_refuses_a_descriptor_in_the_stdio_range() {
        // Stdin standing in for a checked descriptor numbered 0; ManuallyDrop, so it isn't closed.
        let zero = std::mem::ManuallyDrop::new(unsafe { OwnedFd::from_raw_fd(0) });
        let err = spawn_with("/bin/true", &[], &[&zero], quiet()).unwrap_err();
        assert!(err.to_string().contains("clash with stdio"), "{err}");
    }

    #[test]
    fn spawn_bwrap_names_the_descriptors_it_passes() {
        // The argv side; the hand-over itself is spawn_with's test. bwrap isn't run here.
        let plan = plans()[0].1.clone();
        let usr_uid = std::fs::metadata("/usr").unwrap().uid();
        let binds: Vec<(usize, OwnedFd)> = fds_for(&plan).into_iter().map(|(i, _)| (i, open_checked(Path::new("/usr"), Kind::Dir, usr_uid).unwrap())).collect();
        let info = open_checked(Path::new("/usr"), Kind::Dir, usr_uid).unwrap();
        let raw: Vec<(usize, i32)> = binds.iter().map(|(i, f)| (*i, f.as_raw_fd())).collect();
        let a = bwrap_args(&plan, &raw, info.as_raw_fd());
        for (_, f) in &binds {
            assert!(a.contains(&f.as_raw_fd().to_string()), "fd {} is named", f.as_raw_fd());
        }
    }

    #[test]
    #[should_panic(expected = "mount 0 has no descriptor")]
    fn bwrap_args_panics_when_a_bind_mount_has_no_descriptor() {
        let plan = plans()[0].1.clone();
        bwrap_args(&plan, &[], 9);
    }

    #[test]
    #[should_panic(expected = "has 2 descriptors")]
    fn bwrap_args_panics_when_a_bind_mount_has_two_descriptors() {
        let plan = plans()[0].1.clone();
        bwrap_args(&plan, &[(0, 7), (0, 8)], 9);
    }

    #[test]
    #[should_panic(expected = "not a bind mount")]
    fn bwrap_args_panics_when_a_descriptor_names_a_non_bind_mount() {
        let plan = plans()[0].1.clone();
        let non_bind = plan.mounts.iter().position(|m| matches!(m, Mount::Tmpfs(_) | Mount::Proc | Mount::Dev | Mount::Symlink { .. })).expect("the plan has a non-bind mount");
        bwrap_args(&plan, &[(non_bind, 7)], 9);
    }

    // --- t116: the run's own folders ---

    const CARGO_CONFIG: &str = "[source.crates-io]\nreplace-with = \"vendored-sources\"\n\n[source.vendored-sources]\ndirectory = \"/run/gshank/vendor\"\n";

    fn fresh_run() -> (tempfile::TempDir, PathBuf) {
        let d = tempfile::tempdir().unwrap();
        let run = d.path().join("run-1");
        std::fs::create_dir(&run).unwrap();
        (d, run)
    }

    #[test]
    fn make_run_dirs_creates_all_six_with_modes_and_contents() {
        let (_d, run) = fresh_run();
        let rd = make_run_dirs(&run, "test gitconfig", "test nextest").unwrap();
        for (name, p) in [("tmp", &rd.tmp), ("vendor", &rd.vendor), ("cargo-home", &rd.cargo_home)] {
            let m = std::fs::metadata(p).unwrap();
            assert!(m.is_dir(), "{name} is a folder");
            assert_eq!(m.permissions().mode() & 0o777, 0o700, "{name} mode");
        }
        for (p, name, want) in [
            (rd.cargo_home.join("config.toml"), "config.toml", CARGO_CONFIG),
            (rd.gitconfig.clone(), "gitconfig", "test gitconfig"),
            (rd.nextest_toml.clone(), "nextest.toml", "test nextest"),
        ] {
            let m = std::fs::metadata(&p).unwrap();
            assert!(m.is_file(), "{name} is a file");
            assert_eq!(m.permissions().mode() & 0o777, 0o600, "{name} mode");
            assert_eq!(std::fs::read_to_string(&p).unwrap(), want, "{name} contents");
        }
        // The folders sit in run_dir; the files where the plan expects them.
        assert_eq!(rd.tmp, run.join("tmp"));
        assert_eq!(rd.vendor, run.join("vendor"));
        assert_eq!(rd.cargo_home, run.join("cargo-home"));
        assert_eq!(rd.gitconfig, run.join("gitconfig"));
        assert_eq!(rd.nextest_toml, run.join("nextest.toml"));
    }

    #[test]
    fn make_run_dirs_refuses_planted_entries() {
        // A pre-existing `tmp`, as a folder or a symlink.
        let (_d, run) = fresh_run();
        std::fs::create_dir(run.join("tmp")).unwrap();
        assert!(make_run_dirs(&run, "g", "n").is_err(), "a pre-existing tmp folder is refused");
        let (_d, run) = fresh_run();
        std::os::unix::fs::symlink("/usr", run.join("tmp")).unwrap();
        assert!(make_run_dirs(&run, "g", "n").is_err(), "a symlinked tmp is refused");
        // A pre-existing `gitconfig` or `nextest.toml`.
        let (_d, run) = fresh_run();
        std::fs::write(run.join("gitconfig"), "planted").unwrap();
        assert!(make_run_dirs(&run, "g", "n").is_err(), "a pre-existing gitconfig is refused");
        let (_d, run) = fresh_run();
        std::fs::write(run.join("nextest.toml"), "planted").unwrap();
        assert!(make_run_dirs(&run, "g", "n").is_err(), "a pre-existing nextest.toml is refused");
        // A second call on the same run_dir.
        let (_d, run) = fresh_run();
        assert!(make_run_dirs(&run, "g", "n").is_ok());
        assert!(make_run_dirs(&run, "g", "n").is_err(), "a second call is refused");
        // A run_dir that is a symlink (or missing, or not a folder).
        let d = tempfile::tempdir().unwrap();
        let real = d.path().join("real");
        std::fs::create_dir(&real).unwrap();
        std::os::unix::fs::symlink(&real, d.path().join("run-1")).unwrap();
        assert!(make_run_dirs(d.path().join("run-1").as_path(), "g", "n").is_err(), "a symlinked run_dir is refused");
        assert!(make_run_dirs(d.path().join("nope").as_path(), "g", "n").is_err(), "a missing run_dir is refused");
        let file = d.path().join("a-file");
        std::fs::write(&file, "x").unwrap();
        assert!(make_run_dirs(&file, "g", "n").is_err(), "a run_dir that is a file is refused");
    }

    #[test]
    fn make_run_dirs_config_points_at_the_fixed_vendor_path() {
        let (_d, run) = fresh_run();
        let rd = make_run_dirs(&run, "g", "n").unwrap();
        let text = std::fs::read_to_string(rd.cargo_home.join("config.toml")).unwrap();
        assert!(text.contains(&format!("directory = \"{}\"", crate::sandbox::VENDOR)), "config points at the fixed vendor path: {text}");
    }
}
