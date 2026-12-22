//! `gshank hook install` and `gshank hook status` (docs/push-checks.md §1, Install).
//! The hook is three lines: it execs the root-owned gshank, so no PATH is involved.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};

use crate::git::Refusal;

/// The gshank the installed hook execs. Root-owned, so no PATH lookup.
pub const DEFAULT_EXE: &str = "/usr/local/bin/gshank";

/// The hook's body for a given executable, exactly three lines.
pub fn hook_body(exe: &str) -> String {
    format!("#!/bin/sh\nexec {exe} hook pre-push \"$@\"\n")
}

/// Where git looks for the pre-push hook, from the repo at `dir`: the common
/// dir's `hooks/pre-push`, resolved to an absolute path, so a linked worktree
/// reports the same place as its main clone.
///
/// Refuses if `core.hooksPath` is set anywhere, naming where.
pub fn hook_path(dir: &Path) -> Result<PathBuf> {
    if let Some(origin) = hooks_path_origins(dir)?.into_iter().next() {
        return Err(Refusal(format!("core.hooksPath is set ({origin}); clear it first")).into());
    }
    // `rev-parse --git-path hooks/pre-push` would report this call's own
    // `-c core.hooksPath=/dev/null` override (git.rs's `git`); with no user hooksPath
    // (refused above), the hook is in the common dir's hooks folder.
    let out = git(dir).args(["rev-parse", "--git-common-dir"]).output().context("run git rev-parse")?;
    if !out.status.success() {
        bail!("git rev-parse failed: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
    // Neither the hook nor its folder need exist yet (`git init --template=` makes no hooks
    // folder), so make the common dir absolute without requiring it to exist.
    let common = if Path::new(&raw).is_absolute() { PathBuf::from(raw) } else { dir.join(raw) };
    Ok(common.join("hooks").join("pre-push"))
}

/// Every `core.hooksPath` git sees, as "origin: value" lines, from the repo at `dir`.
pub fn hooks_path_origins(dir: &Path) -> Result<Vec<String>> {
    // `git` (git.rs) hides the user and system config (snapshot safety); this query
    // reports them, so read them. It must not carry gshank's own `-c` overrides, or the
    // query would report its own setting instead of the user's.
    let mut c = crate::git::git_config_query(dir);
    c.env_remove("GIT_CONFIG_GLOBAL").env("GIT_CONFIG_NOSYSTEM", "0");
    c.args(["config", "--show-origin", "--get-all", "core.hooksPath"]);
    let out = c.output().context("run git config")?;
    // Exit 1 means "not set"; anything else is a real error.
    if !(out.status.success() || out.status.code() == Some(1)) {
        bail!("git config failed: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    let mut lines = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if let Some((origin, key_value)) = line.split_once('\t') {
            lines.push(format!("{origin}: {key_value}"));
        }
    }
    Ok(lines)
}

/// Write the hook at its git path, mode 0755. An identical existing hook is
/// fine (returns `None`); a different one is refused, showing its first line.
/// Returns the path written on a fresh install.
pub fn install(dir: &Path, exe: &str) -> Result<Option<PathBuf>> {
    let path = hook_path(dir)?;
    let folder = path.parent().context("the hook path has no folder")?;
    if !folder.exists() {
        fs::create_dir(folder).with_context(|| format!("create {}", folder.display()))?;
        // The umask may have cleared bits of the mode git expects.
        fs::set_permissions(folder, fs::Permissions::from_mode(0o755)).with_context(|| format!("set mode 0755 on {}", folder.display()))?;
    }
    let body = hook_body(exe);
    if let Ok(old) = fs::read(&path) {
        if old.as_slice() != body.as_bytes() {
            let first = String::from_utf8_lossy(&old).lines().next().unwrap_or("").to_string();
            return Err(Refusal(format!("a different hook is already at {}: {first}", path.display())).into());
        }
        // Git skips a hook that isn't executable: put the mode back (on the file itself,
        // never through a link).
        if let Ok(m) = fs::symlink_metadata(&path)
            && m.is_file()
            && m.permissions().mode() & 0o111 != 0o111
        {
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).with_context(|| format!("set mode 0755 on {}", path.display()))?;
        }
        return Ok(None); // already there and current
    }
    // create_new never follows a link: a dangling one at the hook's path is refused, not
    // written through.
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o755).open(&path).with_context(|| format!("create {}", path.display()))?;
    f.write_all(body.as_bytes()).with_context(|| format!("write {}", path.display()))?;
    // The umask may have cleared bits of the mode asked for.
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).with_context(|| format!("set mode 0755 on {}", path.display()))?;
    Ok(Some(path))
}

/// What `hook status` reports: the hook's state, any `core.hooksPath`, and the server socket.
#[derive(Debug)]
pub struct Status {
    /// `Ok(())`: installed and current; `Err(String)`: missing or different, with the reason.
    pub hook: std::result::Result<(), String>,
    /// `Some(lines)`: `core.hooksPath` is set, naming where; `None`: not set.
    pub hooks_path: Option<Vec<String>>,
    /// Whether this session can reach the server, and if so as whom.
    pub server: crate::client::ServerStatus,
}

/// A `core.hooksPath` set through git's environment in this shell, which `git config` run
/// without the caller's `GIT_*` can't see.
fn hooks_path_in_env(vars: impl Iterator<Item = (std::ffi::OsString, std::ffi::OsString)>) -> Vec<String> {
    vars.filter_map(|(k, v)| {
        let (k, v) = (k.to_string_lossy().into_owned(), v.to_string_lossy().to_ascii_lowercase());
        let hit = (k == "GIT_CONFIG_PARAMETERS" && v.contains("hookspath")) || (k.starts_with("GIT_CONFIG_KEY_") && v == "core.hookspath");
        hit.then(|| format!("environment: {k}"))
    })
    .collect()
}

pub fn status(dir: &Path, exe: &str) -> Result<Status> {
    let mut origins = hooks_path_origins(dir)?;
    origins.extend(hooks_path_in_env(std::env::vars_os()));
    let hooks_path = (!origins.is_empty()).then_some(origins);
    let hook = match hook_path(dir) {
        Ok(path) => match fs::read(&path) {
            // Git skips a hook that isn't executable, silently.
            Ok(old) if old.as_slice() == hook_body(exe).as_bytes() => match fs::metadata(&path) {
                Ok(m) if m.permissions().mode() & 0o111 == 0o111 => Ok(()),
                // install fixes the file itself, never one a link points to.
                _ if fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_symlink()) => {
                    Err(format!("not executable, so git skips it: {} is a link to a file that isn't executable", path.display()))
                }
                _ => Err(format!("not executable, so git skips it: {} (gshank hook install fixes it)", path.display())),
            },
            Ok(old) => {
                let first = String::from_utf8_lossy(&old).lines().next().unwrap_or("").to_string();
                Err(format!("different at {}: {first}", path.display()))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(format!("missing: {}", path.display())),
            Err(e) => return Err(e.into()),
        },
        // `core.hooksPath` set: `hook_path` refused; the hook state is then unknown.
        Err(e) if e.downcast_ref::<Refusal>().is_some() => Err(format!("unknown: {e}")),
        Err(e) => return Err(e),
    };
    Ok(Status { hook, hooks_path, server: crate::client::whoami() })
}

/// A git call in the repo at `dir`: `git.rs`'s `git`, which removes every `GIT_*`
/// variable of the caller first, so the hook sees the repo as git itself does.
fn git(dir: &Path) -> Command {
    crate::git::git(dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sh(dir: &Path, args: &[&str]) {
        let st = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@t")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@t")
            .output()
            .unwrap();
        assert!(st.status.success(), "{:?}", String::from_utf8_lossy(&st.stderr));
    }

    fn repo() -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        sh(d.path(), &["init", "-q", "-b", "main"]);
        std::fs::write(d.path().join("a.txt"), "one\n").unwrap();
        sh(d.path(), &["add", "-A"]);
        sh(d.path(), &["commit", "-q", "-m", "first"]);
        d
    }

    #[test]
    fn install_writes_the_three_line_hook_at_gits_path() -> Result<()> {
        let r = repo();
        let path = r.path().join(".git/hooks/pre-push");
        let written = install(r.path(), "/fake/gshank").unwrap().context("a fresh install")?;
        assert_eq!(written, path);
        let body = std::fs::read_to_string(&path).unwrap();
        assert_eq!(body, "#!/bin/sh\nexec /fake/gshank hook pre-push \"$@\"\n");
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o755);
        // A second install of the same hook is fine and changes nothing.
        assert!(install(r.path(), "/fake/gshank").unwrap().is_none(), "an identical hook stays");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), body);
        Ok(())
    }

    #[test]
    fn a_linked_worktree_reports_the_same_path_as_its_main_clone() {
        let r = repo();
        // Inside the clone's own folder (its parent is shared by parallel tests).
        let wt = r.path().join("wt");
        sh(r.path(), &["worktree", "add", "-q", wt.to_str().unwrap()]);
        assert_eq!(hook_path(r.path()).unwrap(), hook_path(&wt).unwrap());
        // And installing from the worktree lands the hook in the main clone.
        install(&wt, "/fake/gshank").unwrap();
        assert!(r.path().join(".git/hooks/pre-push").exists());
    }

    #[test]
    fn a_different_existing_hook_is_refused_showing_its_first_line() {
        let r = repo();
        let path = r.path().join(".git/hooks/pre-push");
        std::fs::write(&path, "#!/bin/sh\necho old hook\n").unwrap();
        let e = install(r.path(), "/fake/gshank").unwrap_err().to_string();
        // The refusal names the path and shows the existing hook's first line.
        assert!(e.contains("already at") && e.trim_end().ends_with("#!/bin/sh"), "{e}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "#!/bin/sh\necho old hook\n");
    }

    #[test]
    fn a_hooks_folder_that_is_a_link_is_followed_and_a_dead_one_is_an_error() -> Result<()> {
        // A .git/hooks that is a link into a real directory: install goes through it. The
        // hook's text is fixed by the server, so this is pinned as behaviour, not a hole.
        let r = repo();
        let target = r.path().join("elsewhere");
        std::fs::create_dir(&target).unwrap();
        std::fs::remove_dir_all(r.path().join(".git/hooks")).unwrap(); // git leaves sample hooks inside
        std::os::unix::fs::symlink(&target, r.path().join(".git/hooks")).unwrap();
        let written = install(r.path(), "/fake/gshank").unwrap().context("install through the link")?;
        assert_eq!(written, r.path().join(".git/hooks/pre-push"), "the reported path stays inside the repo");
        assert_eq!(std::fs::read_to_string(target.join("pre-push")).unwrap(), "#!/bin/sh\nexec /fake/gshank hook pre-push \"$@\"\n");
        // A link to nowhere is an error, and nothing is created where it points.
        let r2 = repo();
        let nowhere = r2.path().join("nope");
        std::fs::remove_dir_all(r2.path().join(".git/hooks")).unwrap();
        std::os::unix::fs::symlink(&nowhere, r2.path().join(".git/hooks")).unwrap();
        assert!(install(r2.path(), "/fake/gshank").is_err(), "a dead hooks folder link");
        assert!(!nowhere.exists(), "the link's target was created");
        Ok(())
    }

    #[test]
    fn a_hook_that_lost_its_executable_bit_is_reported_and_fixed() {
        let r = repo();
        let path = r.path().join(".git/hooks/pre-push");
        install(r.path(), "/fake/gshank").unwrap();
        std::fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        // git skips a non-executable hook: status must say the hook is not usable...
        let s = status(r.path(), "/fake/gshank").unwrap();
        assert!(s.hook.is_err(), "status must report the missing executable bit: {s:?}");
        // ...and install, which promises mode 0755, must restore it.
        install(r.path(), "/fake/gshank").unwrap();
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o755);
    }

    #[test]
    fn a_linked_hook_is_reported_as_a_link_and_never_chmodded_through() {
        let r = repo();
        let link = r.path().join(".git/hooks/pre-push");
        let target = r.path().join("hook-body");
        std::fs::write(&target, hook_body("/fake/gshank")).unwrap();
        std::fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        // git skips it (its target is not executable): status names the link, not the fix.
        let e = status(r.path(), "/fake/gshank").unwrap().hook.unwrap_err();
        assert!(e.contains("is a link to a file that isn't executable"), "{e}");
        assert!(!e.contains("gshank hook install fixes it"), "{e}");
        // install's job is to restore the executable bit, but never through a link.
        assert!(install(r.path(), "/fake/gshank").unwrap().is_none());
        assert!(fs::symlink_metadata(&link).unwrap().file_type().is_symlink(), "install replaced the link");
        assert_eq!(fs::metadata(&target).unwrap().permissions().mode() & 0o777, 0o644, "install chmodded the link's target");
        // The same link to an executable file is current.
        std::fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(status(r.path(), "/fake/gshank").unwrap().hook.is_ok());
    }

    #[test]
    fn a_dangling_link_at_the_hook_path_is_not_written_through() {
        let r = repo();
        let outside = r.path().join("outside");
        std::os::unix::fs::symlink(&outside, r.path().join(".git/hooks/pre-push")).unwrap();
        assert!(install(r.path(), "/fake/gshank").is_err());
        assert!(!outside.exists(), "the link's target was created");
    }

    #[test]
    fn a_clone_without_a_hooks_folder_gets_one() {
        let r = repo();
        std::fs::remove_dir_all(r.path().join(".git/hooks")).unwrap();
        // Status only reads: it reports the hook missing and leaves the folder alone.
        assert!(status(r.path(), "/fake/gshank").unwrap().hook.unwrap_err().starts_with("missing"));
        assert!(!r.path().join(".git/hooks").exists(), "status made the hooks folder");
        install(r.path(), "/fake/gshank").unwrap();
        assert!(r.path().join(".git/hooks/pre-push").is_file());
        assert_eq!(std::fs::metadata(r.path().join(".git/hooks")).unwrap().permissions().mode() & 0o777, 0o755);
    }

    #[test]
    fn a_folder_that_is_not_a_repo_is_an_error_not_a_refusal() {
        let none = tempfile::tempdir().unwrap();
        // The documented refusal is for `core.hooksPath`; a non-repo is an ordinary error.
        let e = hook_path(none.path()).unwrap_err();
        assert!(e.downcast_ref::<Refusal>().is_none(), "{e}");
        assert!(status(none.path(), "/fake/gshank").is_err());
    }

    #[test]
    fn the_hooks_path_env_match_is_case_insensitive() {
        let env = |pairs: &[(&str, &str)]| hooks_path_in_env(pairs.iter().map(|(k, v)| (k.into(), v.into())).collect::<Vec<_>>().into_iter());
        assert_eq!(env(&[("GIT_CONFIG_KEY_0", "core.hookspath")]), vec!["environment: GIT_CONFIG_KEY_0"]);
        assert_eq!(env(&[("GIT_CONFIG_PARAMETERS", "'Core.HooksPath'='/dev/null'")]), vec!["environment: GIT_CONFIG_PARAMETERS"]);
    }

    #[test]
    fn a_hooks_path_set_through_the_environment_is_reported() {
        let env = |pairs: &[(&str, &str)]| hooks_path_in_env(pairs.iter().map(|(k, v)| (k.into(), v.into())).collect::<Vec<_>>().into_iter());
        assert_eq!(env(&[("GIT_CONFIG_COUNT", "1"), ("GIT_CONFIG_KEY_0", "core.hooksPath"), ("GIT_CONFIG_VALUE_0", "/dev/null")]), vec!["environment: GIT_CONFIG_KEY_0"]);
        assert_eq!(env(&[("GIT_CONFIG_PARAMETERS", "'core.hooksPath'='/dev/null'")]), vec!["environment: GIT_CONFIG_PARAMETERS"]);
        assert!(env(&[("GIT_CONFIG_KEY_0", "user.name"), ("HOME", "/x")]).is_empty());
    }

    #[test]
    fn core_hooks_path_is_refused_naming_where() {
        let r = repo();
        sh(r.path(), &["config", "core.hooksPath", "/tmp/elsewhere"]);
        let e = install(r.path(), "/fake/gshank").unwrap_err().to_string();
        assert!(e.contains("core.hooksPath is set") && e.contains(".git/config"), "{e}");
        // Status reports it with its origin, and the hook is unknown.
        let s = status(r.path(), "/fake/gshank").unwrap();
        assert!(s.hooks_path.as_ref().unwrap().first().unwrap().contains(".git/config"));
        assert!(s.hook.as_ref().unwrap_err().contains("core.hooksPath"));
    }

    #[test]
    fn status_reports_missing_current_and_different() {
        let r = repo();
        let s = status(r.path(), "/fake/gshank").unwrap();
        assert!(s.hook.as_ref().unwrap_err().starts_with("missing:"), "{s:?}");
        assert!(s.hooks_path.is_none());

        install(r.path(), "/fake/gshank").unwrap();
        let s = status(r.path(), "/fake/gshank").unwrap();
        assert!(s.hook.is_ok(), "{s:?}");

        // A hook written for another executable is different, not current.
        let s = status(r.path(), "/other/gshank").unwrap();
        assert!(s.hook.as_ref().unwrap_err().starts_with("different at "), "{s:?}");
    }

    /// The three cases `hook status` reports for the server socket, each with a fake
    /// socket in a temp dir via `GSHANK_SOCKET`. One function, so the env var is set
    /// sequentially and no other test races it.
    #[test]
    fn hook_status_server_socket_reports_three_cases() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixListener;

        let d = tempfile::tempdir().unwrap();

        // 1. A server that answers `whoami`.
        let sock = d.path().join("cli.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                // Drain the whole request (its headers end at CRLF CRLF, and it has no body) before
                // replying: closing a socket with unread data makes the kernel send a reset, which
                // would make the client's read fail.
                let mut buf = Vec::new();
                let mut tmp = [0u8; 1024];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n".as_slice()) {
                    match s.read(&mut tmp) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    }
                }
                let body = "{\"user\":\"tester\",\"role\":\"owner\"}";
                let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            }
        });
        // Let the server thread reach `accept` before the client connects, so the case
        // does not depend on scheduling.
        std::thread::sleep(std::time::Duration::from_millis(50));
        let _env = crate::client::SOCKET_ENV.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: tests that set GSHANK_SOCKET hold SOCKET_ENV; this is the only caller of whoami.
        unsafe { std::env::set_var("GSHANK_SOCKET", &sock) };
        assert_eq!(crate::client::whoami(), crate::client::ServerStatus::AnswersAs("tester".into()));

        // 2. The socket is there, but this session can't connect (mode 000, non-root).
        let sock2 = d.path().join("locked.sock");
        let _l2 = UnixListener::bind(&sock2).unwrap();
        std::fs::set_permissions(&sock2, std::os::unix::fs::PermissionsExt::from_mode(0o000)).unwrap();
        // SAFETY: as above.
        unsafe { std::env::set_var("GSHANK_SOCKET", &sock2) };
        assert_eq!(crate::client::whoami(), crate::client::ServerStatus::PermissionDenied(sock2.clone()));

        // 3. No server at the socket.
        let sock3 = d.path().join("absent.sock");
        // SAFETY: as above.
        unsafe { std::env::set_var("GSHANK_SOCKET", &sock3) };
        assert_eq!(crate::client::whoami(), crate::client::ServerStatus::NotRunning(sock3.clone()));

        // SAFETY: as above.
        unsafe { std::env::remove_var("GSHANK_SOCKET") };
    }
}
