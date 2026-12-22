//! The machine-wide heavy lock. A project marked `heavy = true` in `gshank.toml`
//! takes root's heavy-lock file before its machine-wide lock, so its checks (which may use
//! a lot of memory) never run at the same time as the Windows VM.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

/// The heavy-lock file: `GSHANK_HEAVY_LOCK` for tests, else `configured` (gshank's own config,
/// `[machine] heavy_lock`, today's `/var/lib/machine-lock/heavy` when unset). It must
/// exist and be a regular file the check can read; a missing one fails the run, it is never
/// skipped. An override is said aloud by `gshank check`, so a leftover export can't quietly
/// swap root's lock.
pub fn heavy_lock_path(configured: &Path) -> PathBuf {
    std::env::var_os("GSHANK_HEAVY_LOCK").map(PathBuf::from).unwrap_or_else(|| configured.to_path_buf())
}

/// Open the heavy-lock file read-only and prove it is a regular file, following no link.
/// Refused (not created) when it is missing, a link, a directory or anything else.
pub fn open_heavy_file(path: &Path) -> Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    // Read-only (the lock is a flock, not a write), close-on-exec (a build child must not
    // inherit and hold it), no following of a link, and non-blocking so a named pipe can't
    // hang the open; the type is then checked on what was actually opened.
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("heavy lock missing: {}", path.display()))?;
    if !f.metadata().with_context(|| format!("heavy lock missing: {}", path.display()))?.is_file() {
        bail!("heavy lock missing: {} (it must be a regular file)", path.display());
    }
    Ok(f)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn tmp() -> (tempfile::TempDir, PathBuf) {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("heavy");
        (d, p)
    }

    #[test]
    fn a_missing_file_is_refused_with_the_path_named() {
        let (_d, p) = tmp();
        let e = open_heavy_file(&p).unwrap_err().to_string();
        assert!(e.contains("heavy lock missing"), "{e}");
        assert!(e.contains("heavy"), "{e}");
        assert!(!p.exists(), "refusing a missing file must not create it");
    }

    #[test]
    fn a_regular_file_opens_read_only() {
        let (_d, p) = tmp();
        std::fs::write(&p, "").unwrap();
        let f = open_heavy_file(&p).unwrap();
        assert!(f.metadata().unwrap().is_file());
    }

    #[test]
    fn a_directory_is_refused() {
        let (d, p) = tmp();
        std::fs::create_dir(&p).unwrap();
        let e = open_heavy_file(&p).unwrap_err().to_string();
        assert!(e.contains("heavy lock missing"), "{e}");
        let _ = d;
    }

    #[test]
    fn a_symlink_is_refused_not_followed() {
        let (d, p) = tmp();
        let real = d.path().join("real");
        std::fs::write(&real, "").unwrap();
        std::os::unix::fs::symlink(&real, &p).unwrap();
        let e = open_heavy_file(&p).unwrap_err().to_string();
        assert!(e.contains("heavy lock missing"), "{e}");
        // The target is left alone and the link still points at it.
        assert!(real.is_file());
    }

    #[test]
    fn a_named_pipe_is_refused_without_blocking() {
        let (d, p) = tmp();
        // An O_RDONLY open of a fifo blocks until a writer arrives; we must refuse at once.
        let c = std::ffi::CString::new(p.as_os_str().to_str().unwrap()).unwrap();
        // SAFETY: c is a valid NUL-terminated path and outlives the call.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let e = open_heavy_file(&p).unwrap_err().to_string();
        assert!(e.contains("heavy lock missing"), "{e}");
        let _ = d;
    }

    #[test]
    fn the_path_env_var_overrides_the_default() {
        let (_d, p) = tmp();
        // SAFETY: the test process owns this variable and no other test here touches it.
        unsafe { std::env::set_var("GSHANK_HEAVY_LOCK", &p) };
        assert_eq!(heavy_lock_path(Path::new("/var/lib/machine-lock/heavy")), p);
        // SAFETY: as above.
        unsafe { std::env::remove_var("GSHANK_HEAVY_LOCK") };
        assert_eq!(heavy_lock_path(Path::new("/var/lib/machine-lock/heavy")), PathBuf::from("/var/lib/machine-lock/heavy"));
        let _ = _d;
    }

    #[test]
    fn an_unreadable_file_is_refused() {
        let (_d, p) = tmp();
        std::fs::write(&p, "").unwrap();
        // chmod 000: this test runs as a non-root user, so the open below is EACCES.
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o000)).unwrap();
        let r = open_heavy_file(&p);
        let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600));
        assert!(r.is_err(), "an unreadable lock file must fail the run, not be skipped");
    }
}
