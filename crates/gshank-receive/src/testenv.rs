//! What a test may skip when the sandbox it runs in forbids it: only the exact
//! call the test needs, refused with EPERM, and never under `gshank check`.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

/// Make `path` (a scratch file the test owns) `mode`, which has the setuid or setgid bit.
/// Returns false when it is set; true, after saying so, when the sandbox refuses it with
/// EPERM (systemd's RestrictSUIDSGID=, as in a release build's test step). Any other error,
/// or a refusal under `gshank check`, fails the test.
pub fn setuid_refused(path: &Path, mode: u32) -> bool {
    match std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)) {
        Ok(()) => false,
        Err(e) if e.raw_os_error() == Some(libc::EPERM) => {
            assert!(!in_check(), "gshank check must run every test: setuid was refused (EPERM)");
            say("SKIPPED: setuid refused by the sandbox (EPERM)");
            true
        }
        Err(e) => panic!("cannot make {} mode {mode:o}: {e}", path.display()),
    }
}

/// Inside a `gshank check` step, sandboxed or not; a release build sets neither.
pub fn in_check() -> bool {
    std::env::var_os("GSHANK_STEP").is_some() || std::env::var("GSHANK_RELEASE").as_deref() == Ok("check")
}

/// Straight to stderr: `cargo test` captures `eprintln!` from a passing test, not this.
pub fn say(line: &str) {
    use std::io::Write;
    let _ = writeln!(std::io::stderr(), "{line}");
}
