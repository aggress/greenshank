//! The gshank build's identity, the same way gshank-server's is built (metrics.rs):
//! release builds set `GSHANK_RELEASE` and `GSHANK_COMMIT` at compile time; without them
//! this is a local build ("dev") of unknown commit. The commit is the check's cache key,
//! build part (design §1).

macro_rules! env_or {
    ($var:literal, $fallback:literal) => {
        match option_env!($var) {
            Some(v) => v,
            None => $fallback,
        }
    };
}

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const RELEASE: &str = env_or!("GSHANK_RELEASE", "dev");
pub const COMMIT: &str = env_or!("GSHANK_COMMIT", "unknown");

/// The cache key's build part: the commit when the build was given one, else the SHA-256 of
/// this binary (`exe-<hex>`). Without it every local build would be "unknown", and a pass
/// from an older gshank would count for a newer one.
pub fn build_id() -> &'static str {
    static ID: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    ID.get_or_init(|| {
        if COMMIT != "unknown" {
            return COMMIT.to_string();
        }
        use sha2::{Digest, Sha256};
        // `/proc/self/exe` is this process's own image even if the file was replaced since.
        // Unreadable, the id matches nothing, so no cache hit can be wrong.
        match std::fs::read("/proc/self/exe") {
            Ok(bytes) => format!("exe-{}", Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect::<String>()),
            Err(_) => format!("exe-unreadable-{}-{}", std::process::id(), gshank_core::time::now_ms()),
        }
    })
}

/// The `gshank --version` line: `gshank <pkg> (release <r>, commit <c>)`, plus the build id
/// when there is no commit.
pub fn version_line() -> String {
    if COMMIT == "unknown" { format!("{VERSION} (release {RELEASE}, commit {COMMIT}, build {})", build_id()) } else { format!("{VERSION} (release {RELEASE}, commit {COMMIT})") }
}
