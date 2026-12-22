//! The build's identity, for `gshank-receive --version` and the
//! `greenshank_receiver_build_info` metric. Release builds set `GSHANK_RELEASE` and
//! `GSHANK_COMMIT` at compile time; without them this is a local build ("dev") of unknown
//! commit. The same convention as the server's `gshank_build_info`.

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
