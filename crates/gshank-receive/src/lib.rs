//! `gshank-receive`: the part of Greenshank that runs on each deploy target.
//!
//! It trusts only its own root-owned settings (`envs.toml`) and its own state. Everything
//! that arrives over ssh (the statement, the artifact) is checked against those before
//! anything changes. `accept_deploy` is the one way in: freeze, state, every check, the
//! passkey for gated envs, then the sequence number is recorded.

pub mod addedkeys;
pub mod apply;
pub mod applyroot;
pub mod buildinfo;
pub mod checks;
pub mod gate;
pub mod helper;
pub mod hookcmd;
pub mod modulecheck;
pub mod moduleenv;
pub mod nginxproc;
/// The passkey check, now its own crate; kept at this path for callers.
pub use gshank_passkey as passkey;
pub mod privileged;
pub mod quiet;
pub mod rootinstall;
pub mod rootkinds;
pub mod rootnginx;
pub mod rootstep;
pub mod roottmp;
pub mod seal;
pub mod serve;
pub mod settings;
pub mod snapshot;
pub mod state;
pub mod unpack;

#[cfg(test)]
mod testenv;

pub use checks::{Target, accept_deploy, frozen};
pub use settings::{EnvSettings, Settings};
pub use state::EnvState;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused(pub String);

/// The largest live root file `root-install` keeps a copy of before replacing it.
pub const ROOT_FILE_KEEP_MAX: u64 = 4 << 20;

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "refused: {}", self.0)
    }
}

impl std::error::Error for Refused {}

impl From<gshank_passkey::Refused> for Refused {
    fn from(e: gshank_passkey::Refused) -> Self {
        Refused(e.0)
    }
}

pub(crate) fn refuse<T>(msg: impl Into<String>) -> Result<T, Refused> {
    Err(Refused(msg.into()))
}

/// Run a command, keeping at most `cap` bytes of each of its stdout and stderr. The rest is
/// read and thrown away, so a chatty script can neither fill memory nor block on a full pipe.
pub fn run_capped(cmd: &mut std::process::Command, cap: u64) -> std::io::Result<(std::process::ExitStatus, String, String)> {
    run_capped_with(cmd, cap, None)
}

/// [`run_capped`], with `input` written to the program's stdin (then closed).
pub fn run_capped_with(cmd: &mut std::process::Command, cap: u64, input: Option<&[u8]>) -> std::io::Result<(std::process::ExitStatus, String, String)> {
    use std::io::Read;
    use std::process::Stdio;
    fn slurp(r: impl Read, cap: u64) -> String {
        let mut r = r;
        let mut kept = Vec::new();
        let _ = (&mut r).take(cap).read_to_end(&mut kept);
        let _ = std::io::copy(&mut r, &mut std::io::sink());
        String::from_utf8_lossy(&kept).into_owned()
    }
    let mut child = cmd.stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() }).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
    if let (Some(i), Some(mut w)) = (input, child.stdin.take()) {
        use std::io::Write;
        // Small (a statement and an approval): written whole before reading, then closed.
        let _ = w.write_all(i);
    }
    let err = child.stderr.take().expect("piped");
    let t = std::thread::spawn(move || slurp(err, cap));
    let out = slurp(child.stdout.take().expect("piped"), cap);
    let status = child.wait()?;
    Ok((status, out, t.join().unwrap_or_default()))
}
