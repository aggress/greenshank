//! Upstream GPG signatures for fetched files (deploy-model §2 "Fetched").
//!
//! Where upstream signs its checksums file (Authelia publishes a GPG-signed
//! `*-checksums.sha256`), a `[[release.fetch]]` entry names that file, its detached
//! signature, and the name of the key that signed it. The key and its path come from the
//! server's own settings (`[build] fetch_keys`), never from the repo, so a repo cannot pin
//! a tampered file's hash under its own key. The server verifies the signature with
//! `gpgv` against the keyring and requires the signed file's entry for the downloaded file
//! to equal the release's pinned sha256.

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};

/// The time limit for one gpgv run.
pub const GPGV_TIMEOUT_S: u64 = 60;

/// The most bytes kept from gpgv's status output (everything after is read away and
/// thrown away, as is the normal stderr output).
const MAX_STATUS: usize = 64 * 1024;

/// Verify the detached signature `sig` over `checksums` with `gpgv` and the server's own
/// `keyring`. Never the server's environment or HOME: `gpgv` only, the explicit keyring,
/// a cleared environment with `LC_ALL=C`, a time limit, and capped output. A signature
/// passes only when gpgv exits 0 **and** prints a `[GNUPG:] VALIDSIG` status line: the
/// human-readable "Good signature" text alone is not proof (a wrapper could print it).
pub fn verify_signature(keyring: &Path, sig: &Path, checksums: &Path) -> Result<()> {
    let mut cmd = Command::new("/usr/bin/gpgv");
    cmd.args(["--status-fd", "1", "--keyring"])
        .arg(keyring)
        .arg(sig)
        .arg(checksums)
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().with_context(|| format!("cannot start gpgv to check {}", checksums.display()))?;
    let out_pipe = child.stdout.take().expect("stdout was set to piped at spawn");
    let err_pipe = child.stderr.take().expect("stderr was set to piped at spawn");
    let out = std::thread::spawn(move || read_capped(out_pipe, MAX_STATUS));
    let err = std::thread::spawn(move || read_capped(err_pipe, 16 * 1024));
    // A plain gpgv run over a small keyring is a few milliseconds; the limit only guards
    // against a hung child.
    let deadline = Instant::now() + Duration::from_secs(GPGV_TIMEOUT_S);
    let status = loop {
        if let Some(s) = child.try_wait()? {
            break s;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            out.join().ok();
            err.join().ok();
            bail!("gpgv timed out after {GPGV_TIMEOUT_S} s checking {}", checksums.display());
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let status_out = out.join().unwrap_or_default();
    let stderr = err.join().unwrap_or_default();
    let status_out = String::from_utf8_lossy(&status_out);
    let valid = status_out.lines().any(|l| l.starts_with("[GNUPG:] VALIDSIG"));
    if !status.success() || !valid {
        let why = String::from_utf8_lossy(&stderr).lines().last().unwrap_or("gpgv said nothing").trim().to_string();
        bail!("gpgv refused the signature on {} (exit {}, {why})", checksums.display(), status.code().unwrap_or(-1));
    }
    Ok(())
}

/// Read a pipe to end-of-file, keeping at most `cap` bytes: everything after the cap is
/// still read (so the writer can never block) but thrown away.
fn read_capped(mut r: impl std::io::Read, cap: usize) -> Vec<u8> {
    let mut kept = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match std::io::Read::read(&mut r, &mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if kept.len() < cap {
                    kept.extend_from_slice(&buf[..n.min(cap - kept.len())]);
                }
            }
        }
    }
    kept
}

/// Find the sha256 of `name` in a sha256sum-style file: lines of `<hex>  <name>` or
/// `<hex> *<name>` (the star marks a file hashed in binary mode). Lines that are empty,
/// comments, or have no usable hex name are skipped. Refused when the name is missing or
/// appears more than once: a file that lists a name twice is not a trustworthy source.
/// The answer is lowercase.
pub fn checksum_hash(checksums: &str, name: &str) -> Result<String> {
    let mut found: Option<String> = None;
    let mut twice = false;
    for line in checksums.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut it = line.split_whitespace();
        let (Some(hex), Some(entry)) = (it.next(), it.next()) else {
            continue;
        };
        let entry = entry.strip_prefix('*').unwrap_or(entry);
        if entry != name {
            continue;
        }
        if hex.len() != 64 || hex.bytes().any(|b| !b.is_ascii_hexdigit()) {
            continue;
        }
        if found.is_some() {
            twice = true;
        }
        found.get_or_insert_with(|| hex.to_ascii_lowercase());
    }
    if twice {
        bail!("the checksums file lists {name} more than once");
    }
    found.ok_or_else(|| anyhow::anyhow!("the checksums file has no entry for {name}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::path::PathBuf;

    const HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    /// A throwaway ed25519 signing key, its public keyring, a checksums file and its
    /// detached signature, all in one tempdir that dies with the test.
    struct Gpg {
        // Before `dir`: the agent is stopped while its home still exists.
        _agent: Agent,
        dir: tempfile::TempDir,
        keyring: PathBuf,
        checksums: PathBuf,
        sig: PathBuf,
    }

    /// gpg starts a `gpg-agent` for a custom home, with its sockets under `/run/user`: stopped
    /// when the test is done, even if it panics, so none outlives the test.
    struct Agent(PathBuf);

    impl Drop for Agent {
        fn drop(&mut self) {
            let _ = Command::new("gpgconf").arg("--homedir").arg(&self.0).args(["--kill", "gpg-agent"]).stdout(Stdio::null()).stderr(Stdio::null()).status();
        }
    }

    impl Gpg {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let home = dir.path().join("h");
            std::fs::create_dir_all(&home).unwrap();
            let agent = Agent(home.clone());
            let script = "%no-protection\nKey-Type: EDDSA\nKey-Curve: Ed25519\nName-Real: gshank test\nKey-Usage: sign\n%commit\n";
            let mut child =
                Command::new("gpg").arg("--homedir").arg(&home).args(["--batch", "--gen-key"]).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
            child.stdin.take().unwrap().write_all(script.as_bytes()).unwrap();
            drop(child.stdin.take());
            assert!(child.wait().unwrap().success());
            let keyring = dir.path().join("pubring.gpg");
            let out = Command::new("gpg").arg("--homedir").arg(&home).args(["--batch", "--export"]).output().unwrap();
            assert!(out.status.success());
            std::fs::write(&keyring, out.stdout).unwrap();
            let checksums = dir.path().join("checksums.sha256");
            std::fs::write(&checksums, format!("{HEX}  checksums.sha256\n")).unwrap();
            let sig = dir.path().join("checksums.sha256.sig");
            let out = Command::new("gpg").arg("--homedir").arg(&home).args(["--batch", "--yes", "--detach-sign"]).arg(&checksums).output().unwrap();
            assert!(out.status.success(), "signing: {}", String::from_utf8_lossy(&out.stderr));
            assert!(sig.exists());
            Self { _agent: agent, dir, keyring, checksums, sig }
        }
    }

    #[test]
    fn a_valid_signature_passes() {
        let g = Gpg::new();
        verify_signature(&g.keyring, &g.sig, &g.checksums).unwrap();
    }

    #[test]
    fn a_tampered_file_is_refused_with_the_reason() {
        let g = Gpg::new();
        std::fs::write(&g.checksums, b"not the signed bytes\n").unwrap();
        let e = verify_signature(&g.keyring, &g.sig, &g.checksums).unwrap_err().to_string();
        assert!(e.contains("gpgv refused the signature"), "{e}");
        assert!(e.contains("BAD signature"), "{e}");
    }

    #[test]
    fn a_keyring_missing_the_key_refuses() {
        let g = Gpg::new();
        let empty = g.dir.path().join("empty.gpg");
        std::fs::write(&empty, b"").unwrap();
        let e = verify_signature(&empty, &g.sig, &g.checksums).unwrap_err().to_string();
        assert!(e.contains("gpgv refused the signature"), "{e}");
        assert!(e.contains("No public key"), "{e}");
    }

    #[test]
    fn a_star_marks_binary_mode_and_the_answer_is_lowercase() {
        assert_eq!(checksum_hash(&format!("{HEX}  app.tar"), "app.tar").unwrap(), HEX);
        assert_eq!(checksum_hash(&format!("{HEX} *app.tar"), "app.tar").unwrap(), HEX);
        assert_eq!(checksum_hash(&format!("{} *app.tar", HEX.to_uppercase()), "app.tar").unwrap(), HEX);
    }

    #[test]
    fn comments_blank_lines_and_unusable_hex_are_skipped() {
        let cs = format!("# a comment\n\n   \n{HEX}\nshort  app.tar\n\"{}\"  app.tar\n{HEX}  app.tar\n", "g".repeat(64));
        assert_eq!(checksum_hash(&cs, "app.tar").unwrap(), HEX);
    }

    #[test]
    fn a_missing_name_is_refused_by_name() {
        let e = checksum_hash(&format!("{HEX}  other"), "app.tar").unwrap_err().to_string();
        assert_eq!(e, "the checksums file has no entry for app.tar");
    }

    #[test]
    fn a_name_listed_twice_is_refused_even_when_the_hashes_agree() {
        let cs = format!("{HEX}  app.tar\n{HEX} *app.tar\n");
        let e = checksum_hash(&cs, "app.tar").unwrap_err().to_string();
        assert_eq!(e, "the checksums file lists app.tar more than once");
    }

    #[test]
    fn a_line_without_usable_hex_does_not_count_as_a_listing() {
        let cs = format!("short  app.tar\n{HEX}  app.tar\n");
        assert_eq!(checksum_hash(&cs, "app.tar").unwrap(), HEX);
    }
}
