//! `gshank build <n> --save <file>` (`docs/artifact-fetch.md`): a project's own build's
//! artifact, streamed from the server and checked against the build's record before it is
//! kept. Nothing is buffered whole; a file that doesn't match is never left behind.

use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use sha2::Digest;

/// The server's own cap on an artifact (gshank-server's `build::MAX_ARTIFACT`).
const MAX: u64 = 1 << 30;
/// No byte for this long ends the download.
const IDLE: Duration = Duration::from_secs(60);
/// Nor may it take longer than this in all.
const TOTAL: Duration = Duration::from_secs(30 * 60);

/// What the build's record says the artifact is.
pub struct Want {
    pub blake3: String,
    pub sha256: String,
}

/// Fetch build `id`'s artifact into `dest`. Returns its size.
pub fn save(id: i64, dest: &Path, want: &Want) -> Result<u64> {
    if std::fs::symlink_metadata(dest).is_ok() {
        bail!("{} already exists; give a new file name", dest.display());
    }
    let mut stream = open(&format!("GET /v1/builds/{id}/artifact HTTP/1.1\r\nHost: gshank\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"))?;
    let r = receive(&mut stream, dest, want).with_context(|| format!("build {id}"));
    match (stream.finish(), r) {
        (Some(why), Err(e)) => Err(e.context(why)),
        (_, r) => r,
    }
}

/// Read the server's reply from `r` and keep its body at `dest` only if it is whole and is the
/// artifact `want` names.
pub fn receive(r: &mut dyn Read, dest: &Path, want: &Want) -> Result<u64> {
    let (code, head, mut rest) = read_head(r)?;
    if code != 200 {
        let mut body = rest;
        let _ = r.take(64 << 10).read_to_end(&mut body);
        let why = serde_json::from_slice::<serde_json::Value>(&body).ok().and_then(|v| v["error"].as_str().map(str::to_string));
        bail!("the server refused ({code}): {}", crate::client::line_str(why.as_deref().unwrap_or("no reason given")));
    }
    let header = |name: &str| head.lines().find_map(|l| l.split_once(':').filter(|(k, _)| k.trim().eq_ignore_ascii_case(name)).map(|(_, v)| v.trim().to_string()));
    if header("transfer-encoding").is_some() {
        bail!("the server sent the artifact without a length; nothing kept");
    }
    let len: u64 = header("content-length").and_then(|v| v.parse().ok()).context("the server sent the artifact without a length; nothing kept")?;
    if len > MAX {
        bail!("the server offered {len} bytes, more than an artifact can be; nothing kept");
    }
    if rest.len() as u64 > len {
        bail!("the server sent more than it said; nothing kept");
    }
    let part = Part::create(dest)?;
    let (mut b3, mut sha) = (blake3::Hasher::new(), sha2::Sha256::new());
    let mut f = &part.file;
    let mut got = 0u64;
    let mut buf = vec![0u8; 64 << 10];
    loop {
        let chunk: &[u8] = if rest.is_empty() {
            let want = buf.len().min(usize::try_from(len - got).unwrap_or(usize::MAX));
            if want == 0 {
                break;
            }
            let n = match r.read(&mut buf[..want]) {
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e).context("the download broke; nothing kept"),
            };
            if n == 0 {
                bail!("the download ended after {got} of {len} bytes; nothing kept");
            }
            &buf[..n]
        } else {
            &std::mem::take(&mut rest)[..]
        };
        b3.update(chunk);
        sha.update(chunk);
        f.write_all(chunk).context("cannot write the download; nothing kept")?;
        got += chunk.len() as u64;
    }
    // Nothing after the body: the server closes there.
    if r.read(&mut buf[..1]).unwrap_or(0) != 0 {
        bail!("the server sent more than it said; nothing kept");
    }
    let (b3, sha) = (format!("blake3:{}", b3.finalize().to_hex()), hex(&sha.finalize()));
    if b3 != want.blake3 || sha != want.sha256 {
        bail!("the download is not the artifact its record names (got {b3}, sha256 {sha}); nothing kept");
    }
    part.keep(dest)?;
    Ok(len)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The reply's status, its head (lower-cased names kept as sent), and the body bytes read with it.
fn read_head(r: &mut dyn Read) -> Result<(u16, String, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 4096];
    loop {
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..end]).into_owned();
            let code = head.get(9..12).and_then(|c| c.parse().ok()).context("the server sent a broken reply")?;
            return Ok((code, head, buf[end + 4..].to_vec()));
        }
        if buf.len() > 16 << 10 {
            bail!("the server sent a broken reply (no end to its head)");
        }
        let n = r.read(&mut byte).context("cannot reach the Greenshank server")?;
        if n == 0 {
            bail!("the server closed before answering");
        }
        buf.extend_from_slice(&byte[..n]);
    }
}

/// The file being written: `<dest>.part-<random>` beside it, 0600, never through a link, and
/// removed unless kept.
struct Part {
    path: PathBuf,
    file: std::fs::File,
    kept: bool,
}

impl Part {
    fn create(dest: &Path) -> Result<Part> {
        let mut r = [0u8; 8];
        std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut r)).context("cannot read /dev/urandom")?;
        let mut name = dest.as_os_str().to_owned();
        name.push(format!(".part-{}", hex(&r)));
        let path = PathBuf::from(name);
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)
            .with_context(|| format!("cannot create {}", path.display()))?;
        Ok(Part { path, file, kept: false })
    }

    /// Flush it to disk and give it `dest`'s name, never replacing anything there.
    fn keep(mut self, dest: &Path) -> Result<()> {
        self.file.sync_all().context("cannot flush the download to disk; nothing kept")?;
        no_replace_rename(&self.path, dest).with_context(|| format!("cannot name it {}; nothing kept", dest.display()))?;
        self.kept = true;
        Ok(())
    }
}

impl Drop for Part {
    fn drop(&mut self) {
        if !self.kept {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// rename(2) that fails if `to` exists (or is a link): renameat2's RENAME_NOREPLACE, or, where
/// the filesystem lacks it, link then unlink. Never a plain rename.
fn no_replace_rename(from: &Path, to: &Path) -> std::io::Result<()> {
    let c = |p: &Path| std::ffi::CString::new(p.as_os_str().as_bytes()).map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "a NUL in the path"));
    let (f, t) = (c(from)?, c(to)?);
    // SAFETY: two valid NUL-terminated paths, relative to the current directory.
    let rc = unsafe { libc::renameat2(libc::AT_FDCWD, f.as_ptr(), libc::AT_FDCWD, t.as_ptr(), libc::RENAME_NOREPLACE) };
    if rc == 0 {
        return Ok(());
    }
    let e = std::io::Error::last_os_error();
    if e.raw_os_error() != Some(libc::EINVAL) {
        return Err(e);
    }
    std::fs::hard_link(from, to)?;
    // The checked file is in place under `to`; a part name left behind is only clutter.
    let _ = std::fs::remove_file(from);
    Ok(())
}

/// The reply as a stream, from the local socket or over the ssh bridge, with a watchdog that
/// ends it after `IDLE` without a byte or `TOTAL` in all.
struct Stream {
    inner: Box<dyn Read>,
    child: Option<(std::process::Child, std::process::ChildStdin, std::process::ChildStderr)>,
    last: Arc<AtomicU64>,
    started: Instant,
    stop: std::sync::mpsc::Sender<()>,
    /// Says why, when it cut the download.
    watchdog: std::thread::JoinHandle<Option<&'static str>>,
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.last.store(self.started.elapsed().as_millis() as u64, Ordering::Relaxed);
        }
        Ok(n)
    }
}

impl Stream {
    /// End the download; why it failed, when the watchdog cut it or ssh said something.
    /// The watchdog is stopped and joined before ssh is reaped, so it never signals a pid
    /// that might have been reused (as `bridge::call`).
    fn finish(self) -> Option<String> {
        let _ = self.stop.send(());
        let cut = self.watchdog.join().ok().flatten();
        let mut said = String::new();
        if let Some((mut child, stdin, mut stderr)) = self.child {
            drop(stdin);
            let _ = child.kill();
            let _ = (&mut stderr).take(4096).read_to_string(&mut said);
            let _ = child.wait();
        }
        let said = crate::client::line_str(said.trim());
        match (cut, said.is_empty()) {
            (Some(c), _) => Some(c.to_string()),
            (None, false) => Some(format!("ssh said: {said}")),
            (None, true) => None,
        }
    }
}

fn open(request: &str) -> Result<Stream> {
    let started = Instant::now();
    let last = Arc::new(AtomicU64::new(0));
    let (inner, child, stop): (Box<dyn Read>, _, Box<dyn Fn() + Send>) = match remote()? {
        Some(cfg) => {
            let key = crate::bridge::key()?;
            let mut child = cfg
                .command(&key)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .context("cannot start ssh")?;
            let mut stdin = child.stdin.take().context("ssh stdin")?;
            let stdout = child.stdout.take().context("ssh stdout")?;
            let stderr = child.stderr.take().context("ssh stderr")?;
            // Our side stays open until the reply ends: the server reads a closed one as a dropped caller.
            stdin.write_all(request.as_bytes()).and_then(|()| stdin.flush()).context("cannot reach the Greenshank server over ssh")?;
            let pid = child.id() as libc::pid_t;
            // SAFETY: our own child; `finish` reaps it only after the watchdog has ended.
            (
                Box::new(stdout),
                Some((child, stdin, stderr)),
                Box::new(move || unsafe {
                    libc::kill(pid, libc::SIGKILL);
                }),
            )
        }
        None => {
            let sock = crate::client::socket();
            let mut s = UnixStream::connect(&sock).with_context(|| format!("cannot reach the Greenshank server at {}", sock.display()))?;
            s.write_all(request.as_bytes())?;
            let cut = s.try_clone()?;
            (
                Box::new(s),
                None,
                Box::new(move || {
                    let _ = cut.shutdown(std::net::Shutdown::Both);
                }),
            )
        }
    };
    let l = last.clone();
    let (tx, rx) = std::sync::mpsc::channel::<()>();
    let watchdog = std::thread::spawn(move || {
        loop {
            if !matches!(rx.recv_timeout(Duration::from_millis(500)), Err(std::sync::mpsc::RecvTimeoutError::Timeout)) {
                return None;
            }
            let now = started.elapsed();
            let why = if now > TOTAL {
                "the download took over 30 minutes, so it was stopped"
            } else if now.saturating_sub(Duration::from_millis(l.load(Ordering::Relaxed))) > IDLE {
                "no data came for 60 s, so the download was stopped"
            } else {
                continue;
            };
            stop();
            return Some(why);
        }
    });
    Ok(Stream { inner, child, last, started, stop: tx, watchdog })
}

/// The server elsewhere, as `client` decides it.
fn remote() -> Result<Option<crate::bridge::ClientConfig>> {
    if std::env::var_os("GSHANK_SOCKET").is_some() {
        return Ok(None);
    }
    crate::bridge::ClientConfig::load()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn want(body: &[u8]) -> Want {
        Want { blake3: format!("blake3:{}", blake3::hash(body).to_hex()), sha256: hex(&sha2::Sha256::digest(body)) }
    }

    fn reply(head: &str, body: &[u8]) -> Cursor<Vec<u8>> {
        let mut v = head.as_bytes().to_vec();
        v.extend_from_slice(body);
        Cursor::new(v)
    }

    fn ok_head(len: usize) -> String {
        format!("HTTP/1.1 200 OK\r\ncontent-type: application/octet-stream\r\ncontent-length: {len}\r\n\r\n")
    }

    fn files(d: &Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(d).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        v.sort();
        v
    }

    #[test]
    fn a_whole_matching_body_is_kept_0600() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let body: Vec<u8> = (0..200_000u32).map(|i| (i % 7) as u8).collect();
        let dest = d.path().join("a.tar.zst");
        assert_eq!(receive(&mut reply(&ok_head(body.len()), &body), &dest, &want(&body)).unwrap(), body.len() as u64);
        assert_eq!(std::fs::read(&dest).unwrap(), body);
        assert_eq!(std::fs::metadata(&dest).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(files(d.path()), ["a.tar.zst"]);
    }

    #[test]
    fn short_long_altered_chunked_or_unsized_bodies_leave_nothing() {
        let body = b"the artifact".to_vec();
        let cases: Vec<(&str, Cursor<Vec<u8>>, &str)> = vec![
            ("short", reply(&ok_head(body.len() + 5), &body), "ended after"),
            ("long", reply(&ok_head(body.len() - 2), &body), "more than it said"),
            ("altered", reply(&ok_head(body.len()), b"the artifacT"), "is not the artifact its record names"),
            ("chunked", reply("HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n", b"c\r\nthe artifact\r\n0\r\n\r\n"), "without a length"),
            ("no length", reply("HTTP/1.1 200 OK\r\n\r\n", &body), "without a length"),
            ("too big", reply("HTTP/1.1 200 OK\r\ncontent-length: 1073741825\r\n\r\n", &body), "more than an artifact"),
            ("refused", reply("HTTP/1.1 404 Not Found\r\ncontent-length: 26\r\n\r\n", br#"{"error":"no build 7"}  "#), "no build 7"),
        ];
        for (name, mut r, msg) in cases {
            let d = tempfile::tempdir().unwrap();
            let e = receive(&mut r, &d.path().join("a.tar.zst"), &want(&body)).unwrap_err();
            assert!(format!("{e:#}").contains(msg), "{name}: {e:#}");
            assert!(files(d.path()).is_empty(), "{name}: {:?}", files(d.path()));
        }
    }

    #[test]
    fn an_existing_name_or_a_dangling_link_is_never_replaced_or_followed() {
        let body = b"x".to_vec();
        let d = tempfile::tempdir().unwrap();
        // A link to a file that doesn't exist yet: following it would create the target.
        let dest = d.path().join("a.tar.zst");
        std::os::unix::fs::symlink(d.path().join("target"), &dest).unwrap();
        assert!(save(1, &dest, &want(&body)).unwrap_err().to_string().contains("already exists"));
        // A name that appears between the check and the rename is not replaced.
        let dest = d.path().join("b.tar.zst");
        let part = Part::create(&dest).unwrap();
        std::fs::write(&dest, "someone else's").unwrap();
        assert!(part.keep(&dest).is_err());
        assert_eq!(std::fs::read_to_string(&dest).unwrap(), "someone else's");
        assert!(!d.path().join("target").exists());
        assert_eq!(files(d.path()), ["a.tar.zst", "b.tar.zst"], "the part file is gone too");
    }
}
