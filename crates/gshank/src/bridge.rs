//! Reaching a server on another machine.
//!
//! - On the caller's machine, `/etc/greenshank/client.toml` (root-owned) names the server;
//!   each request then goes over ssh with the caller's own `~/.ssh/greenshank_server` key.
//! - On the server's machine, that key's account has `gshank-bridge` as its login shell: it
//!   copies bytes between the ssh session and the server's CLI socket, and does nothing else.
//! - `gshank build-bridge` does the same for the build host's socket (the build key's forced
//!   command on the build host).

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::Deserialize;

pub const CLIENT_TOML: &str = "/etc/greenshank/client.toml";
pub const CLI_SOCKET: &str = "/run/greenshank/cli.sock";
pub const BUILD_HOST_SOCKET: &str = "/run/gshank-buildhost/host.sock";
/// The only way sshd may start the login shell: `gshank-bridge -c /usr/local/bin/gshank-bridge`.
const BRIDGE_PATH: &str = "/usr/local/bin/gshank-bridge";

#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ClientConfig {
    pub server: ServerSsh,
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ServerSsh {
    /// The server machine's address, e.g. `192.0.2.10`.
    pub ssh: String,
    /// The name its host key is pinned under in `known_hosts`, e.g. `hub1`.
    pub alias: String,
    pub known_hosts: PathBuf,
    /// Its sshd's port; 22 when absent (the bridge's mesh sshd listens on its own port).
    #[serde(default)]
    pub port: Option<u16>,
}

impl ClientConfig {
    pub fn parse(text: &str) -> Result<ClientConfig> {
        let c: ClientConfig = toml::from_str(text).context("client.toml")?;
        let plain = |x: &str| !x.is_empty() && x.len() <= 253 && !x.starts_with('-') && x.bytes().all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b));
        if !plain(&c.server.ssh) || !plain(&c.server.alias) {
            bail!("client.toml: server ssh and alias must be a plain name or address");
        }
        if c.server.port == Some(0) {
            bail!("client.toml: server port must be 1-65535");
        }
        // ssh splits `-o UserKnownHostsFile=…` on whitespace.
        if !c.server.known_hosts.is_absolute() || c.server.known_hosts.to_str().is_none_or(|s| s.chars().any(char::is_whitespace)) {
            bail!("client.toml: known_hosts must be an absolute path without spaces");
        }
        Ok(c)
    }

    /// The machine's client.toml, if it has one.
    pub fn load() -> Result<Option<ClientConfig>> {
        match std::fs::read_to_string(CLIENT_TOML) {
            Ok(t) => ClientConfig::parse(&t).map(Some),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("cannot read {CLIENT_TOML}")),
        }
    }

    /// The ssh command for one call: only the caller's own bridge key, only the pinned host
    /// key, no config files, agent, proxies or shared connections.
    pub fn command(&self, key: &Path) -> Command {
        let s = &self.server;
        let mut cmd = Command::new("/usr/bin/ssh");
        cmd.args(["-T", "-F", "/dev/null", "-i"]).arg(key);
        for o in [
            "BatchMode=yes",
            "IdentitiesOnly=yes",
            "IdentityAgent=none",
            "StrictHostKeyChecking=yes",
            "GlobalKnownHostsFile=/dev/null",
            "CheckHostIP=no",
            "UpdateHostKeys=no",
            "ProxyCommand=none",
            "ProxyJump=none",
            "ControlMaster=no",
            "ControlPath=none",
            "ConnectTimeout=5",
            "ServerAliveInterval=15",
            "ServerAliveCountMax=2",
        ] {
            cmd.args(["-o", o]);
        }
        cmd.arg("-o").arg(format!("UserKnownHostsFile={}", s.known_hosts.display()));
        cmd.arg("-o").arg(format!("HostKeyAlias={}", s.alias));
        if let Some(p) = s.port {
            cmd.arg("-p").arg(p.to_string());
        }
        cmd.arg("--").arg(&s.ssh);
        cmd.env_remove("SSH_AUTH_SOCK");
        cmd
    }
}

/// The caller's bridge key: `~/.ssh/greenshank_server`.
pub fn key() -> Result<PathBuf> {
    let home = std::env::var_os("HOME").context("HOME is not set, so ~/.ssh/greenshank_server can't be found")?;
    Ok(PathBuf::from(home).join(".ssh/greenshank_server"))
}

/// Send `request` over ssh and read the reply until the server closes (at most `max` bytes),
/// all within `timeout`. Our side stays open until then: the server reads its end as a
/// dropped caller.
pub fn call(cfg: &ClientConfig, request: &[u8], max: u64, timeout: Duration) -> Result<Vec<u8>> {
    let key = key()?;
    let mut child = cfg.command(&key).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().context("cannot start ssh")?;
    let mut stdin = child.stdin.take().context("ssh stdin")?;
    let mut stdout = child.stdout.take().context("ssh stdout")?;
    let mut stderr = child.stderr.take().context("ssh stderr")?;
    let pid = child.id() as libc::pid_t;
    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
    let killer = std::thread::spawn(move || {
        if done_rx.recv_timeout(timeout).is_err() {
            // SAFETY: our own child, not yet reaped (we wait for it only after this thread).
            unsafe { libc::kill(pid, libc::SIGKILL) };
            return true;
        }
        false
    });
    let sent = stdin.write_all(request).and_then(|()| stdin.flush());
    let mut reply = Vec::new();
    let read = (&mut stdout).take(max).read_to_end(&mut reply);
    drop(stdin);
    let _ = done_tx.send(());
    let timed_out = killer.join().unwrap_or(false);
    let mut err = Vec::new();
    let _ = (&mut stderr).take(4096).read_to_end(&mut err);
    let status = child.wait()?;
    let why = String::from_utf8_lossy(&err).trim().to_string();
    if timed_out {
        bail!("the Greenshank server at {} didn't answer within {} s", cfg.server.alias, timeout.as_secs());
    }
    if status.code() == Some(255) || reply.is_empty() {
        bail!("cannot reach the Greenshank server at {} over ssh: {}", cfg.server.alias, if why.is_empty() { status.to_string() } else { why });
    }
    sent.and(read).context("the link to the Greenshank server broke")?;
    Ok(reply)
}

/// Copy bytes both ways between stdin/stdout and the socket at `sock`, until the socket's
/// side ends. Our stdin ending is passed on as the end of what we send.
pub fn bridge(sock: &Path) -> std::process::ExitCode {
    let s = match UnixStream::connect(sock) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("gshank bridge: cannot reach {}: {e}", sock.display());
            return std::process::ExitCode::from(69);
        }
    };
    let Ok(mut up) = s.try_clone() else { return std::process::ExitCode::from(70) };
    std::thread::spawn(move || {
        let _ = pump(&mut std::io::stdin().lock(), &mut up);
        let _ = up.shutdown(std::net::Shutdown::Write);
    });
    let mut down = s;
    let mut out = std::io::stdout().lock();
    let r = pump(&mut down, &mut out);
    if r.is_err() { std::process::ExitCode::from(74) } else { std::process::ExitCode::SUCCESS }
}

/// Copy until `r` ends, flushing after each read. Not `std::io::copy`: on Linux it splices a
/// socket into a pipe, and the kernel holds the pipe's lock while it waits for the socket, so
/// sshd, reading the other end, sleeps uncancellably and stops answering keepalives (and the same
/// for a pipe into a full socket, stdin's side). A quiet
/// build's test step then lost the connection after two minutes.
fn pump(r: &mut dyn Read, w: &mut dyn Write) -> std::io::Result<()> {
    let mut buf = [0u8; 64 << 10];
    loop {
        let n = match r.read(&mut buf) {
            Ok(0) => return w.flush(),
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        w.write_all(&buf[..n])?;
        w.flush()?;
    }
}

/// When this binary was started as `gshank-bridge` (sshd starts a login shell as
/// `-gshank-bridge`): the bridge into the CLI socket, for exactly `-c /usr/local/bin/gshank-bridge`
/// and for no arguments at all; anything else is refused. `None` for every other name.
pub fn as_login_shell(argv: &[String]) -> Option<std::process::ExitCode> {
    let name = argv.first().map(|a| a.rsplit('/').next().unwrap_or(a).trim_start_matches('-'))?;
    if name != "gshank-bridge" {
        return None;
    }
    Some(match login_args_ok(&argv[1..]) {
        true => bridge(Path::new(CLI_SOCKET)),
        false => {
            eprintln!("gshank-bridge: this account reaches only the Greenshank server");
            std::process::ExitCode::from(64)
        }
    })
}

/// The arguments sshd gives a login shell for the forced command, or none (a plain login).
pub fn login_args_ok(args: &[String]) -> bool {
    args.is_empty() || (args.len() == 2 && args[0] == "-c" && args[1] == BRIDGE_PATH)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_idle_socket_never_locks_the_pipe_sshd_reads() {
        use std::os::fd::FromRawFd;
        let mut fds = [0; 2];
        // SAFETY: a fresh pipe; each end is owned by exactly one File below.
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        let (mut pr, mut pw) = unsafe { (std::fs::File::from_raw_fd(fds[0]), std::fs::File::from_raw_fd(fds[1])) };
        let (mut far, mut near) = UnixStream::pair().unwrap();
        let t = std::thread::spawn(move || pump(&mut near, &mut pw));
        std::thread::sleep(Duration::from_millis(200));
        // sshd's side: a non-blocking read of the pipe must answer at once while the socket is quiet.
        // SAFETY: fds[0] is still open, owned by `pr`.
        assert_ne!(unsafe { libc::fcntl(fds[0], libc::F_SETFL, libc::O_NONBLOCK) }, -1);
        let (tx, rx) = std::sync::mpsc::channel();
        let reader = std::thread::spawn(move || {
            let mut b = [0u8; 16];
            let first = pr.read(&mut b).map_err(|e| e.kind());
            tx.send(first).unwrap();
            pr
        });
        let first = rx.recv_timeout(Duration::from_secs(5)).expect("the pipe stayed locked while the socket was idle");
        assert_eq!(first, Err(std::io::ErrorKind::WouldBlock));
        let mut pr = reader.join().unwrap();
        far.write_all(b"hi").unwrap();
        drop(far);
        t.join().unwrap().unwrap();
        let mut got = vec![];
        loop {
            match pr.read_to_end(&mut got) {
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(10)),
                r => {
                    r.unwrap();
                    break;
                }
            };
        }
        assert_eq!(got, b"hi");
    }

    #[test]
    fn a_full_socket_never_locks_the_pipe_sshd_writes() {
        use std::os::fd::FromRawFd;
        let mut fds = [0; 2];
        // SAFETY: a fresh pipe; each end is owned by exactly one File below.
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        let (mut pr, mut pw) = unsafe { (std::fs::File::from_raw_fd(fds[0]), std::fs::File::from_raw_fd(fds[1])) };
        let (far, mut near) = UnixStream::pair().unwrap();
        // Fill the socket, so the bridge's next write to it blocks.
        near.set_nonblocking(true).unwrap();
        while near.write(&[0u8; 4096]).is_ok() {}
        near.set_nonblocking(false).unwrap();
        let t = std::thread::spawn(move || pump(&mut pr, &mut near));
        pw.write_all(&[1u8; 4096]).unwrap();
        std::thread::sleep(Duration::from_millis(200));
        // sshd's side: a non-blocking write into the pipe must answer at once while the socket is full.
        // SAFETY: fds[1] is still open, owned by `pw`.
        assert_ne!(unsafe { libc::fcntl(fds[1], libc::F_SETFL, libc::O_NONBLOCK) }, -1);
        let (tx, rx) = std::sync::mpsc::channel();
        let writer = std::thread::spawn(move || {
            tx.send(pw.write(&[2u8; 16]).map_err(|e| e.kind())).unwrap();
            pw
        });
        let second = rx.recv_timeout(Duration::from_secs(5)).expect("the pipe stayed locked while the socket was full");
        assert_eq!(second, Ok(16));
        drop(writer.join().unwrap());
        drop(far);
        let _ = t.join().unwrap();
    }

    fn v(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn the_login_shell_takes_only_its_own_command() {
        assert!(login_args_ok(&v(&[])));
        assert!(login_args_ok(&v(&["-c", "/usr/local/bin/gshank-bridge"])));
        for bad in [
            &["-c", "sh"][..],
            &["-c", "/usr/local/bin/gshank-bridge; sh"],
            &["-c"],
            &["-c", "/usr/local/bin/gshank-bridge", "x"],
            &["--version"],
            &["-l"],
            &["-c", "gshank-bridge"],
        ] {
            assert!(!login_args_ok(&v(bad)), "{bad:?}");
        }
    }

    #[test]
    fn only_the_bridge_name_is_the_bridge() {
        assert!(as_login_shell(&v(&["gshank"])).is_none());
        assert!(as_login_shell(&v(&["/usr/local/bin/gshank", "check"])).is_none());
        assert!(as_login_shell(&v(&["gshank-bridgex"])).is_none());
        assert!(as_login_shell(&v(&[])).is_none());
        // Refused before any socket is touched.
        assert_eq!(as_login_shell(&v(&["-gshank-bridge", "-c", "id"])), Some(std::process::ExitCode::from(64)));
        assert_eq!(as_login_shell(&v(&["/usr/local/bin/gshank-bridge", "check"])), Some(std::process::ExitCode::from(64)));
    }

    #[test]
    fn client_toml_is_strict() {
        let ok = "server = { ssh = \"192.0.2.10\", alias = \"hub1\", known_hosts = \"/etc/greenshank/known_hosts\" }\n";
        let c = ClientConfig::parse(ok).unwrap();
        assert_eq!(c.server.alias, "hub1");
        for bad in [
            ok.replace("hub1", "-oProxyCommand=x"),
            ok.replace("192.0.2.10", "-oProxyCommand=x"),
            ok.replace("192.0.2.10", "a b"),
            ok.replace("/etc/greenshank/known_hosts", "known_hosts"),
            ok.replace("/etc/greenshank/known_hosts", "/etc/x y"),
            ok.replace(" }", ", user = \"root\" }"),
            format!("{ok}socket = \"/x\"\n"),
            ok.replace(" }", ", port = 0 }"),
            ok.replace(" }", ", port = 70000 }"),
            ok.replace(" }", ", port = \"881\" }"),
        ] {
            assert!(ClientConfig::parse(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_ssh_line_reads_no_config_and_pins_the_host() {
        let c = ClientConfig::parse("server = { ssh = \"192.0.2.10\", alias = \"hub1\", known_hosts = \"/etc/greenshank/known_hosts\" }\n").unwrap();
        let cmd = c.command(Path::new("/home/agent/.ssh/greenshank_server"));
        let args: Vec<String> = cmd.get_args().map(|a| a.to_string_lossy().into_owned()).collect();
        let line = args.join(" ");
        for want in
            ["-F /dev/null", "-o IdentitiesOnly=yes", "-o UserKnownHostsFile=/etc/greenshank/known_hosts", "-o HostKeyAlias=hub1", "-o StrictHostKeyChecking=yes", "-- 192.0.2.10"]
        {
            assert!(line.contains(want), "{want} in {line}");
        }
        assert_eq!(args.last().map(String::as_str), Some("192.0.2.10"), "no remote command: the key line forces it");
        assert!(!args.iter().any(|a| a == "-p"), "no port given: ssh's default");
    }

    #[test]
    fn a_port_goes_to_ssh_before_the_host() {
        let c = ClientConfig::parse("server = { ssh = \"10.0.0.10\", alias = \"hub1\", known_hosts = \"/etc/greenshank/known_hosts\", port = 881 }\n").unwrap();
        let args: Vec<String> = c.command(Path::new("/k")).get_args().map(|a| a.to_string_lossy().into_owned()).collect();
        assert!(args.join(" ").ends_with("-p 881 -- 10.0.0.10"), "{args:?}");
    }
}
