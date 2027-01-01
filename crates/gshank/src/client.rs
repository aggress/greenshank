//! Talking to the Greenshank server over its local socket, or over ssh when the machine's
//! `/etc/greenshank/client.toml` names a server elsewhere (`bridge.rs`). Linux tells
//! the server who we are (through the bridge, the account the caller's key is filed under),
//! so there is nothing to log in with. A tiny HTTP/1.1 client: one request per connection,
//! JSON in and out.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde_json::Value;

/// Tests that set `GSHANK_SOCKET` hold this, so two of them never run at once: the
/// environment is one per process, and tests run in parallel threads.
#[cfg(test)]
pub static SOCKET_ENV: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub fn socket() -> PathBuf {
    std::env::var_os("GSHANK_SOCKET").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/run/greenshank/cli.sock"))
}

/// One request; returns the status code and the JSON body.
pub fn call(method: &str, path: &str, body: Option<&Value>) -> Result<(u16, Value)> {
    call_within(method, path, body, Duration::from_secs(60))
}

/// `call`, with `timeout` for each read and write: the pre-push hook's calls, made while git
/// holds the remote's connection open, must not wait a minute each on a stuck server.
pub fn call_within(method: &str, path: &str, body: Option<&Value>, timeout: Duration) -> Result<(u16, Value)> {
    if let Some(cfg) = remote()? {
        let raw = crate::bridge::call(&cfg, &request_bytes(method, path, body), 16 << 20, timeout)?;
        return parse_reply(&raw);
    }
    let sock = socket();
    let s = UnixStream::connect(&sock).with_context(|| format!("cannot reach the Greenshank server at {} (is gshank-server running?)", sock.display()))?;
    request(s, method, path, body, timeout)
}

/// The server elsewhere, when this machine names one and `GSHANK_SOCKET` (a dev binary's
/// scratch server) doesn't override it.
fn remote() -> Result<Option<crate::bridge::ClientConfig>> {
    if std::env::var_os("GSHANK_SOCKET").is_some() {
        return Ok(None);
    }
    crate::bridge::ClientConfig::load()
}

fn request_bytes(method: &str, path: &str, body: Option<&Value>) -> Vec<u8> {
    let body = body.map(|b| b.to_string()).unwrap_or_default();
    format!("{method} {path} HTTP/1.1\r\nHost: gshank\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len()).into_bytes()
}

/// Send one request over an open connection and read the whole reply back.
fn request(s: UnixStream, method: &str, path: &str, body: Option<&Value>, timeout: Duration) -> Result<(u16, Value)> {
    let mut s = s;
    s.set_read_timeout(Some(timeout))?;
    s.set_write_timeout(Some(timeout))?;
    s.write_all(&request_bytes(method, path, body))?;
    let mut raw = Vec::new();
    s.take(16 << 20).read_to_end(&mut raw)?;
    parse_reply(&raw)
}

fn parse_reply(raw: &[u8]) -> Result<(u16, Value)> {
    let text = String::from_utf8_lossy(raw);
    let Some((head, json)) = text.split_once("\r\n\r\n") else { bail!("the server sent a broken reply") };
    let code = head.get(9..12).and_then(|c| c.parse().ok()).context("the server sent a broken reply")?;
    let value = if json.trim().is_empty() { Value::Null } else { serde_json::from_str(json).context("the server sent broken JSON")? };
    Ok((code, value))
}

/// What `gshank hook status` reports about the server socket: whether this
/// session can reach the server, and if so as whom.
#[derive(Debug, PartialEq, Eq)]
pub enum ServerStatus {
    /// The server answered `GET /v1/whoami` as this user.
    AnswersAs(String),
    /// The socket is there but this session can't connect: it predates the gshank-cli group.
    PermissionDenied(PathBuf),
    /// No server is listening at the socket.
    NotRunning(PathBuf),
    /// The server answered with an error (a refusal of this user, or a fault), with its reason.
    Refused(u16, String),
}

impl ServerStatus {
    /// The one line `gshank hook status` prints.
    pub fn line(&self) -> String {
        match self {
            ServerStatus::AnswersAs(u) => format!("server answers as {u}"),
            ServerStatus::PermissionDenied(sock) => format!("permission denied on {}: this session predates the gshank-cli group; restart it", sock.display()),
            ServerStatus::NotRunning(_) => "server not running".to_string(),
            ServerStatus::Refused(code, why) => format!("server answered {code}: {why}"),
        }
    }
}

/// `GET /v1/whoami`, classified into the three cases [`ServerStatus`] reports.
pub fn whoami() -> ServerStatus {
    match remote() {
        Ok(Some(cfg)) => {
            let at = PathBuf::from(format!("ssh:{}", cfg.server.alias));
            return match crate::bridge::call(&cfg, &request_bytes("GET", "/v1/whoami", None), 1 << 20, Duration::from_secs(10)).and_then(|r| parse_reply(&r)) {
                Ok((200, v)) => v["user"].as_str().map(|u| ServerStatus::AnswersAs(u.to_string())).unwrap_or(ServerStatus::NotRunning(at)),
                Ok((code, v)) => ServerStatus::Refused(code, show(&v["error"])),
                Err(_) => ServerStatus::NotRunning(at),
            };
        }
        Ok(None) => {}
        Err(e) => return ServerStatus::Refused(0, format!("{e:#}")),
    }
    let sock = socket();
    let s = match UnixStream::connect(&sock) {
        Ok(s) => s,
        Err(e) => {
            return match e.kind() {
                std::io::ErrorKind::PermissionDenied => ServerStatus::PermissionDenied(sock),
                _ => ServerStatus::NotRunning(sock),
            };
        }
    };
    match request(s, "GET", "/v1/whoami", None, Duration::from_secs(10)) {
        Ok((200, v)) => v["user"].as_str().map(|u| ServerStatus::AnswersAs(u.to_string())).unwrap_or_else(|| ServerStatus::NotRunning(sock)),
        Ok((code, v)) => ServerStatus::Refused(code, show(&v["error"])),
        Err(_) => ServerStatus::NotRunning(sock),
    }
}

/// Text from the server (repo names, messages) shown with control characters removed, so
/// nothing it relays can rewrite the terminal.
pub fn show(v: &Value) -> String {
    let s = match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    };
    // Line and paragraph separators become line breaks; then every character the shared list
    // marks invisible goes (tag characters can carry hidden text to an agent reading this).
    s.chars().map(|c| if matches!(c, '\u{2028}' | '\u{2029}') { '\n' } else { c }).filter(|c| *c == '\n' || !gshank_core::text::is_invisible(*c)).collect()
}

/// Unicode's invisible direction controls, which can make a line read in a different order
/// from the bytes (U+061C, U+200E/F, U+202A–U+202E, U+2066–U+2069).
fn is_bidi(c: char) -> bool {
    matches!(c, '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// A JSON value as one line, safe to print: DEL, C1 controls, bidi controls and the line and paragraph
/// separators (which serde_json leaves raw) escaped as `\uXXXX`. They only occur inside strings, so the
/// parsed value is unchanged, and nothing a record holds (a build log, say) can rewrite the terminal.
pub fn json_line(v: &Value) -> String {
    v.to_string()
        .chars()
        .map(|c| if matches!(c, '\u{7f}'..='\u{9f}' | '\u{2028}' | '\u{2029}') || is_bidi(c) { format!("\\u{:04x}", u32::from(c)) } else { c.to_string() })
        .collect()
}

/// Text from the server for one line of output (a row, a cell, a message): as [`show`], with
/// every line break turned into a space, so no value can add a row or a verdict line.
pub fn line(v: &Value) -> String {
    show(v).replace('\n', " ")
}

/// [`line`] for text the CLI already holds as a `&str`.
pub fn line_str(s: &str) -> String {
    line(&Value::String(s.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::{Read, Write};
    use std::thread;

    #[test]
    fn show_drops_every_invisible_character_and_keeps_line_breaks() {
        // Tag characters (hidden text for an agent), the Arabic letter mark, a soft hyphen and an
        // inhibit-swapping mark: all gone. Separators become line breaks.
        let v = json!("SUMMARY: OK\u{e0049}\u{e0067}\u{061c} a\u{00ad}b\u{206a}c\u{2028}d\ne\u{1b}[2J");
        assert_eq!(show(&v), "SUMMARY: OK abc\nd\ne[2J");
    }

    #[test]
    fn json_line_escapes_what_could_rewrite_the_terminal_and_keeps_the_value() {
        let v = serde_json::json!([{ "message": "a\u{202E}b\u{9b}2J\u{7f}\u{2028}c\u{1b}[0m", "id": 1 }]);
        let out = json_line(&v);
        assert!(!out.chars().any(|c| matches!(c, '\u{7f}'..='\u{9f}' | '\u{2028}' | '\u{2029}' | '\u{1b}') || is_bidi(c)), "{out}");
        assert_eq!(serde_json::from_str::<Value>(&out).unwrap(), v);
    }

    /// A connection that reads our request (captured) and answers with one fixed reply.
    fn scripted(status: &str, body: &str) -> (UnixStream, std::sync::Arc<std::sync::Mutex<String>>) {
        let (a, b) = UnixStream::pair().unwrap();
        let cap: std::sync::Arc<std::sync::Mutex<String>> = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let c = cap.clone();
        let (status, body) = (status.to_string(), body.to_string());
        thread::spawn(move || {
            let mut b = b;
            let mut req = Vec::new();
            let mut buf = [0u8; 1024];
            while req.windows(4).position(|w| w == b"\r\n\r\n").is_none() {
                let n = b.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    break;
                }
                req.extend_from_slice(&buf[..n]);
            }
            let head_end = req.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4).unwrap_or(req.len());
            let head = String::from_utf8_lossy(&req[..head_end]).to_string();
            let want = head.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").and_then(|v| v.trim().parse::<usize>().ok())).unwrap_or(0);
            while req.len() < head_end + want {
                let n = b.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    break;
                }
                req.extend_from_slice(&buf[..n]);
            }
            *c.lock().unwrap() = String::from_utf8_lossy(&req).to_string();
            let _ = write!(b, "HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n{body}", body.len());
            let _ = b.flush();
        });
        (a, cap)
    }

    #[test]
    fn a_request_is_one_http_exchange_and_the_whole_reply_is_read() {
        let (s, cap) = scripted("200 OK", "{\"user\":\"alice\"}");
        let (code, v) = request(s, "GET", "/v1/whoami", None, Duration::from_secs(5)).unwrap();
        assert_eq!(code, 200);
        assert_eq!(v["user"], "alice");
        let req = cap.lock().unwrap().clone();
        assert!(req.starts_with("GET /v1/whoami HTTP/1.1\r\n"), "{req:?}");
        assert!(req.contains("Connection: close\r\n"));
        assert!(req.ends_with("\r\n\r\n"), "no body: {req:?}");
    }

    #[test]
    fn a_body_goes_out_with_its_length_and_an_empty_reply_is_null() {
        let body = json!({"a": 1});
        let (s, cap) = scripted("202 Accepted", "");
        let (code, v) = request(s, "POST", "/v1/x", Some(&body), Duration::from_secs(5)).unwrap();
        assert_eq!(code, 202);
        assert_eq!(v, Value::Null);
        let req = cap.lock().unwrap().clone();
        assert!(req.contains("Content-Length: 7\r\n"), "{req:?}");
        assert!(req.ends_with("\r\n\r\n{\"a\":1}"), "{req:?}");
    }

    /// Read a body-less request up to its blank line.
    fn read_request(b: &mut UnixStream) {
        let mut got = Vec::new();
        let mut buf = [0u8; 1024];
        while !got.ends_with(b"\r\n\r\n") {
            match b.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => got.extend_from_slice(&buf[..n]),
            }
        }
    }

    #[test]
    fn broken_replies_are_named() {
        let (a, b) = UnixStream::pair().unwrap();
        thread::spawn(move || {
            let mut b = b;
            read_request(&mut b); // all of it: closing with any unread, the client sees a reset
            let _ = b.write_all(b"hello");
            let _ = b.flush();
        });
        let e = request(a, "GET", "/x", None, Duration::from_secs(2)).unwrap_err();
        assert!(e.to_string().contains("broken reply"), "{e}");
        let (a, b) = UnixStream::pair().unwrap();
        thread::spawn(move || {
            let mut b = b;
            read_request(&mut b);
            let _ = b.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nno");
            let _ = b.flush();
        });
        let e = request(a, "GET", "/x", None, Duration::from_secs(2)).unwrap_err();
        assert!(e.to_string().contains("broken JSON"), "{e}");
    }

    const LETTERS: &str = "abcdefhijklmnoptyxz";
    /// The bidi controls [`is_bidi`] lists, written out.
    const BIDI: [char; 12] = ['\u{061C}', '\u{200E}', '\u{200F}', '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}', '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}'];

    fn draw(x: &mut u64, n: usize) -> usize {
        *x ^= *x << 13;
        *x ^= *x >> 7;
        *x ^= *x << 17;
        (*x % n.max(1) as u64) as usize
    }

    /// What `show` does, written plain: no control character but `\n`, no bidi control,
    /// U+2028/U+2029 become `\n`, every other character kept in order.
    fn ref_show(s: &str) -> String {
        s.chars().filter(|c| (!c.is_control() || *c == '\n') && !BIDI.contains(c)).map(|c| if matches!(c, '\u{2028}' | '\u{2029}') { '\n' } else { c }).collect()
    }

    #[test]
    fn show_and_line_random_never_let_a_control_or_bidi_through() {
        let mut x: u64 = 0x243f6a8885a308d3;
        for i in 0..10000 {
            let mut s = String::new();
            for _ in 0..draw(&mut x, 41) {
                let frag: String = match draw(&mut x, 14) {
                    0..=3 => (LETTERS.as_bytes()[draw(&mut x, LETTERS.len())] as char).to_string(),
                    4 => " ".to_string(),
                    5 => "\n".to_string(),
                    6 => "\r".to_string(),
                    7 => "\t".to_string(),
                    8 => char::from(draw(&mut x, 0x20) as u8).to_string(),          // a C0 control
                    9 => char::from((0x80 + draw(&mut x, 0x20)) as u8).to_string(), // a C1 control
                    10 => "\u{7f}".to_string(),                                     // DEL
                    11 => {
                        if draw(&mut x, 2) == 0 {
                            '\u{2028}'.to_string()
                        } else {
                            '\u{2029}'.to_string()
                        }
                    }
                    12 => BIDI[draw(&mut x, BIDI.len())].to_string(),
                    _ => format!("\u{1b}[{}m", draw(&mut x, 60)), // an ESC sequence
                };
                s.push_str(&frag);
            }
            let out = show(&Value::String(s.clone()));
            assert_eq!(out, ref_show(&s), "string {i}: {s:?}");
            assert!(out.chars().all(|c| !c.is_control() || c == '\n'), "string {i}: a control survived: {out:?}");
            assert!(out.chars().all(|c| !BIDI.contains(&c)), "string {i}: a bidi survived: {out:?}");
            let ln = line(&Value::String(s.clone()));
            assert_eq!(ln, ref_show(&s).replace('\n', " "), "string {i}: line: {s:?}");
            assert!(!ln.contains('\n'), "string {i}: line added a row: {ln:?}");
            assert_eq!(line_str(&s), ln, "string {i}: line_str disagrees: {s:?}");
        }
    }

    #[test]
    fn show_and_line_strip_control_and_bidi_but_keep_the_shape() {
        assert_eq!(show(&Value::String("ok".into())), "ok");
        assert_eq!(show(&Value::Null), "");
        assert_eq!(show(&json!(42)), "42");
        assert_eq!(show(&json!(true)), "true");
        assert_eq!(show(&json!({"a": 1})), "{\"a\":1}");
        let dirty = "bad\u{1b}[31mred\u{202e}end\r\nnext";
        assert_eq!(show(&Value::String(dirty.into())), "bad[31mredend\nnext");
        assert_eq!(show(&Value::String("a\u{2028}b\u{2029}c".into())), "a\nb\nc");
        for c in ['\u{061C}', '\u{200E}', '\u{200F}', '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}', '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}'] {
            assert_eq!(show(&Value::String(c.to_string())), "", "{c:?}");
        }
        assert_eq!(line(&Value::String("a\nb".into())), "a b");
        assert_eq!(line_str("x\u{061C}y\nz"), "xy z");
    }
}
