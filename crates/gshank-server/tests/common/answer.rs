//! Reading a whole HTTP answer from the server's socket in tests.

use std::io::Read;

/// Read a whole answer. The server may answer before reading a request's body (a 403 to a
/// POST) and close with the body unread, so Linux resets the socket after the answer: a reset
/// counts only once the answer is complete (its head and `content-length` bytes of body).
pub fn answer(s: &mut impl Read) -> String {
    let mut buf = Vec::new();
    match s.read_to_end(&mut buf) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {
            let text = String::from_utf8_lossy(&buf).into_owned();
            let end = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap_or_else(|| panic!("reset before the answer's head: {text:?}"));
            let len: usize = String::from_utf8_lossy(&buf[..end])
                .lines()
                .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse().unwrap()))
                .unwrap_or_else(|| panic!("reset, and the answer has no content-length: {text:?}"));
            assert_eq!(buf.len() - end - 4, len, "reset before the whole body arrived: {text:?}");
        }
        Err(e) => panic!("reading the answer: {e}"),
    }
    String::from_utf8(buf).unwrap()
}
