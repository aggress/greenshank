//! Who is on the other end of the socket, as the kernel reports it.

use std::collections::HashMap;

use axum::serve::IncomingStream;
use tokio::net::UnixListener;

/// The caller's uid and process id, taken from the connection itself.
#[derive(Debug, Clone, Copy)]
pub struct Peer {
    pub uid: u32,
    pub pid: Option<i32>,
}

impl axum::extract::connect_info::Connected<IncomingStream<'_, UnixListener>> for Peer {
    fn connect_info(stream: IncomingStream<'_, UnixListener>) -> Self {
        // A peer we can't identify gets an impossible uid and is refused.
        match stream.io().peer_cred() {
            Ok(c) => Peer { uid: c.uid(), pid: c.pid() },
            Err(_) => Peer { uid: u32::MAX, pid: None },
        }
    }
}

impl axum::extract::connect_info::Connected<IncomingStream<'_, crate::download::TimedListener>> for Peer {
    fn connect_info(stream: IncomingStream<'_, crate::download::TimedListener>) -> Self {
        match stream.io().get_ref().peer_cred() {
            Ok(c) => Peer { uid: c.uid(), pid: c.pid() },
            Err(_) => Peer { uid: u32::MAX, pid: None },
        }
    }
}

/// uid → user name, from /etc/passwd (no libc). Read once at start; a user added later
/// needs a restart, which is fine for a home lab.
pub fn user_names() -> HashMap<u32, String> {
    let text = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    parse_passwd(&text)
}

pub fn parse_passwd(text: &str) -> HashMap<u32, String> {
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            Some((f.get(2)?.parse().ok()?, f.first()?.to_string()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn passwd_lines() {
        let m = super::parse_passwd("root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\nbad line\n");
        assert_eq!(m[&0], "root");
        assert_eq!(m[&1000], "alice");
        assert_eq!(m.len(), 2);
    }

    #[test]
    fn a_line_without_three_fields_is_not_an_entry() {
        assert!(super::parse_passwd("root:x\nnocolons\n").is_empty());
        assert!(super::parse_passwd("").is_empty());
    }

    #[test]
    fn an_unparseable_uid_is_skipped() {
        let m = super::parse_passwd("root:x:0:0::/root:/bin/sh\nbad:x:notanumber:1::/h:/bin/sh\nhuge:x:4294967296:1::/h:/bin/sh\n");
        assert_eq!(m.len(), 1);
        assert_eq!(m[&0], "root");
    }

    #[test]
    fn a_duplicate_uid_keeps_the_later_line() {
        let m = super::parse_passwd("old:x:42:42::/a:/bin/sh\nnew:x:42:42::/b:/bin/sh\n");
        assert_eq!(m.len(), 1);
        assert_eq!(m[&42], "new");
    }
}
