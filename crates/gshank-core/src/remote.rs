//! Remote URLs: strip credentials before anything reaches the server, and one
//! display key per repo so it recognises itself under the `git@`, `ssh://` and
//! `https://` spellings.
//!
//! Only `http://` and `https://` URLs are ever changed. `git@github.com:o/r.git`
//! and `ssh://git@...` are left alone: that `git@` is not a credential.

/// A URL's scheme when it has one: `scheme://...` with a scheme word.
fn scheme_of(url: &str) -> Option<(&str, &str)> {
    let (scheme, body) = url.split_once("://")?;
    let ok = !scheme.is_empty() && scheme.chars().all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '.' || c == '-');
    ok.then_some((scheme, body))
}

/// Split the body of a `scheme://` URL into (userinfo, hostport, rest). The userinfo runs
/// to the *last* `@` before any query or fragment, so a token holding an unencoded `/` or
/// `@` is still taken as userinfo, never left in the path.
fn split_authority(body: &str) -> (&str, &str, &str) {
    let end = body.find(['?', '#']).unwrap_or(body.len());
    let (userinfo, after) = match body[..end].rfind('@') {
        Some(i) => (&body[..i], &body[i + 1..]),
        None => ("", body),
    };
    let host_end = after.find(['/', '?', '#']).unwrap_or(after.len());
    (userinfo, &after[..host_end], &after[host_end..])
}

fn is_http(scheme: &str) -> bool {
    scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https")
}

/// The host of an authority's hostport: no port, no IPv6 brackets.
fn host_of(hostport: &str) -> String {
    if let Some(rest) = hostport.strip_prefix('[')
        && let Some(end) = rest.find(']')
    {
        return rest[..end].to_string();
    }
    hostport.split(':').next().unwrap_or("").to_string()
}

/// The path part of a repo URL: no leading `/`, no trailing `/`, no `.git`, no
/// query or fragment.
fn path_of(rest: &str) -> String {
    let mut p = rest;
    for cut in ['?', '#'] {
        p = p.split(cut).next().unwrap_or(p);
    }
    let p = p.strip_prefix('/').unwrap_or(p);
    let p = p.trim_end_matches('/');
    p.strip_suffix(".git").unwrap_or(p).to_string()
}

/// A local path for `local:<path>`: no trailing slash (a bare `/` kept).
fn trim_local(p: &str) -> String {
    let p = p.trim_end_matches('/');
    if p.is_empty() { "/".to_string() } else { p.to_string() }
}

/// Remove what could carry a secret: from `http://` and `https://` URLs the whole userinfo
/// (`user@` or `user:password@`) and any query or fragment; from any other `scheme://` URL a
/// password (`ssh://git:pw@h/...` gives `ssh://git@h/...`). `git@github.com:o/r.git` and
/// `ssh://git@...` are unchanged: that `git@` is not a credential.
pub fn strip_credentials(url: &str) -> String {
    let Some((scheme, body)) = scheme_of(url) else { return url.to_string() };
    let (userinfo, hostport, rest) = split_authority(body);
    if is_http(scheme) {
        let path = rest.split(['?', '#']).next().unwrap_or("");
        return format!("{scheme}://{hostport}{path}");
    }
    match userinfo.split_once(':') {
        Some((user, _)) => format!("{scheme}://{user}@{hostport}{rest}"),
        None => url.to_string(),
    }
}

/// Whether [`strip_credentials`] would change the URL: the server refuses such a URL.
pub fn has_credentials(url: &str) -> bool {
    strip_credentials(url) != url
}

/// Whether the server may keep this remote: only spellings it understands, none carrying
/// a credential. Anything else is refused (fail closed), so a form this file doesn't parse,
/// such as `gcrypt::https://user:token@…` or `git+https://…?access_token=…`, can't carry a
/// token into a permanent table.
pub fn is_plain_remote(url: &str) -> bool {
    if url.is_empty() || url.chars().any(|c| c.is_whitespace() || c.is_control()) || has_credentials(url) {
        return false;
    }
    if url.contains(['?', '#']) {
        return false; // a query or fragment can carry a token, and git remotes have none
    }
    if let Some((scheme, _)) = scheme_of(url) {
        return ["ssh", "git", "http", "https", "file"].iter().any(|s| scheme.eq_ignore_ascii_case(s));
    }
    let known_scheme = |l: &str| ["ssh", "git", "http", "https", "file"].iter().any(|s| l.eq_ignore_ascii_case(s));
    if url.contains("::") || url.split_once(':').is_some_and(|(l, _)| known_scheme(l)) {
        return false; // a remote helper's `<transport>::<address>`, or a malformed `scheme:/…`
    }
    if url.starts_with('/') || !url.contains(['@', ':']) {
        return true; // a local path
    }
    // The scp form `[user@]host:path`: a plain user name and host, and no `@` in the path.
    let plain = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
    url.split_once(':').is_some_and(|(left, path)| {
        let (user, host) = left.split_once('@').unwrap_or(("git", left));
        plain(user) && plain(host) && !path.contains('@')
    })
}

/// `host/path` for a repo: the userinfo is dropped, the port and IPv6 brackets
/// are off the host, and owner and repo are lower-cased for `github.com` only.
/// A local path or `file://` URL gives `local:<path>`.
pub fn display_key(url: &str) -> String {
    if let Some(body) = url.strip_prefix("file://") {
        // `file:///abs/path`; ignore the (empty) authority if present.
        let path = if body.starts_with('/') { body } else { body.find('/').map(|i| &body[i..]).unwrap_or(body) };
        return format!("local:{}", trim_local(path));
    }
    if let Some((_, body)) = scheme_of(url) {
        let (_, hostport, rest) = split_authority(body);
        return repo_key(&host_of(hostport), rest);
    }
    // The scp form `[user@]host:owner/repo`. A local path never has a colon before its
    // first slash.
    let after = url.split_once('@').filter(|(user, _)| !user.contains('/')).map_or(url, |(_, a)| a);
    if let Some((host, path)) = after.split_once(':')
        && !host.is_empty()
        && !host.contains('/')
    {
        return repo_key(host, path);
    }
    format!("local:{}", trim_local(url))
}

fn repo_key(host: &str, rest: &str) -> String {
    let path = path_of(rest);
    if path.is_empty() {
        if host.eq_ignore_ascii_case("github.com") { "github.com".to_string() } else { host.to_string() }
    } else if host.eq_ignore_ascii_case("github.com") {
        format!("github.com/{}", path.to_ascii_lowercase())
    } else {
        format!("{host}/{path}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_credentials_table() {
        let cases = [
            // (input, expected)
            ("https://user:ghp_abc123@github.com/o/r.git", "https://github.com/o/r.git"),
            ("https://user@github.com/o/r.git", "https://github.com/o/r.git"),
            ("https://github.com/o/r.git", "https://github.com/o/r.git"), // no change
            ("http://a:b@example.com/o/r", "http://example.com/o/r"),
            // a percent-encoded @ in the user part is not the separator
            ("https://tok%40en:p%3Aw@gitlab.example.com/o/r.git", "https://gitlab.example.com/o/r.git"),
            ("https://user:pass@github.com:8443/o/r", "https://github.com:8443/o/r"), // port kept
            ("https://user:pass@[::1]/o/r", "https://[::1]/o/r"),                     // IPv6 kept
            ("https://@github.com/o/r", "https://github.com/o/r"),
            // an unencoded / or @ in a token is still the userinfo, never the path
            ("https://u:pa/ss@github.com/o/r", "https://github.com/o/r"),
            ("https://u:p@ss@github.com/o/r", "https://github.com/o/r"),
            ("https://github.com/o/r.git?access_token=x#f", "https://github.com/o/r.git"),
            ("ssh://git:hunter2@github.com/o/r.git", "ssh://git@github.com/o/r.git"),
            // not http(s): unchanged, even with an @
            ("git@github.com:o/r.git", "git@github.com:o/r.git"),
            ("ssh://git@github.com/o/r.git", "ssh://git@github.com/o/r.git"),
            ("git://github.com/o/r", "git://github.com/o/r"),
            ("/home/user/repo", "/home/user/repo"),
        ];
        for (url, want) in &cases {
            assert_eq!(&strip_credentials(url), want, "strip_credentials({url:?})");
        }
    }

    #[test]
    fn has_credentials_table() {
        let with_creds = [
            "https://user:ghp_abc123@github.com/o/r.git",
            "https://user@github.com/o/r.git",
            "https://tok%40en:p%3Aw@gitlab.example.com/o/r.git",
            "http://a@example.com:80/o",
            "https://u:pa/ss@github.com/o/r",
            "https://github.com/o/r?access_token=x",
            "ssh://git:hunter2@github.com/o/r.git",
        ];
        let without = [
            "https://github.com/o/r.git",
            "https://github.com:8443/o/r", // a port is not a credential
            "https://[::1]/o/r",
            "git@github.com:o/r.git",
            "ssh://git@github.com/o/r.git",
            "/home/user/repo",
        ];
        for url in &with_creds {
            assert!(has_credentials(url), "has_credentials({url:?})");
        }
        for url in &without {
            assert!(!has_credentials(url), "has_credentials({url:?})");
        }
    }

    #[test]
    fn only_plain_remotes_are_kept() {
        for ok in
            ["git@github.com:o/r.git", "build1:/srv/git/r.git", "ssh://git@github.com/o/r", "https://github.com/o/r.git", "git://h/o/r", "file:///srv/r.git", "/srv/r.git", "repo"]
        {
            assert!(is_plain_remote(ok), "{ok:?} refused");
        }
        for bad in [
            "gcrypt::https://user:ghp_TOKEN@github.com/o/r",
            "https::https://user:ghp_TOKEN@github.com/o/r",
            " https://user:ghp_TOKEN@github.com/o/r",
            "git+https://github.com/o/r?access_token=ghp_TOKEN",
            "https://user:ghp_TOKEN@github.com/o/r",
            "ssh://git:pw@github.com/o/r",
            "file://u:pw@/srv/r.git",
            "user:ghp_TOKEN@github.com:o/r",
            "https:/u:ghp_TOKEN@github.com/o/r",
            "git://h/o/r?token=x",
            "ssh://git@h/o/r?token=x",
            "file:///srv/r.git?token=x",
            "",
        ] {
            assert!(!is_plain_remote(bad), "{bad:?} kept");
        }
    }

    #[test]
    fn display_key_table() {
        let cases = [
            // (input, expected)
            ("git@github.com:o/r.git", "github.com/o/r"),
            ("ssh://git@github.com/o/r", "github.com/o/r"),
            ("https://github.com/o/r.git", "github.com/o/r"),
            ("https://github.com/O/R/", "github.com/o/r"), // lower-cased, github.com only
            ("https://user:tok@github.com/O/R.git", "github.com/o/r"),
            ("https://github.com:443/o/r", "github.com/o/r"), // port off
            ("https://[::1]:8443/o/r", "::1/o/r"),            // IPv6, brackets and port off
            // other hosts keep their case
            ("https://gitlab.example.com/O/R.git", "gitlab.example.com/O/R"),
            ("ssh://git@gitlab.example.com/O/R", "gitlab.example.com/O/R"),
            ("git@gitlab.example.com:O/R.git", "gitlab.example.com/O/R"),
            ("github.com:Example/R.git", "github.com/example/r"), // scp form with no user
            ("build1:/srv/git/r.git", "build1/srv/git/r"),
            ("https://host.example.com:8443/O/R", "host.example.com/O/R"),
            // local paths and file://
            ("/home/user/repo", "local:/home/user/repo"),
            ("./repo", "local:./repo"),
            ("repo", "local:repo"),
            ("file:///srv/projects/repo", "local:/srv/projects/repo"),
        ];
        for (url, want) in &cases {
            assert_eq!(&display_key(url), want, "display_key({url:?})");
        }
    }

    #[test]
    fn a_repo_url_with_no_path_gives_the_bare_host() {
        assert_eq!(display_key("https://github.com"), "github.com");
        assert_eq!(display_key("git@gitlab.example.com:"), "gitlab.example.com");
    }

    #[test]
    fn a_local_path_drops_its_trailing_slash() {
        assert_eq!(display_key("/srv/r/"), "local:/srv/r");
        assert_eq!(display_key("file:///srv/r/"), "local:/srv/r");
        assert_eq!(display_key("/"), "local:/");
    }

    #[test]
    fn the_forms_the_existing_tables_do_not_reach() {
        // is_plain_remote: what the existing table lacks.
        for ok in [
            "HTTPS://GitHub.com/o/r", // scheme case does not matter
            "Ssh://git@h/o/r",
            "ssh://git@h:2222/o/r", // an odd port is a URL, not a credential
            "https://h.example:65535/o",
            "https://[::1]:8443/o/r",         // IPv6 with a port
            "git@gitlab.example.com:o/r.git", // scp on a non-github host
            "user@host:2222",                 // an scp path without a slash is still plain
            "file://u@/srv/r",                // a user alone is not stripped, so not a credential
        ] {
            assert!(is_plain_remote(ok), "{ok:?} refused");
        }
        for bad in [
            "git@[::1]:o/r", // brackets are not plain host parts
            "GIT::h/o",      // a remote-helper spelling, any case
            "sftp://h/o",    // a scheme the server does not understand
        ] {
            assert!(!is_plain_remote(bad), "{bad:?} kept");
        }
        // display_key: what the existing table lacks.
        let cases = [
            ("https://github.com/O/R", "github.com/o/r"), // no .git, still lower-cased
            ("git@github.com:O/R", "github.com/o/r"),
            ("ssh://git@GITHUB.COM/o/r", "github.com/o/r"),               // the host's case does not matter
            ("https://[2001:db8::1]:443/o/r", "2001:db8::1/o/r"),         // full IPv6
            ("git@h:o/r", "h/o/r"),                                       // no .git
            ("ssh://git@h:2222/o/r", "h/o/r"),                            // port off
            ("git@gitlab.example.com:o/r.git", "gitlab.example.com/o/r"), // non-github keeps case, .git off
            ("/srv/a:b/c", "local:/srv/a:b/c"),                           // a colon after the first slash is a local path
        ];
        for (url, want) in &cases {
            assert_eq!(&display_key(url), want, "display_key({url:?})");
        }
    }

    #[test]
    fn a_second_at_in_the_scp_path_is_not_a_plain_remote() {
        assert!(!is_plain_remote("git@h:o/r@x"), "no @ in the path");
    }
}
