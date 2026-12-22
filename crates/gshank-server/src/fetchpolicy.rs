//! The server's policy for the files a release may fetch (deploy-model §2, "Fetched"):
//! https only, exactly the hosts the owner listed in `server.toml` (no suffix matching),
//! port 443, and never IP literals, `localhost`, or `.local`/`.lan` names. `check_url` is
//! called before any connection and on every redirect's `Location`, so a refused URL never
//! touches the network.

/// The longest URL this policy will consider, before anything else.
const URL_MAX: usize = 8192;

/// Check one URL against the owner's list of fetch hosts. `hosts` empty means fetching is
/// off, so every URL is refused.
pub fn check_url(url: &str, hosts: &[String]) -> Result<(), String> {
    if url.len() > URL_MAX {
        return Err("the URL is too long".into());
    }
    if !url.is_ascii() || url.chars().any(|c| c.is_control()) {
        return Err("the URL must be plain ASCII with no control characters".into());
    }
    let rest = url.strip_prefix("https://").ok_or_else(|| format!("{url:?} is not https; fetched files come over https only"))?;
    let auth = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if auth.contains('@') {
        return Err("the URL must not contain a user name".into());
    }
    let (host, port) = match auth.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (auth, None),
    };
    let host = host.to_ascii_lowercase();
    match port {
        Some(p) if p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u16>() == Ok(443) => {}
        Some(p) => return Err(format!("the URL's port must be 443, got {p:?}")),
        None => {}
    }
    if host.is_empty() {
        return Err("the URL has no host".into());
    }
    if host.parse::<std::net::IpAddr>().is_ok() {
        return Err("fetched files never come from IP addresses".into());
    }
    if host == "localhost" || host.ends_with(".local") || host.ends_with(".lan") {
        return Err(format!("{host} is not a fetch host (localhost and .local/.lan names are never fetched from)"));
    }
    // The shared plain-DNS-name rule: a bad host is refused for its shape, even if the
    // owner's list contains it.
    if let Err(r) = gshank_core::config::dns_name_ok(&host) {
        return Err(format!("{host} is not a fetch host: {r}"));
    }
    // Exact match, case-insensitive: no suffix or substring matching.
    if !hosts.iter().any(|h| h.eq_ignore_ascii_case(&host)) {
        return Err(format!("{host} is not in the server's fetch hosts"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hosts() -> Vec<String> {
        vec!["github.com".into(), "objects.githubusercontent.com".into(), "release-assets.githubusercontent.com".into()]
    }

    #[test]
    fn listed_https_hosts_pass() {
        for h in &hosts() {
            assert!(check_url(&format!("https://{h}/owner/file/raw/main/lego.json"), &hosts()).is_ok(), "{h}");
        }
        // Host matching is case-insensitive, like DNS.
        assert!(check_url("https://GitHub.com/x/y", &hosts()).is_ok());
        // An explicit 443 is the same as no port.
        assert!(check_url("https://github.com:443/x/y", &hosts()).is_ok());
    }

    #[test]
    fn only_https_and_port_443() {
        let h = hosts();
        assert!(check_url("http://github.com/x", &h).err().unwrap().contains("https"));
        assert!(check_url("ftp://github.com/x", &h).err().unwrap().contains("https"));
        assert!(check_url("HTTPS://github.com/x", &h).err().unwrap().contains("https"));
        assert!(check_url("https://github.com:8443/x", &h).err().unwrap().contains("443"));
        assert!(check_url("https://github.com:0/x", &h).err().unwrap().contains("443"));
        assert!(check_url("https://github.com:44x/x", &h).err().unwrap().contains("443"));
        assert!(check_url("https://github.com:notaport/x", &h).err().unwrap().contains("443"));
        assert!(check_url("https://github.com:99999/x", &h).err().unwrap().contains("443"));
    }

    #[test]
    fn the_host_must_be_listed_exactly() {
        let h = hosts();
        // Suffix and substring matches don't count.
        for bad in ["notgithub.com", "github.com.evil.example", "evil-github.com", "mygithub.com", "objects.githubusercontent.com.evil.example"] {
            let e = check_url(&format!("https://{bad}/x"), &h).unwrap_err();
            assert!(e.contains("not in the server's fetch hosts"), "{bad}: {e}");
        }
        // Empty list means fetching is off.
        assert!(check_url("https://github.com/x", &[]).is_err());
    }

    #[test]
    fn no_ips_localhost_or_local_names() {
        let h = hosts();
        for bad in [
            "https://1.2.3.4/x",
            "https://127.0.0.1/x",
            "https://[::1]/x",
            "https://[2001:db8::1]/x",
            "https://localhost/x",
            "https://sub.localhost/x",
            "https://x.local/x",
            "https://x.lan/x",
            "https://deep.x.lan/x",
        ] {
            assert!(check_url(bad, &h).is_err(), "{bad} must be refused");
        }
        // Even when the owner lists them, these stay refused.
        let permissive: Vec<String> = vec!["1.2.3.4".into(), "localhost".into(), "x.lan".into()];
        assert!(check_url("https://1.2.3.4/x", &permissive).is_err());
        assert!(check_url("https://localhost/x", &permissive).is_err());
        assert!(check_url("https://x.lan/x", &permissive).is_err());
        // A listed, ordinary host still passes.
        assert!(check_url("https://github.com/x", &permissive.iter().chain(hosts().iter()).cloned().collect::<Vec<_>>()).is_ok());
    }

    #[test]
    fn the_url_stays_plain() {
        let h = hosts();
        assert!(check_url("https://user:pw@github.com/x", &h).err().unwrap().contains("user name"));
        assert!(check_url("https:///x", &h).is_err(), "no host");
        assert!(check_url(&format!("https://github.com/{}", "x".repeat(URL_MAX)), &h).is_err(), "too long");
        let mut bad = String::from("https://github.com/x");
        bad.push('\u{1b}');
        assert!(check_url(&bad, &h).is_err(), "a control character");
        let mut bad2 = String::from("https://github.com/");
        bad2.push('\u{00e9}');
        assert!(check_url(&bad2, &h).is_err(), "non-ASCII");
    }

    #[test]
    fn the_length_limit_is_exact() {
        let h = hosts();
        let mut url = String::from("https://github.com/");
        url.push_str(&"x".repeat(URL_MAX - url.len()));
        assert_eq!(url.len(), URL_MAX);
        assert!(check_url(&url, &h).is_ok(), "exactly the limit passes");
        url.push('x');
        assert_eq!(check_url(&url, &h).unwrap_err(), "the URL is too long");
    }

    #[test]
    fn paths_and_queries_are_not_judged_here() {
        let h = hosts();
        assert!(check_url("https://github.com/", &h).is_ok());
        assert!(check_url("https://github.com", &h).is_ok());
        assert!(check_url("https://github.com/a/b?c=d#e", &h).is_ok());
        assert!(check_url("https://github.com/../etc", &h).is_ok(), "the path is the repo's problem, not the host policy's");
    }
}
