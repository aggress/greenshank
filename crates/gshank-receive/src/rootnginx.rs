//! The `nginx` root kind (docs/root-kinds.md, "nginx"): which checks a file gets, and the
//! checks across a deploy's files. The machine side (nginx active, `nginx -t`, the confirmed
//! reload) is `rootinstall::Machine`'s.

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use crate::Refused;
use crate::rootkinds::{NginxPlace, NginxRules, NginxSummary};
use crate::settings::{EnvSettings, RootKind};

/// Where an nginx root file sits decides what it may hold.
pub fn place_of(dest: &str) -> Result<NginxPlace, Refused> {
    if dest.starts_with("/etc/nginx/conf.d/") {
        Ok(NginxPlace::ConfD)
    } else if dest.starts_with("/etc/nginx/snippets/") {
        Ok(NginxPlace::Snippet)
    } else {
        Err(Refused(format!("{dest} is neither in conf.d nor in snippets")))
    }
}

/// Check one nginx file against env `e`'s settings.
pub fn check(e: &EnvSettings, dest: &str, bytes: &[u8]) -> Result<NginxSummary, Refused> {
    let text = std::str::from_utf8(bytes).map_err(|_| Refused(format!("{dest}: not UTF-8")))?;
    let ports: Vec<u16> = e.nginx_ports.clone();
    let upstreams: Vec<Ipv4Addr> = e.nginx_upstreams.clone();
    let rules = NginxRules {
        file_prefix: e.file_prefix.as_deref().unwrap_or(""),
        nginx_prefix: e.nginx_prefix.as_deref().unwrap_or(""),
        hostnames: &e.hostnames,
        www_dirs: &e.www_dirs,
        tls_files: &e.tls_files,
        ports: &ports,
        upstreams: &upstreams,
        includes: &e.nginx_includes,
    };
    if rules.file_prefix.is_empty() || rules.nginx_prefix.is_empty() {
        return Err(Refused(format!("{dest}: the env has no file_prefix or nginx_prefix")));
    }
    crate::rootkinds::check_nginx(text, place_of(dest)?, rules).map_err(|r| Refused(format!("{dest}: {}", r.0)))
}

/// A live file by path, `None` if absent.
pub type LiveOf<'a> = dyn Fn(&str) -> Result<Option<Vec<u8>>, Refused> + 'a;

/// The checks across one deploy's nginx files, with the env's other live nginx files
/// (`live(dest)`, `None` if absent) standing in for those it doesn't carry:
/// - no `server` block (hosts listen on their LAN address, which the allowed `listen` forms
///   don't name: refused until that is designed, 17 Oct);
/// - every upstream a `proxy_pass` names is defined by one of the env's conf.d files;
/// - every include of the env's own snippets names one of its root paths.
pub fn check_set(e: &EnvSettings, files: &[(String, NginxSummary)], live: &LiveOf<'_>) -> Result<(), Refused> {
    let mut all: Vec<(String, NginxSummary)> = files.to_vec();
    for rp in e.root_paths.iter().filter(|rp| rp.kind == RootKind::Nginx) {
        if files.iter().any(|(d, _)| *d == rp.path) {
            continue;
        }
        if let Some(b) = live(&rp.path)? {
            all.push((rp.path.clone(), check(e, &rp.path, &b).map_err(|r| Refused(format!("the live {}", r.0)))?));
        }
    }
    if let Some((d, _)) = files.iter().find(|(_, s)| s.servers > 0) {
        return Err(Refused(format!("{d}: a server block can't be deployed yet (hosts listen on their own address; the server files stay in each host's runbook)")));
    }
    let defined: Vec<&String> = all.iter().filter(|(d, _)| d.starts_with("/etc/nginx/conf.d/")).flat_map(|(_, s)| &s.upstreams_defined).collect();
    // Over every file that will be live, not only this deploy's: a live snippet may still use
    // an upstream this deploy stops defining (review round 1).
    for (d, s) in &all {
        if let Some(u) = s.upstreams_used.iter().find(|u| !defined.contains(u)) {
            return Err(Refused(format!("{d}: proxy_pass names upstream {u}, which none of the env's conf.d files defines")));
        }
        let prefix = format!("/etc/nginx/snippets/{}", e.file_prefix.as_deref().unwrap_or("\0"));
        for inc in s.includes.iter().filter(|i| i.to_string_lossy().starts_with(&prefix)) {
            if !e.root_paths.iter().any(|rp| rp.kind == RootKind::Nginx && Path::new(&rp.path) == inc.as_path()) {
                return Err(Refused(format!("{d}: it includes {}, which isn't one of the env's root paths", inc.display())));
            }
        }
    }
    Ok(())
}

/// The env's nginx root paths among `dests`.
pub fn nginx_dests(e: &EnvSettings, dests: &[String]) -> Vec<PathBuf> {
    dests.iter().filter(|d| e.root_paths.iter().any(|rp| rp.path == **d && rp.kind == RootKind::Nginx)).map(PathBuf::from).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::RootPath;

    const MAPS: &str = "/etc/nginx/conf.d/wiki-maps.conf";
    const SNIP: &str = "/etc/nginx/snippets/wiki-proxy.conf";

    fn env() -> EnvSettings {
        let t = format!(
            "host = \"a\"\n[env.e]\napp = \"wiki\"\napp_dir = \"/services/wiki\"\napp_user = \"wiki\"\nunits = []\ngated = true\npasskeys = [\"{}\"]\norigin = \"https://x\"\nfile_prefix = \"wiki-\"\nnginx_prefix = \"wiki_\"\nhostnames = [\"wiki.example.com\"]\nwww_dirs = [\"/var/www/wiki\"]\ntls_files = [\"/etc/ssl/wiki/fullchain.pem\", \"/etc/ssl/wiki/privkey.pem\"]\nnginx_ports = [8790]\nnginx_upstreams = [\"192.0.2.10\"]\nnginx_includes = []\n[[env.e.root_paths]]\npath = \"\
            {MAPS}\"\nkind = \"nginx\"\nowner = \"root\"\ngroup = \"root\"\nmode = \"0644\"\n[[env.e.root_paths]]\npath = \"\
            {SNIP}\"\nkind = \"nginx\"\nowner = \"root\"\ngroup = \"root\"\nmode = \"0644\"\n",
            crate::passkey::testkit::pinned(&crate::passkey::testkit::key(7))
        );
        crate::settings::Settings::parse(&t).unwrap().env("e").unwrap().clone()
    }

    fn sum(text: &str, dest: &str) -> NginxSummary {
        check(&env(), dest, text.as_bytes()).unwrap()
    }

    #[test]
    fn place_names_the_two_folders_and_nothing_else() {
        assert!(matches!(place_of(MAPS), Ok(NginxPlace::ConfD)));
        assert!(matches!(place_of(SNIP), Ok(NginxPlace::Snippet)));
        for bad in [
            "/etc/nginx/nginx.conf",
            "/etc/nginx/conf.d",
            "/etc/nginx/confdx/wiki-maps.conf",
            "/etc/nginx/sites-enabled/x.conf",
            "/etc/nginx/snippetsx/y.conf",
            "conf.d/wiki-maps.conf",
        ] {
            assert!(place_of(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn check_runs_the_envs_rules_and_names_the_file() {
        assert_eq!(sum("upstream wiki_up { server 127.0.0.1:8790; }\n", MAPS).upstreams_defined, vec!["wiki_up".to_string()]);
        let e = check(&env(), "/etc/nginx/nginx.conf", b"internal;\n").unwrap_err().0;
        assert!(e.contains("neither in conf.d nor in snippets"), "{e}");
        let e = check(&env(), MAPS, &[0xff, 0xfe]).unwrap_err().0;
        assert!(e.starts_with(MAPS) && e.contains("not UTF-8"), "{e}");
        let mut no_prefix = env();
        no_prefix.nginx_prefix = None;
        let e = check(&no_prefix, MAPS, b"upstream wiki_up { server 127.0.0.1:8790; }\n").unwrap_err().0;
        assert!(e.contains("no file_prefix or nginx_prefix"), "{e}");
        let e = check(&env(), MAPS, b"upstream other_up { server 127.0.0.1:8790; }\n").unwrap_err().0;
        assert!(e.starts_with(MAPS), "the file leads the message: {e}");
    }

    #[test]
    fn a_used_upstream_must_be_defined_by_one_of_the_envs_conf_d_files() {
        let conf = "upstream wiki_up { server 127.0.0.1:8790; }\n";
        let snip = "location / { proxy_pass http://wiki_up; }\n";
        // Defined by this deploy's own conf.d file.
        check_set(&env(), &[(MAPS.into(), sum(conf, MAPS)), (SNIP.into(), sum(snip, SNIP))], &|_| Ok(None)).unwrap();
        // Defined by a live conf.d file the deploy doesn't carry.
        check_set(&env(), &[(SNIP.into(), sum(snip, SNIP))], &|d| Ok((d == MAPS).then(|| conf.as_bytes().to_vec()))).unwrap();
        // Defined nowhere: refused, naming the file that uses it.
        let e = check_set(&env(), &[(SNIP.into(), sum(snip, SNIP))], &|_| Ok(None)).unwrap_err().0;
        assert!(e.starts_with(SNIP) && e.contains("proxy_pass names upstream wiki_up") && e.contains("none of the env's conf.d files defines"), "{e}");
    }

    #[test]
    fn an_include_of_its_own_snippets_must_name_one_of_its_root_paths() {
        let with_inc = "location / { include /etc/nginx/snippets/wiki-extra.conf; }\n";
        let s = sum(with_inc, SNIP);
        // wiki-extra.conf is not a root path of the env: refused.
        let e = check_set(&env(), &[(SNIP.into(), s)], &|_| Ok(None)).unwrap_err().0;
        assert!(e.contains(SNIP) && e.contains("it includes /etc/nginx/snippets/wiki-extra.conf, which isn't one of the env's root paths"), "{e}");
        // Adding it to the env's root paths lets it through.
        let mut e2 = env();
        e2.root_paths.push(RootPath { path: "/etc/nginx/snippets/wiki-extra.conf".into(), kind: RootKind::Nginx, owner: "root".into(), group: "root".into(), mode: "0644".into() });
        check_set(&e2, &[(SNIP.into(), sum(with_inc, SNIP))], &|_| Ok(None)).unwrap();
    }

    #[test]
    fn a_server_block_can_come_neither_from_the_deploy_nor_from_a_live_file() {
        let server = "server { listen 443 ssl; server_name wiki.example.com; }\n";
        let s = sum(server, MAPS);
        assert_eq!(s.servers, 1);
        let e = check_set(&env(), &[(MAPS.into(), s)], &|_| Ok(None)).unwrap_err().0;
        assert!(e.starts_with(MAPS) && e.contains("a server block can't be deployed yet"), "{e}");
        // A live file that fails its own check is refused, saying it is the live one.
        let e = check_set(&env(), &[], &|d| Ok((d == MAPS).then(|| "location / { proxy_pass http://127.0.0.1:9999; }\n".as_bytes().to_vec()))).unwrap_err().0;
        assert!(e.contains("the live"), "{e}");
        // And the live reader's own error passes through.
        let e = check_set(&env(), &[], &|_| Err(Refused("cgroup gone".into()))).unwrap_err().0;
        assert!(e.contains("cgroup gone"), "{e}");
    }

    #[test]
    fn the_envs_own_nginx_paths_among_the_dests() {
        assert_eq!(
            nginx_dests(&env(), &["/usr/local/bin/x".into(), SNIP.into(), "/etc/nginx/conf.d/other.conf".into(), MAPS.into()]),
            vec![PathBuf::from(SNIP), PathBuf::from(MAPS)]
        );
        assert!(nginx_dests(&env(), &["/etc/nginx/snippets/wiki-proxy.conf.bak".into()]).is_empty());
    }
}
