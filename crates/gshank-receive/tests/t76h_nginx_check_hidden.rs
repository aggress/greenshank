//! Held-out tests for the nginx check kept from whoever writes the code.

use std::net::Ipv4Addr;
use std::path::PathBuf;

use gshank_receive::rootkinds::{NginxPlace, NginxRules, check_nginx};

fn check(text: &str, place: NginxPlace) -> Result<(), String> {
    let hostnames = vec!["app.example.com".to_string()];
    let www = vec![PathBuf::from("/var/www/signin-idp-down")];
    let tls = vec![PathBuf::from("/etc/ssl/example/privkey.pem")];
    let ports = vec![9091u16];
    let upstreams: Vec<Ipv4Addr> = vec!["192.0.2.10".parse().unwrap()];
    let includes = vec![PathBuf::from("/etc/nginx/snippets/other-protect.conf")];
    let r = NginxRules {
        file_prefix: "signin-",
        nginx_prefix: "signin_",
        hostnames: &hostnames,
        www_dirs: &www,
        tls_files: &tls,
        ports: &ports,
        upstreams: &upstreams,
        includes: &includes,
    };
    check_nginx(text, place, r).map(|_| ()).map_err(|e| e.0)
}

#[test]
fn quoting_escapes_and_siblings() {
    for t in [
        "root \"/var/www/signin-idp-down/\\.\\./x\";",
        "root /var/www/signin-idp-down\\/../x;",
        "root /var/www/signin-idp-down-evil;",
        "root /var/www/signin-idp-down2/x;",
        "root /var/www/signin-idp-down//x;",
        "include /etc/nginx/snippets/signin-a/../../../shadow.conf;",
        "include /etc/nginx/snippets/signin-x.conf.d/y.conf;",
        "include /etc/nginx/snippets/signin-;",
        "include \"/etc/shadow\";",
        "include /etc/nginx/snippets/other-protect.conf.bak;",
        "\"proxy_cache_path\" /etc keys_zone=signin_a:1m;",
        "'set_real_ip_from' 0.0.0.0/0;",
        "set ${other} 1;",
        "auth_request_set ${other_x} 1;",
        "error_page 404 = @named;",
        "error_page 404 /x /y;",
        "ssl_certificate_key /etc/ssl/example/privkey.pem.bak;",
        "access_log /var/log/nginx/signin-access.log.1;",
        "access_log /var/log/nginx/signin-access.log other_fmt;",
        "error_log syslog:server=127.0.0.1;",
    ] {
        assert!(check(&format!("{t}\n"), NginxPlace::Snippet).is_err(), "{t:?} passed");
    }
}

#[test]
fn proxy_pass_forms() {
    for t in [
        "proxy_pass http://127.0.0.1:90910;",
        "proxy_pass http://127.0.0.1:9091@evil;",
        "proxy_pass https://192.0.2.10@evil.example/;",
        "proxy_pass https://192.0.2.10.evil.example/;",
        "proxy_pass https://192.0.2.10:8443/;",
        "proxy_pass http://192.0.2.10/;",
        "proxy_pass https://192.0.2.010/;",
        "proxy_pass HTTP://127.0.0.1:9091;",
        "proxy_pass http://127.0.0.1:9091/a/../b;",
        "proxy_pass http://127.0.0.1:9091 ;x",
        "proxy_pass \"http://127.0.0.1:9091;\";",
        "proxy_pass http://[::1]:22;",
    ] {
        assert!(check(&format!("location /x/ {{ {t} }}\n"), NginxPlace::Snippet).is_err(), "{t:?} passed");
    }
}

#[test]
fn nesting_and_places() {
    assert!(check("location /a/ { location /b/ { server { } } }\n", NginxPlace::Snippet).is_err());
    assert!(check("location /a/ { listen 443; }\n", NginxPlace::Snippet).is_err());
    assert!(check("location /a/ { location /b/ { location /c/ { location /d/ { location /e/ { internal; } } } } }\n", NginxPlace::Snippet).is_err(), "5 deep");
    assert!(check("map $a $signin_x { default 0; server { } }\n", NginxPlace::ConfD).is_err());
    assert!(check("map $a $signin_x { default 0; }\n", NginxPlace::Snippet).is_err(), "map in a snippet");
    assert!(check("upstream signin_u { server 127.0.0.1:9091; }\n", NginxPlace::Snippet).is_err(), "upstream in a snippet");
    assert!(check("server { listen 443 ssl; server_name app.example.com; server { } }\n", NginxPlace::ConfD).is_err());
    assert!(check("server { listen 443 ssl; server_name app.example.com; map $a $signin_y { default 0; } }\n", NginxPlace::ConfD).is_err());
    assert!(check("if ($a) { if ($b) { return 403; } }\n", NginxPlace::Snippet).is_err(), "if in if");
    assert!(check("}\ninternal;\n", NginxPlace::Snippet).is_err(), "a stray close");
    assert!(check(&"internal;\n".repeat(2001), NginxPlace::Snippet).is_err(), "over 2000 directives");
    assert!(check(&format!("default_type {};\n", "a".repeat(1100)), NginxPlace::Snippet).is_err(), "an over-long token");
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

const PIECES: &[&str] = &[
    "server",
    "location",
    "map",
    "geo",
    "upstream",
    "include",
    "root",
    "alias",
    "proxy_pass",
    "set",
    "if",
    "listen",
    "server_name",
    "proxy_cache_path",
    "load_module",
    "set_real_ip_from",
    "{",
    "}",
    ";",
    " ",
    "\n",
    "\"",
    "'",
    "\\",
    "#",
    "$",
    "$signin_x",
    "$other",
    "/etc/shadow",
    "/var/www/signin-idp-down/",
    "http://127.0.0.1:9091",
    "https://192.0.2.10",
    "443 ssl",
    "app.example.com",
    "evil.dev",
    "/etc/nginx/snippets/signin-a.conf",
    "..",
    "default",
    "0",
    "=",
    "~",
    "/x/",
    "(?<other>.)",
    "return",
    "403",
];

/// Random token soup never panics, and nothing that passes holds a refused directive or path.
#[test]
fn randomised_text_never_passes_something_refused() {
    let mut r = Rng(0x1234_5678_9abc_def1);
    for place in [NginxPlace::ConfD, NginxPlace::Snippet] {
        for i in 0..100_000 {
            let n = 1 + r.next() % 16;
            let text: String = (0..n).map(|_| PIECES[(r.next() % PIECES.len() as u64) as usize]).collect();
            // Only what isn't a comment counts (a file that is all comment is refused anyway).
            let code: String = text.lines().map(|l| l.split('#').next().unwrap_or("")).collect::<Vec<_>>().join("\n");
            if check(&text, place).is_ok() {
                let text = &code;
                for bad in ["/etc/shadow", "proxy_cache_path", "load_module", "set_real_ip_from", "evil.dev", "(?<other>", "$other"] {
                    assert!(!text.contains(bad), "#{i} {place:?} {text:?} passed with {bad}");
                }
            }
        }
    }
}

/// Cases from a line-by-line review of the code.
#[test]
fn review_cases() {
    for (t, place) in [
        ("map $a $signin_x { default 0; location /x/ { internal; } }\n", NginxPlace::ConfD),
        ("upstream signin_u { server 127.0.0.1:9091; location /x/ { internal; } }\n", NginxPlace::ConfD),
        ("proxy_set_header X \"a\\\"b\";\n", NginxPlace::Snippet),
        ("add_header X \"a\\\\b\";\n", NginxPlace::Snippet),
        ("rewrite ^/a$ \"/b\\x\" last;\n", NginxPlace::Snippet),
        ("location / { try_files $uri =abc; }\n", NginxPlace::Snippet),
        ("location / { try_files $uri @a-b; }\n", NginxPlace::Snippet),
        ("location / { try_files $uri =4040; }\n", NginxPlace::Snippet),
    ] {
        assert!(check(t, place).is_err(), "{t:?} passed");
    }
    assert!(check("location ~ \"^/a\\.b$\" { internal; }\n", NginxPlace::Snippet).is_ok(), "a backslash in a location regex");
    assert!(check("location / { try_files $uri $uri/ =404; }\nlocation /b/ { try_files $uri @signin_x; }\n", NginxPlace::Snippet).is_ok());
}

/// Code review round (16 Oct, nginx round 1).
#[test]
fn review_round_cases() {
    for (x, place) in [
        ("location ~ \"^/(?\\'host2\\'.*)$\" { return 200; }\n", NginxPlace::Snippet),
        ("location ~ \"^/(?<a\\\"b>.*)$\" { return 200; }\n", NginxPlace::Snippet),
        ("server x { listen 443 ssl; server_name app.example.com; }\n", NginxPlace::ConfD),
        ("rewrite ^/a(.*)b(.*)/(.*)$ /$1/$2/$3 last;\n", NginxPlace::Snippet),
        ("rewrite ^/(.*)$ /x/$1 last;\n", NginxPlace::Snippet),
        ("error_log /var/log/nginx/signin-error.log signin_f;\n", NginxPlace::Snippet),
    ] {
        assert!(check(x, place).is_err(), "{x:?} passed");
    }
    assert!(check("error_log /var/log/nginx/signin-error.log warn;\nindex index-a.html;\nrewrite ^/a$ /b last;\n", NginxPlace::Snippet).is_ok());
}

/// nginx kind review round 2: a flagged directive must be on one line.
#[test]
fn flagged_directives_span_one_line() {
    for t in ["location /x/ {\n    proxy_pass\n        http://127.0.0.1:9091;\n}\n", "location /x/ {\n    auth_request\n    /authz;\n}\n", "location\n /x/ {\n    internal;\n}\n"] {
        assert!(check(t, NginxPlace::Snippet).is_err(), "{t:?} passed");
    }
    assert!(check("location /x/ {\n    proxy_pass http://127.0.0.1:9091\n    ;\n}\n", NginxPlace::Snippet).is_ok(), "a lone ; changes nothing");
}

/// nginx kind review round 3: map lines and upstream TLS settings are marked.
#[test]
fn map_lines_and_upstream_tls_are_flagged() {
    let hostnames = vec!["app.example.com".to_string()];
    let (www, tls, ports, upstreams, includes) = (vec![], vec![], vec![9091u16], vec!["192.0.2.10".parse().unwrap()], vec![]);
    let r = NginxRules {
        file_prefix: "signin-",
        nginx_prefix: "signin_",
        hostnames: &hostnames,
        www_dirs: &www,
        tls_files: &tls,
        ports: &ports,
        upstreams: &upstreams,
        includes: &includes,
    };
    let s = check_nginx("map $a $signin_x {\n    default 0;\n    \"~^\" 1;\n}\n", NginxPlace::ConfD, r).unwrap();
    assert_eq!(s.flagged, vec![1, 2, 3]);
    let s = check_nginx("location /x/ {\n    proxy_ssl_verify off;\n    proxy_ssl_name a.b;\n}\n", NginxPlace::Snippet, r).unwrap();
    assert!(s.flagged.contains(&2) && s.flagged.contains(&3), "{:?}", s.flagged);
}
