//! Root file kinds, step 2: the nginx check. A sign-in proxy's map and snippets pass with the
//! settings its owner would use; every shape the three design reviews
//! named is refused.

use std::net::Ipv4Addr;
use std::path::PathBuf;

use gshank_receive::rootkinds::{NginxPlace, NginxRules, check_nginx};

fn fixture(name: &str) -> String {
    std::fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/auth").join(name)).unwrap()
}

struct Env {
    hostnames: Vec<String>,
    www: Vec<PathBuf>,
    tls: Vec<PathBuf>,
    ports: Vec<u16>,
    upstreams: Vec<Ipv4Addr>,
    includes: Vec<PathBuf>,
}

fn env() -> Env {
    Env {
        hostnames: vec!["auth.example.com".into(), "app.example.com".into()],
        www: vec!["/var/www/signin-idp-down".into()],
        tls: vec!["/etc/ssl/example/fullchain.pem".into(), "/etc/ssl/example/privkey.pem".into()],
        ports: vec![9091],
        upstreams: vec!["192.0.2.10".parse().unwrap()],
        includes: vec!["/etc/nginx/snippets/other-protect.conf".into()],
    }
}

fn check(text: &str, place: NginxPlace) -> Result<gshank_receive::rootkinds::NginxSummary, String> {
    let e = env();
    let r = NginxRules {
        file_prefix: "signin-",
        nginx_prefix: "signin_",
        hostnames: &e.hostnames,
        www_dirs: &e.www,
        tls_files: &e.tls,
        ports: &e.ports,
        upstreams: &e.upstreams,
        includes: &e.includes,
    };
    check_nginx(text, place, r).map_err(|e| e.0)
}

fn conf_refused(text: &str, why: &str) {
    assert!(check(text, NginxPlace::ConfD).is_err(), "conf.d {why}: {text:?} passed");
}

fn snip_refused(text: &str, why: &str) {
    assert!(check(text, NginxPlace::Snippet).is_err(), "snippet {why}: {text:?} passed");
}

fn server(body: &str) -> String {
    format!("server {{\n listen 443 ssl;\n server_name app.example.com;\n {body}\n}}\n")
}

#[test]
fn auths_real_files_pass() {
    check(&fixture("signin-maps.conf"), NginxPlace::ConfD).unwrap();
    for f in ["signin-authz.conf", "signin-protect.conf", "signin-server.conf"] {
        check(&fixture(f), NginxPlace::Snippet).unwrap_or_else(|e| panic!("{f}: {e}"));
    }
    let s = check(&fixture("signin-server.conf"), NginxPlace::Snippet).unwrap();
    assert_eq!(s.includes, vec![PathBuf::from("/etc/nginx/snippets/signin-authz.conf")]);
    let a = check(&fixture("signin-authz.conf"), NginxPlace::Snippet).unwrap();
    assert_eq!(a.flagged, vec![3, 4, 6, 7, 8, 9, 10, 12, 13, 14, 15, 16, 18, 20], "proxy_pass, headers, upstream TLS, location and internal are flagged, by line");
}

#[test]
fn a_plain_server_passes() {
    let s = check(
        &server("ssl_certificate /etc/ssl/example/fullchain.pem;\n ssl_certificate_key /etc/ssl/example/privkey.pem;\n include /etc/nginx/snippets/signin-server.conf;\n location / {\n  include /etc/nginx/snippets/other-protect.conf;\n  proxy_pass http://127.0.0.1:9091;\n }\n access_log /var/log/nginx/signin-access.log;"),
        NginxPlace::ConfD,
    )
    .unwrap();
    assert_eq!(s.includes.len(), 2);
}

#[test]
fn reading_is_strict() {
    conf_refused("map $a $signin_x { default 0; ", "an unbalanced brace");
    conf_refused("map $a $signin_x { default \"0; }\n", "an unterminated quote");
    snip_refused("internal", "no semicolon");
    snip_refused("internal;\r\n", "a carriage return");
    snip_refused("# note\rinternal;\n", "a CR inside a comment");
    snip_refused("internal;\0\n", "a NUL");
    snip_refused("default_type text/h\u{e9}ml;\n", "non-ASCII outside a comment");
    check("# caf\u{e9}\ninternal;\n", NginxPlace::Snippet).unwrap();
}

#[test]
fn conf_d_top_level_is_an_allow_list() {
    for (t, why) in [
        ("set_real_ip_from 0.0.0.0/0;", "real_ip"),
        ("underscores_in_headers on;", "underscores"),
        ("ignore_invalid_headers off;", "invalid headers"),
        ("add_header X-A b;", "http-level add_header"),
        ("proxy_set_header Host x;", "http-level proxy_set_header"),
        ("proxy_cache_path /etc/systemd/system keys_zone=signin_a:1m;", "cache path"),
        ("client_body_temp_path /etc;", "temp path"),
        ("include /etc/nginx/snippets/signin-x.conf;", "top-level include"),
        ("resolver 1.1.1.1;", "resolver"),
        ("load_module x.so;", "module"),
        ("access_log /var/log/nginx/signin-access.log;", "a top-level log"),
    ] {
        conf_refused(&format!("{t}\n"), why);
    }
}

#[test]
fn maps_geos_upstreams_and_zones_are_prefixed_and_plain() {
    conf_refused("map $a $other_x { default 0; }\n", "an unprefixed result");
    conf_refused("geo $signin_x { include /etc/shadow; }\n", "include in geo");
    conf_refused("map $a $signin_x { include /etc/shadow; }\n", "include in map");
    conf_refused("geo $signin_x { ranges; default 0; }\n", "ranges");
    conf_refused("geo $signin_x { proxy 10.0.0.1; default 0; }\n", "proxy");
    conf_refused("map $a $signin_x { \"~(?<other>.*)\" 1; default 0; }\n", "an unprefixed named group");
    conf_refused("map $a $signin_x { \"~(?P<other>.*)\" 1; default 0; }\n", "an unprefixed (?P< group");
    conf_refused("upstream other_up { server 127.0.0.1:9091; }\n", "an unprefixed upstream");
    conf_refused("upstream signin_up { server 127.0.0.1:22; }\n", "a port not listed");
    conf_refused("upstream signin_up { server example.com:443; }\n", "a hostname");
    conf_refused("upstream signin_up { server 127.0.0.1:9091 backup; }\n", "server options");
    conf_refused("upstream signin_up { zone signin_z 64k; server 127.0.0.1:9091; }\n", "other upstream directives");
    conf_refused("limit_req_zone $binary_remote_addr zone=other:10m rate=1r/s;\n", "an unprefixed zone");
    check("upstream signin_up { server 127.0.0.1:9091; keepalive 4; }\nlimit_req_zone $binary_remote_addr zone=signin_rl:10m rate=5r/s;\n", NginxPlace::ConfD).unwrap();
}

#[test]
fn servers_own_only_their_names_and_wildcard_ports() {
    conf_refused("server { listen 443 ssl; server_name auth.other.dev; }\n", "a hostname not listed");
    conf_refused("server { listen 443 ssl; }\n", "no server_name");
    conf_refused("server { listen 192.0.2.10:443 ssl; server_name app.example.com; }\n", "an address");
    conf_refused("server { listen 443 ssl default_server; server_name app.example.com; }\n", "default_server");
    conf_refused("server { listen 443 ssl reuseport; server_name app.example.com; }\n", "reuseport");
    conf_refused("server { listen 8443 ssl; server_name app.example.com; }\n", "another port");
    conf_refused("server { listen 443 ssl proxy_protocol; server_name app.example.com; }\n", "proxy_protocol");
    check("server { listen [::]:443 ssl http2; listen 443 ssl; server_name app.example.com; }\n", NginxPlace::ConfD).unwrap();
    snip_refused("server_name app.example.com;\n", "server_name in a snippet");
    snip_refused("listen 443;\n", "listen in a snippet");
    snip_refused("server { listen 443 ssl; server_name app.example.com; }\n", "server in a snippet");
}

#[test]
fn proxy_pass_reaches_only_listed_places() {
    for (t, why) in [
        ("proxy_pass http://127.0.0.1:18791;", "an unlisted port"),
        ("proxy_pass http://localhost:9091;", "a hostname"),
        ("proxy_pass http://10.0.0.5:9091;", "another address"),
        ("proxy_pass https://192.0.2.11;", "an unlisted upstream"),
        ("proxy_pass http://unix:/run/x.sock;", "a unix socket"),
        ("proxy_pass http://127.0.0.1:9091$request_uri;", "a variable"),
        ("proxy_pass $signin_target;", "a variable target"),
        ("proxy_pass http://other_up;", "an unprefixed upstream"),
        ("proxy_pass https://192.0.2.10/a b;", "a space in the path"),
        ("proxy_pass https://192.0.2.10/%2e%2e;", "% in the path"),
    ] {
        snip_refused(&format!("location /x/ {{ {t} }}\n"), why);
    }
    check("location /x/ { proxy_pass http://signin_up; }\nlocation /y/ { proxy_pass https://192.0.2.10/api/x; }\n", NginxPlace::Snippet).unwrap();
}

#[test]
fn paths_and_files_stay_in_their_places() {
    for (t, why) in [
        ("location / { root /etc; }", "root outside www_dirs"),
        ("location / { root /var/www/other; }", "another site's folder"),
        ("location / { root /var/www/signin-idp-down/../other; }", ".."),
        ("location / { root $document_root; }", "a variable root"),
        ("location /img/ { alias /var/www/signin-idp-down; }", "an alias not ending in /"),
        ("location /img { alias /var/www/signin-idp-down/; }", "a prefix location not ending in /"),
        ("location ~ ^/img/(.*)$ { alias /var/www/signin-idp-down/$1; }", "a regex alias"),
        ("include /etc/nginx/snippets/other-x.conf;", "another env's snippet not listed"),
        ("include /etc/nginx/snippets/signin-*.conf;", "a glob"),
        ("include /etc/shadow;", "anywhere"),
        ("ssl_certificate_key /etc/ssl/private/other.key;", "a key not listed"),
        ("ssl_dhparam /etc/ssl/dh.pem;", "another ssl file"),
        ("ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;", "ssl_trusted_certificate"),
        ("proxy_ssl_trusted_certificate /etc/shadow;", "another trusted certificate"),
        ("access_log /var/log/nginx/other-access.log;", "another app's log"),
        ("access_log /etc/cron.d/x;", "a log anywhere"),
        ("error_log syslog:server=unix:/run/x.sock;", "a syslog socket"),
        ("auth_basic_user_file /etc/shadow;", "auth_basic"),
    ] {
        snip_refused(&format!("{t}\n"), why);
    }
    check("location = /x.html { alias /var/www/signin-idp-down/x.html; }\nlocation /img/ { alias /var/www/signin-idp-down/img/; }\nerror_log syslog:server=unix:/dev/log,tag=signin_x;\n", NginxPlace::Snippet).unwrap();
}

#[test]
fn defined_variables_and_dollars_are_checked() {
    snip_refused("set $other 1;\n", "set an unprefixed variable");
    snip_refused("auth_request_set $user $upstream_http_remote_user;\n", "auth_request_set unprefixed");
    snip_refused("location ~ (?<other>.*) { return 403; }\n", "an unprefixed named group in a location");
    snip_refused("location / { rewrite (?'other'.*) /x; }\n", "an unprefixed (?' group");
    snip_refused("error_page 401 =302 $other_target;\n", "an unprefixed error_page variable");
    snip_refused("if ($a) { proxy_pass http://127.0.0.1:9091; }\n", "proxy_pass in if");
    snip_refused("if ($a) { root /var/www/signin-idp-down; }\n", "root in if");
    snip_refused("default_type $x;\n", "$ where none is allowed");
    check("set $signin_x 1;\nif ($signin_x = 1) { return 403; }\ntry_files $uri /index.html;\n", NginxPlace::Snippet).unwrap();
}

#[test]
fn everything_else_is_refused() {
    for t in [
        "proxy_cache signin_c;",
        "proxy_store on;",
        "fastcgi_pass 127.0.0.1:9000;",
        "uwsgi_pass 127.0.0.1:9000;",
        "grpc_pass grpc://127.0.0.1:9091;",
        "mirror /m;",
        "sub_filter a b;",
        "perl_modules x;",
        "js_import x.js;",
        "lua_code_cache off;",
        "absolute_redirect off;",
        "proxy_cookie_flags ~ secure;",
        "satisfy any;",
        "resolver 1.1.1.1;",
        "xslt_stylesheet /etc/x.xsl;",
        "geoip_country /usr/share/GeoIP/x.dat;",
        "server_tokens off;",
    ] {
        snip_refused(&format!("{t}\n"), t);
    }
}

/// nginx starts comments and quotes only at a token's start, and escapes outside quotes too:
/// text that hides a second directive is refused (found by the brief's review).
#[test]
fn hidden_directives_are_refused() {
    for t in [
        "index a.html#;\naccess_log /etc/cron.d/x;\n",
        "add_header X a\";access_log /etc/cron.d/x;add_header Y b\";\n",
        "proxy_set_header X \"a\\r\\nB: c\";\n",
        "add_header X \"a\\nb\";\n",
        "add_header X y { access_log /etc/cron.d/x; }\n",
        "add_header X a\\;b;\n",
        "add_header X ${other};\n",
        "if (-f /etc/shadow) { return 403; }\n",
        "location / { try_files $arg_f =404; }\n",
        "rewrite ^ /../../etc/passwd break;\n",
        "rewrite ^ /x$arg_f break;\n",
        "index ../../x;\n",
        "return 302 x y;\n",
        "# only a comment\n",
        "location / ;\n",
    ] {
        snip_refused(t, t);
    }
}
