//! The checks on the new kinds of root file (docs/root-kinds.md): account files and
//! tmpfiles files, read as text before anything runs. Only the shapes the design allows pass;
//! anything else is refused, naming the line. Whether a name already exists on the machine,
//! and whether parents are root-controlled, are checked by the helper at install, not here.
//!
//! **Both checks first refuse the whole file** if any byte anywhere, comments and blank lines
//! included, is below 0x20 other than tab and newline, or is 0x7f. systemd ends a line at a
//! lone `\r` or a NUL as well as at `\n`, so `# note\rm signin sudo` would be a comment to us
//! and a membership line to systemd. Non-ASCII is allowed only in `#` comment lines.

use std::path::{Path, PathBuf};

use crate::{Refused, refuse};

/// What an env allows an account file to make.
#[derive(Debug, Clone, Copy)]
pub struct AccountRules<'a> {
    /// The env's `accounts`: the only names a line may make.
    pub accounts: &'a [String],
    /// The env's `tmpfiles_dirs`: the folders an account's home may be, besides `/nonexistent`.
    pub homes: &'a [PathBuf],
}

/// One line of an account file that passed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccountLine {
    /// `u <name> - "<comment>" <home> [/usr/sbin/nologin]`.
    User { name: String, comment: String, home: PathBuf },
    /// `g <name> -`.
    Group { name: String },
}

/// Check an account file (`/etc/sysusers.d/<name>.conf`). Blank lines and lines starting with
/// `#` are skipped. Allowed, and nothing else:
/// - `u <name> - "<comment>" <home>` with an optional fifth field exactly `/usr/sbin/nologin`;
/// - `g <name> -`.
///
/// The type is exactly `u` or `g` (no `u!`, `m`, `r`); the id field exactly `-`; `<name>` is in
/// `rules.accounts` and is a plain account name (1–31 of `a-z 0-9 _ -`, starting with a
/// letter); `<comment>` is double-quoted, 1–100 printable ASCII (0x20–0x7e) with no `"`, `\`,
/// `%` or `:`;
/// `<home>` is `/nonexistent` or exactly one of `rules.homes`. Fields are separated by spaces
/// or tabs. No `%` anywhere, no quotes outside the comment, no line over 512 bytes, no more than
/// 64 lines that count. A name appears in at most one `u` line and at most one `g` line, and
/// never in both (`useradd --user-group` makes the group). The file must make at least one
/// account or group.
pub fn check_accounts(text: &str, rules: AccountRules) -> Result<Vec<AccountLine>, Refused> {
    reject_control_bytes(text)?;
    let mut out = Vec::new();
    let mut users = std::collections::HashSet::new();
    let mut groups = std::collections::HashSet::new();
    let mut counted = 0;
    for line in text.lines() {
        if line.len() > 512 {
            return refuse("an account line is over 512 bytes");
        }
        // Blank means spaces and tabs only: systemd calls a line of Unicode spaces an error.
        if line.trim_matches([' ', '\t']).is_empty() || line.starts_with('#') {
            continue;
        }
        if has_non_ascii(line) {
            return refuse("an account line is not ASCII");
        }
        if line.contains('%') {
            return refuse("% in an account line");
        }
        counted += 1;
        if counted > 64 {
            return refuse("more than 64 account lines");
        }
        let fields = tokenize(line)?;
        match fields.first().copied() {
            Some("u") => out.push(account_user(&fields, rules, &mut users, &mut groups)?),
            Some("g") => out.push(account_group(&fields, rules, &mut users, &mut groups)?),
            _ => return refuse("an account line is not a u or g line"),
        }
    }
    if out.is_empty() {
        return refuse("the account file makes nothing");
    }
    Ok(out)
}

fn account_user(f: &[&str], rules: AccountRules, users: &mut std::collections::HashSet<String>, groups: &mut std::collections::HashSet<String>) -> Result<AccountLine, Refused> {
    if f.len() != 5 && f.len() != 6 {
        return refuse("a u line is not five or six fields");
    }
    let name = f[1];
    if !account_name_ok(name, rules.accounts) {
        return refuse(format!("user name {name:?} is not allowed"));
    }
    if f[2] != "-" {
        return refuse("a u line's id is not -");
    }
    let comment = comment_field(f[3])?;
    if !home_ok(f[4], rules.homes) {
        return refuse(format!("home {:?} is not allowed", f[4]));
    }
    if f.len() == 6 && f[5] != "/usr/sbin/nologin" {
        return refuse("a u line's shell is not /usr/sbin/nologin");
    }
    if groups.contains(name) {
        return refuse(format!("user {name} is also a group line"));
    }
    if !users.insert(name.to_string()) {
        return refuse(format!("user {name} appears twice"));
    }
    Ok(AccountLine::User { name: name.into(), comment, home: PathBuf::from(f[4]) })
}

fn account_group(f: &[&str], rules: AccountRules, users: &mut std::collections::HashSet<String>, groups: &mut std::collections::HashSet<String>) -> Result<AccountLine, Refused> {
    if f.len() != 3 {
        return refuse("a g line is not three fields");
    }
    let name = f[1];
    if !account_name_ok(name, rules.accounts) {
        return refuse(format!("group name {name:?} is not allowed"));
    }
    if f[2] != "-" {
        return refuse("a g line's id is not -");
    }
    if users.contains(name) {
        return refuse(format!("group {name} is also a user line"));
    }
    if !groups.insert(name.to_string()) {
        return refuse(format!("group {name} appears twice"));
    }
    Ok(AccountLine::Group { name: name.into() })
}

/// Split a content line into fields on runs of spaces or tabs, keeping a `"…"` region whole so a
/// quoted comment may hold spaces. The line is already known to be ASCII, so the byte indices are
/// character boundaries. A quote that isn't closed, or is followed by anything but a space, a tab
/// or the line's end, is refused: systemd would join `"x"/y` into one word.
fn tokenize(line: &str) -> Result<Vec<&str>, Refused> {
    let b = line.as_bytes();
    let n = b.len();
    let mut out = Vec::new();
    let mut i = 0;
    while i < n {
        while i < n && (b[i] == b' ' || b[i] == b'\t') {
            i += 1;
        }
        if i >= n {
            break;
        }
        let start = i;
        if b[i] == b'"' {
            i += 1;
            while i < n && b[i] != b'"' {
                i += 1;
            }
            if i >= n {
                return refuse("an account line has an unclosed quote");
            }
            i += 1;
            if i < n && b[i] != b' ' && b[i] != b'\t' {
                return refuse("an account line has text straight after a closing quote");
            }
        } else {
            while i < n && b[i] != b' ' && b[i] != b'\t' {
                i += 1;
            }
        }
        out.push(&line[start..i]);
    }
    Ok(out)
}

fn account_name_ok(name: &str, accounts: &[String]) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 31
        && b[0].is_ascii_lowercase()
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-')
        && accounts.iter().any(|a| a == name)
}

fn comment_field(tok: &str) -> Result<String, Refused> {
    let b = tok.as_bytes();
    if b.len() < 2 {
        return refuse("the comment is not double-quoted");
    }
    if b[0] != b'"' || b[b.len() - 1] != b'"' {
        return refuse("the comment is not double-quoted");
    }
    let inner = &tok[1..b.len() - 1];
    let ib = inner.as_bytes();
    if ib.is_empty() || ib.len() > 100 {
        return refuse("the comment is empty or over 100 characters");
    }
    for c in ib {
        if *c < 0x20 || *c > 0x7e {
            return refuse("the comment has a non-printable byte");
        }
        if matches!(*c, b'"' | b'\\' | b'%' | b':') {
            return refuse("the comment has a forbidden character");
        }
    }
    Ok(inner.to_string())
}

fn home_ok(home: &str, homes: &[PathBuf]) -> bool {
    home == "/nonexistent" || homes.iter().any(|h| h.to_str() == Some(home))
}

/// What an env allows a tmpfiles file to touch.
#[derive(Debug, Clone, Copy)]
pub struct TmpRules<'a> {
    /// The env's `tmpfiles_dirs`: every path must be one of these or inside one.
    pub dirs: &'a [PathBuf],
    /// Accounts a line may name as user: root, the app user, the env's `accounts`.
    pub users: &'a [String],
    /// Groups a line may name: root, the app's group, the env's `accounts`.
    pub groups: &'a [String],
    /// The env's `secret_paths` that are also `tmpfiles_dirs`: inside these, no `f` line, and a
    /// mode that gives others nothing.
    pub secret_dirs: &'a [PathBuf],
}

/// What a tmpfiles line does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TmpKind {
    /// `d`: make the folder if missing; set its mode and owner.
    Dir,
    /// `z`: set the mode and owner of what is there (not recursive).
    Fix,
    /// `f`: make an empty file if missing.
    File,
}

/// One line of a tmpfiles file that passed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TmpLine {
    pub kind: TmpKind,
    /// As written; a glob (`*`, `?`) may appear only in the last part.
    pub path: String,
    pub mode: u32,
    pub user: String,
    pub group: String,
}

/// Check a tmpfiles file (`/etc/tmpfiles.d/<name>.conf`). Blank lines and `#` lines are
/// skipped. Each other line is exactly six fields, `<type> <path> <mode> <user> <group> <age>`,
/// with an optional seventh `<argument>`; age and argument are exactly `-`. Rules:
/// - type exactly `d`, `z` or `f` (no modifiers `+ ! - = ~ ^ $`, no other letter);
/// - path absolute, made of parts of `[A-Za-z0-9._@+-]` only (an allow-list: no `$`, `%`,
///   `\`, quotes, brackets, braces or spaces); no empty part (so no `//` or trailing `/`); no
///   part made only of dots (`.`, `..`, `...`); `*` and `?` only in the last part, at most one
///   `*` there; and the path (with a glob part taken as its folder) equal to or inside one of
///   `rules.dirs`, comparing whole parts (`/etc/signin2` is not inside `/etc/signin`);
/// - mode exactly four characters, each `0`–`7` (so no `+`, `~` or `:`); no setuid, setgid or sticky
///   bit; no write for others;
/// - user in `rules.users` and group in `rules.groups`, by name (never a number or `-`);
/// - inside a `rules.secret_dirs` folder (or on it): no `f` line, and the mode gives others
///   nothing (`mode & 0o007 == 0`);
/// - no line over 512 bytes, at most 64 lines that count, at least one.
pub fn check_tmpfiles(text: &str, rules: TmpRules) -> Result<Vec<TmpLine>, Refused> {
    reject_control_bytes(text)?;
    let mut out = Vec::new();
    let mut counted = 0;
    for line in text.lines() {
        if line.len() > 512 {
            return refuse("a tmpfiles line is over 512 bytes");
        }
        // Blank means spaces and tabs only: systemd calls a line of Unicode spaces an error.
        if line.trim_matches([' ', '\t']).is_empty() || line.starts_with('#') {
            continue;
        }
        if has_non_ascii(line) {
            return refuse("a tmpfiles line is not ASCII");
        }
        counted += 1;
        if counted > 64 {
            return refuse("more than 64 tmpfiles lines");
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() != 6 && fields.len() != 7 {
            return refuse("a tmpfiles line is not six or seven fields");
        }
        let kind = match fields[0] {
            "d" => TmpKind::Dir,
            "z" => TmpKind::Fix,
            "f" => TmpKind::File,
            other => return refuse(format!("tmpfiles type {other:?} is not d, z or f")),
        };
        let effective = tmp_path_ok(fields[1], rules.dirs)?;
        let mode = tmp_mode_ok(fields[2])?;
        if !rules.users.iter().any(|u| u == fields[3]) {
            return refuse(format!("user {:?} is not allowed", fields[3]));
        }
        if !rules.groups.iter().any(|g| g == fields[4]) {
            return refuse(format!("group {:?} is not allowed", fields[4]));
        }
        if fields[5] != "-" {
            return refuse("a tmpfiles age is not -");
        }
        if fields.len() == 7 && fields[6] != "-" {
            return refuse("a tmpfiles argument is not -");
        }
        // systemd takes `*` and `?` literally in `d` and `f` lines: only `z` may glob.
        let glob = fields[1].contains(['*', '?']);
        if glob && kind != TmpKind::Fix {
            return refuse("only a z line may use * or ?");
        }
        // A glob reaches the folders directly in its folder, so a secret folder there counts too.
        let ep = Path::new(&effective);
        if rules.secret_dirs.iter().any(|d| within(ep, d) || (glob && d.parent() == Some(ep))) {
            if kind == TmpKind::File {
                return refuse("a secret folder may not hold a file line");
            }
            if mode & 0o007 != 0 {
                return refuse("a secret folder's mode gives others something");
            }
        }
        out.push(TmpLine { kind, path: fields[1].to_string(), mode, user: fields[3].to_string(), group: fields[4].to_string() });
    }
    if out.is_empty() {
        return refuse("the tmpfiles file makes nothing");
    }
    Ok(out)
}

fn tmp_path_ok(path: &str, dirs: &[PathBuf]) -> Result<String, Refused> {
    if path.as_bytes().first() != Some(&b'/') {
        return refuse("a tmpfiles path is not absolute");
    }
    let rest = &path[1..];
    let parts: Vec<&str> = rest.split('/').collect();
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty() {
            return refuse("a tmpfiles path has an empty part");
        }
        if part.bytes().all(|c| c == b'.') {
            return refuse("a tmpfiles path part is only dots");
        }
        let is_last = i + 1 == parts.len();
        let mut stars = 0;
        for c in part.bytes() {
            let ok = match c {
                b'*' if is_last => {
                    stars += 1;
                    true
                }
                b'?' if is_last => true,
                _ => c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'@' | b'+' | b'-'),
            };
            if !ok {
                return refuse(format!("a tmpfiles path part has a bad byte {c:#04x}"));
            }
        }
        if stars > 1 {
            return refuse("a tmpfiles path has more than one * in its last part");
        }
    }
    let last = parts.last().copied().unwrap_or("");
    let effective = if last.contains('*') || last.contains('?') {
        match rest.rfind('/') {
            Some(cut) => {
                let folder = &rest[..cut];
                if folder.is_empty() { "/".to_string() } else { format!("/{folder}") }
            }
            None => "/".to_string(),
        }
    } else {
        path.to_string()
    };
    let ep = Path::new(&effective);
    if !dirs.iter().any(|d| within(ep, d)) {
        return refuse(format!("path {path:?} is outside the allowed folders"));
    }
    Ok(effective)
}

fn tmp_mode_ok(tok: &str) -> Result<u32, Refused> {
    let b = tok.as_bytes();
    if b.len() != 4 || !b.iter().all(|c| c.is_ascii_digit() && *c <= b'7') {
        return refuse(format!("mode {tok:?} is not four octal digits"));
    }
    let mut v = 0u32;
    for c in b {
        v = v * 8 + u32::from(c - b'0');
    }
    if v & 0o7000 != 0 {
        return refuse(format!("mode {tok:?} sets setuid, setgid or sticky"));
    }
    if v & 0o002 != 0 {
        return refuse(format!("mode {tok:?} gives others write"));
    }
    Ok(v)
}

/// Refuse a whole file if any byte, comments included, is below 0x20 other than tab and
/// newline, or is 0x7f. systemd ends a line at a lone `\r` or a NUL, so these could hide a line.
fn reject_control_bytes(text: &str) -> Result<(), Refused> {
    for (i, b) in text.bytes().enumerate() {
        if (b < 0x20 && b != b'\t' && b != b'\n') || b == 0x7f {
            return refuse(format!("a control byte 0x{b:02x} at byte {i}"));
        }
    }
    Ok(())
}

fn has_non_ascii(line: &str) -> bool {
    line.bytes().any(|b| b >= 0x80)
}

/// Whether `p` is `dir` or inside it, by whole parts.
pub fn within(p: &Path, dir: &Path) -> bool {
    p.starts_with(dir)
}

/// Where an nginx file goes, which decides what its top level may hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NginxPlace {
    /// `/etc/nginx/conf.d/<file_prefix>….conf`: read inside nginx's `http { }`.
    ConfD,
    /// `/etc/nginx/snippets/<file_prefix>….conf`: included inside a `server` or `location`.
    Snippet,
}

/// What an env's nginx files may name (its `envs.toml` settings).
#[derive(Debug, Clone, Copy)]
pub struct NginxRules<'a> {
    /// `file_prefix`, e.g. `signin-`: its own snippets and log names start with it.
    pub file_prefix: &'a str,
    /// `nginx_prefix`, e.g. `signin_`: every variable, map, upstream and zone it defines.
    pub nginx_prefix: &'a str,
    pub hostnames: &'a [String],
    /// Folders under `/var/www/` that `root` and `alias` may point into.
    pub www_dirs: &'a [PathBuf],
    /// Exact paths `ssl_certificate` and `ssl_certificate_key` may name.
    pub tls_files: &'a [PathBuf],
    /// Local ports `proxy_pass` and `upstream` may reach on 127.0.0.1 / [::1].
    pub ports: &'a [u16],
    /// Addresses `proxy_pass https://` and `upstream … :443` may reach.
    pub upstreams: &'a [std::net::Ipv4Addr],
    /// Other envs' snippets this env may include, exactly.
    pub includes: &'a [PathBuf],
}

/// What a passing nginx file names, for the helper and the approval page.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NginxSummary {
    /// Every `include` path, in order (each must itself be a checked file on the machine).
    pub includes: Vec<PathBuf>,
    /// 1-based line numbers of every `proxy_pass`, `root`, `alias`, `auth_request`,
    /// `auth_request_set`, `add_header`, `proxy_set_header`, `proxy_hide_header`,
    /// `more_clear_input_headers`, `include`, `rewrite`, `return` and `server` directive: shown in
    /// red when changed.
    pub flagged: Vec<usize>,
    /// How many `server` blocks it has (the installer refuses them for now: hosts listen on
    /// their LAN address, which the allowed `listen` forms don't name; 17 Oct).
    pub servers: usize,
    /// The `upstream` names it defines, and the ones its `proxy_pass` lines use: the
    /// installer checks each used one is defined by one of the env's conf.d files.
    pub upstreams_defined: Vec<String>,
    pub upstreams_used: Vec<String>,
}

/// Check an nginx file (docs/root-kinds.md, "nginx"). The whole file is refused at the first
/// thing outside the allow-list, naming its line. Reading:
/// - the control-byte rule of this module (non-ASCII only inside `#` comments);
/// - tokens as nginx splits them (`ngx_conf_read_token`): whitespace, `;` and `{` end a token;
///   `}` counts only at a token's start. A token is quoted only if its *first* character is `"`
///   or `'`, and the closing quote must be followed by whitespace, `;`, `{` or `)`. `#` starts a
///   comment only at a token's start. Refused: `#`, `"`, `'`, `}`, `\` or `${` inside an
///   unquoted token; `\` in a quoted token except in a regex argument (a `~` map key, a
///   `location ~`/`~*` uri, `rewrite`'s first argument, an `if` regex); any `\n`, `\r` or `\t`
///   escape anywhere; `{` after any directive but `map`, `geo`, `upstream`, `server`,
///   `location` and `if`, and `;` straight after those six; an unterminated quote, an
///   unbalanced brace, a directive with no `;`, a token over 1024 bytes, a file with no
///   directive. No more than 2000 directives, nesting at most 4 deep.
///
/// **Top level of a `ConfD` file**, only:
/// - `map <source> <result> { … }` and `geo [<source>] <result> { … }`: `<result>` is
///   `$<nginx_prefix>…`. The body holds only `<key> <value>;` pairs and `default <value>;`,
///   plus `hostnames;` and `volatile;` (map). No `include`, `ranges`, `proxy`, `delete`.
/// - `upstream <nginx_prefix>… { … }`: only `keepalive <n>;` and `server <target>;`, the target
///   exactly `127.0.0.1:<port in ports>`, `[::1]:<port in ports>` or `<upstreams address>:443`,
///   with no further options.
/// - `limit_req_zone <key> zone=<nginx_prefix>…:<size> rate=<n>r/s|r/m;`,
///   `limit_conn_zone <key> zone=<nginx_prefix>…:<size>;`, and `log_format <nginx_prefix>… …;`.
/// - `server { … }`: every `server_name` argument in `hostnames`, at least one; `listen` exactly
///   one of `80`, `443 ssl`, `[::]:80`, `[::]:443 ssl`, each optionally followed by `http2`.
///
/// **Inside `server` and `location`, and the top level of a `Snippet`**, only:
/// - `location [=|~|~*|^~] <uri> { … }` (in a `Snippet` too); `internal`, `default_type`,
///   `charset`, `expires`, `client_max_body_size`, `return <3 digits> [<text or URL>]`;
/// - `try_files`: each argument `$uri`, `$uri/` or a literal path (the Paths rule below); the
///   last may instead be `=<3 digits>` or `@<[a-z0-9_]+>`;
/// - `rewrite <regex> <replacement> [last|break|redirect|permanent]`: the replacement's only
///   variables are `$1`–`$9`, and it has no `.` or `..` part;
/// - `index`: 1–4 names of `[A-Za-z0-9._-]`, none made only of dots;
/// - `error_page <codes…> [=<code>] <target>`, target a path starting `/` or one
///   `$<nginx_prefix>…` variable;
/// - `if (<test>) { … }` holding only `return`, `set` and `add_header`; the test exactly
///   `($v)` or `($v <op> <literal>)`, with `op` one of `= != ~ ~* !~ !~*` (no `-f`, `-d`, `-e`,
///   `-x` file tests);
/// - `proxy_pass <url>`: no `$`; `http://127.0.0.1:<port>` or `http://[::1]:<port>` with the
///   port in `ports`, `https://<upstreams address>`, or `http://<a name starting
///   nginx_prefix>` (the helper checks, with includes expanded, that it is an upstream this env
///   defines); optionally followed by a path of `[A-Za-z0-9/._-]` with no `.` or `..` part;
/// - `proxy_set_header`, `proxy_http_version`, `proxy_read_timeout`, `proxy_connect_timeout`,
///   `proxy_send_timeout`, `proxy_buffering`, `proxy_redirect`, `proxy_hide_header`,
///   `proxy_pass_request_body`, `proxy_ssl_server_name`, `proxy_ssl_name`,
///   `proxy_ssl_verify`, `proxy_ssl_verify_depth`, and
///   `proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt` only;
/// - `add_header`, `more_clear_input_headers`, `set $<nginx_prefix>… <value>`, `auth_request
///   <uri>`, `auth_request_set $<nginx_prefix>… <value>`, `allow`, `deny`, `limit_req
///   zone=<nginx_prefix>… …`, `limit_conn <nginx_prefix>… <n>`, `gzip`, `gzip_types`;
/// - `root <path>` inside a `www_dirs` folder; `alias <path>` the same, only in a `location =`
///   block or in a prefix location (no modifier) whose uri ends in `/` with the alias ending in
///   `/`;
/// - `include <path>`: `/etc/nginx/snippets/<file_prefix>….conf`, one of `includes`, or
///   `/etc/nginx/mime.types`; no glob;
/// - `ssl_certificate` / `ssl_certificate_key <one of tls_files>`, `ssl_protocols`,
///   `ssl_ciphers`, `ssl_prefer_server_ciphers`, `ssl_session_timeout`;
/// - `access_log` / `error_log` to `/var/log/nginx/<file_prefix>access.log` or
///   `…error.log` (an access log optionally followed by a `<nginx_prefix>…` format, an error
///   log by one level from `debug` to `emerg`), `off`, or exactly
///   `syslog:server=unix:/dev/log` optionally followed by `,tag=<nginx_prefix>…` (nginx needs a
///   server; any other server is refused).
///
/// A `Snippet` may not hold `listen`, `server_name` or `server`; a `location` inside a
/// `location` is allowed (nginx allows it), a `server` inside anything is not.
///
/// **Paths** (`root`, `alias`, `include`, logs, TLS files, the trusted certificate) are
/// absolute, with no `.` or `..` part, no `//`, and only `[A-Za-z0-9/._-]`.
///
/// **`$`** may appear only in arguments of `try_files`, `return`, `rewrite`, `set`, `if`,
/// `add_header`, `proxy_set_header`, `auth_request_set`, `map`/`geo` (source, result, keys,
/// values), `limit_*_zone` keys, `log_format`, `location` regexes and the `error_page` target
/// above. A variable this file *defines* (`map`/`geo` result, `set`, `auth_request_set`, and
/// every named regex group in any regex, written `(?<n>`, `(?P<n>` or `(?'n'`) starts with
/// `nginx_prefix`.
pub fn check_nginx(text: &str, place: NginxPlace, rules: NginxRules) -> Result<NginxSummary, Refused> {
    reject_control_bytes(text)?;
    let items = nginx_tokenize(text)?;
    let mut ctx = Ctx { rules, flagged: Vec::new(), includes: Vec::new(), servers: 0, upstreams_defined: Vec::new(), upstreams_used: Vec::new() };
    let mut dirs = 0usize;
    let mut i = 0usize;
    let mut root = Vec::new();
    parse_block(&items, &mut i, &mut dirs, 0, false, &mut root)?;
    if i < items.len() {
        return refuse("an unbalanced brace");
    }
    if root.is_empty() {
        return refuse("a file with no directive");
    }
    ctx.check_block(NginxCtx::from_top(place), &root)?;
    Ok(NginxSummary { includes: ctx.includes, flagged: ctx.flagged, servers: ctx.servers, upstreams_defined: ctx.upstreams_defined, upstreams_used: ctx.upstreams_used })
}

/// What an `alias` may do, decided by the kind of `location` that holds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LocKind {
    /// `location =`: any path.
    Free,
    /// A prefix location whose uri ends in `/`: the alias must end in `/`.
    Trailing,
    /// A regex or bare-prefix location: no alias.
    Forbidden,
}

/// A context: which place and level a directive sits in. Block bodies are a level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NginxCtx {
    /// conf.d top level: only map, geo, upstream, limit_*_zone, log_format and server.
    ConfTop,
    /// A `Snippet` top level: the inside-server set, without listen/server_name/server.
    SnipTop,
    /// A `server` body: the inside-server set plus listen and server_name.
    Server,
    /// A `location` body: the inside-server set (nested location allowed), with the
    /// location's kind deciding what an `alias` inside it may do.
    Location { kind: LocKind },
    /// An `if` body: only return, set and add_header.
    IfBody,
    /// A `map` or `geo` body: `<key> <value>;`, `default <value>;`, and (map) `hostnames;`/`volatile;`.
    MapBody { map: bool },
    /// An `upstream` body: only `keepalive <n>;` and `server <target>;`.
    Upstream,
}

impl NginxCtx {
    fn from_top(place: NginxPlace) -> NginxCtx {
        match place {
            NginxPlace::ConfD => NginxCtx::ConfTop,
            NginxPlace::Snippet => NginxCtx::SnipTop,
        }
    }
}

/// Everything the walk needs, shared: the rules, the defined variables and the summary.
struct Ctx<'a> {
    rules: NginxRules<'a>,
    flagged: Vec<usize>,
    includes: Vec<PathBuf>,
    servers: usize,
    upstreams_defined: Vec<String>,
    upstreams_used: Vec<String>,
}

#[derive(Debug, Clone)]
struct Tok {
    raw: String,
    line: usize,
    quoted: bool,
    backslash: bool,
}

struct Dir {
    name: Tok,
    args: Vec<Tok>,
    line: usize,
    block: Option<Vec<Dir>>,
}

enum Item {
    Word(Tok),
    Open,
    Close,
    Semi,
}

/// Split the file into items as nginx does (`ngx_conf_read_token`): whitespace, `;` and `{`
/// end a token, `}` counts only at a token's start, a token is quoted only if its first
/// character is `"` or `'`, and `#` starts a comment only at a token's start. Refuses the
/// shapes the spec names as it reads them.
fn nginx_tokenize(text: &str) -> Result<Vec<Item>, Refused> {
    let b = text.as_bytes();
    let n = b.len();
    let mut line_of = vec![1usize; n.max(1)];
    let mut ln = 1usize;
    for (idx, &by) in b.iter().enumerate() {
        line_of[idx] = ln;
        if by == b'\n' {
            ln += 1;
        }
    }
    let mut items = Vec::new();
    let mut i = 0usize;
    while i < n {
        let c = b[i];
        let line = line_of[i];
        if c == b' ' || c == b'\t' || c == b'\n' {
            i += 1;
            continue;
        }
        if c == b'#' {
            while i < n && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if c == b'{' {
            items.push(Item::Open);
            i += 1;
            continue;
        }
        if c == b'}' {
            items.push(Item::Close);
            i += 1;
            continue;
        }
        if c == b';' {
            items.push(Item::Semi);
            i += 1;
            continue;
        }
        let (tok, next) = if c == b'"' || c == b'\'' { read_quoted(b, n, i, line)? } else { read_unquoted(b, n, i, line)? };
        items.push(Item::Word(tok));
        i = next;
    }
    Ok(items)
}

fn read_unquoted(b: &[u8], n: usize, start: usize, line: usize) -> Result<(Tok, usize), Refused> {
    let mut i = start;
    while i < n {
        let c = b[i];
        if c == b' ' || c == b'\t' || c == b'\n' || c == b';' || c == b'{' {
            break;
        }
        if c == b'#' || c == b'"' || c == b'\'' || c == b'}' || c == b'\\' {
            return refuse("a #, quote, } or backslash inside an unquoted token");
        }
        if c == b'$' && i + 1 < n && b[i + 1] == b'{' {
            return refuse("${ in an unquoted token");
        }
        if c >= 0x80 {
            return refuse("non-ASCII in a token");
        }
        i += 1;
    }
    let raw = tok_str(b, start, i)?;
    Ok((Tok { raw, line, quoted: false, backslash: false }, i))
}

fn read_quoted(b: &[u8], n: usize, start: usize, line: usize) -> Result<(Tok, usize), Refused> {
    let quote = b[start];
    let mut i = start + 1;
    let mut backslash = false;
    while i < n {
        let c = b[i];
        if c == b'\\' {
            if i + 1 >= n {
                return refuse("an unterminated quote");
            }
            let nx = b[i + 1];
            // \n \r \t become control bytes; \' and \" become quotes nginx then reads inside a
            // regex (a named group `(?\'x\'`), so all are refused.
            if matches!(nx, b'n' | b'r' | b't' | b'\'' | b'"') {
                return refuse(format!("a \\{nx} escape in a quoted token"));
            }
            backslash = true;
            i += 2;
            continue;
        }
        if c == quote {
            i += 1;
            if i < n && !matches!(b[i], b' ' | b'\t' | b'\n' | b';' | b'{' | b')') {
                return refuse("text straight after a closing quote");
            }
            let raw = tok_str(b, start, i)?;
            return Ok((Tok { raw, line, quoted: true, backslash }, i));
        }
        if c >= 0x80 {
            return refuse("non-ASCII in a token");
        }
        i += 1;
    }
    refuse("an unterminated quote")
}

/// A token slice is always ASCII (non-ASCII bytes were refused), so this never splits a
/// character; the UTF-8 fallback only guards an impossible case.
fn tok_str(b: &[u8], start: usize, i: usize) -> Result<String, Refused> {
    if i - start > 1024 {
        return refuse("a token is over 1024 bytes");
    }
    match std::str::from_utf8(&b[start..i]) {
        Ok(s) => Ok(s.to_string()),
        Err(_) => refuse("a token is not UTF-8"),
    }
}

/// Parse a block body until its `}` (or EOF at the top level), enforcing the limits: at most
/// 2000 directives, nesting at most 4 deep, and the brace rules for block directives.
fn parse_block(items: &[Item], i: &mut usize, dirs: &mut usize, depth: usize, in_upstream: bool, out: &mut Vec<Dir>) -> Result<(), Refused> {
    loop {
        if *i >= items.len() {
            if depth > 0 {
                return refuse("an unbalanced brace (a missing })");
            }
            return Ok(());
        }
        match &items[*i] {
            Item::Close => {
                if depth == 0 {
                    return refuse("an unbalanced brace (an extra })");
                }
                *i += 1;
                return Ok(());
            }
            Item::Open => return refuse("an unexpected {"),
            Item::Semi => return refuse("an empty statement"),
            Item::Word(name) => {
                let name = name.clone();
                *i += 1;
                let mut args = Vec::new();
                while let Some(Item::Word(t)) = items.get(*i) {
                    args.push(t.clone());
                    *i += 1;
                }
                *dirs += 1;
                if *dirs > 2000 {
                    return refuse("more than 2000 directives");
                }
                let line = name.line;
                // Inside an upstream body, `server` is a plain directive, not a block.
                let is_block_name = if in_upstream {
                    matches!(name.raw.as_str(), "map" | "geo" | "upstream" | "location" | "if")
                } else {
                    matches!(name.raw.as_str(), "map" | "geo" | "upstream" | "server" | "location" | "if")
                };
                if *i >= items.len() {
                    return refuse("a directive with no ;");
                }
                let block = match &items[*i] {
                    Item::Semi => {
                        if is_block_name {
                            return refuse(format!("{} needs a block, not ;", name.raw));
                        }
                        *i += 1;
                        None
                    }
                    Item::Open => {
                        if !is_block_name {
                            return refuse(format!("a {{ after {} is not allowed", name.raw));
                        }
                        *i += 1;
                        if depth + 1 > 4 {
                            return refuse("nesting over 4 deep");
                        }
                        let mut body = Vec::new();
                        parse_block(items, i, dirs, depth + 1, name.raw == "upstream", &mut body)?;
                        Some(body)
                    }
                    _ => return refuse("a directive with no ;"),
                };
                out.push(Dir { name, args, line, block });
            }
        }
    }
}

impl<'a> Ctx<'a> {
    /// Walk a block in the given context, checking every directive.
    fn check_block(&mut self, ctx: NginxCtx, dirs: &[Dir]) -> Result<(), Refused> {
        let mut has_server_name = false;
        for d in dirs {
            if ctx == NginxCtx::Server && d.name.raw == "server_name" {
                has_server_name = true;
            }
            self.check_dir(ctx, d)?;
        }
        if ctx == NginxCtx::Server && !has_server_name {
            return refuse("a server has no server_name");
        }
        Ok(())
    }

    fn check_dir(&mut self, ctx: NginxCtx, d: &Dir) -> Result<(), Refused> {
        let args = d.args.as_slice();
        // In a map/geo body the first token is a key, not a directive name.
        if !matches!(ctx, NginxCtx::MapBody { .. }) && !is_directive_name(&d.name) {
            return refuse(format!("a directive name {:?} on line {} is not plain", d.name.raw, d.line));
        }
        let name = d.name.raw.as_str();
        // map, geo, upstream and if bodies hold plain lines only, never a block.
        if d.block.is_some() && matches!(ctx, NginxCtx::MapBody { .. } | NginxCtx::Upstream | NginxCtx::IfBody) {
            return refuse(format!("line {}: a block inside a map, geo, upstream or if body", d.line));
        }
        self.dispatch(ctx, &d.name, args, d.line)?;
        // Recurse into the block in its own context.
        if let Some(body) = &d.block {
            let sub = match name {
                "map" => NginxCtx::MapBody { map: true },
                "geo" => NginxCtx::MapBody { map: false },
                "upstream" => NginxCtx::Upstream,
                "server" => NginxCtx::Server,
                "location" => {
                    let kind = self.location_kind(&d.args)?;
                    NginxCtx::Location { kind }
                }
                "if" => NginxCtx::IfBody,
                _ => return refuse(format!("{} opens a block with no context", name)),
            };
            self.check_block(sub, body)?;
        }
        Ok(())
    }

    fn dispatch(&mut self, ctx: NginxCtx, name: &Tok, args: &[Tok], line: usize) -> Result<(), Refused> {
        // A map or geo body line decides a variable other lines act on (a CSRF verdict, say):
        // every one is marked (nginx review round 3).
        if matches!(ctx, NginxCtx::MapBody { .. }) {
            self.flagged.push(line);
        } else if self.flagged_by(&name.raw) {
            // Marked by its line, so it must be on one: a change on a second line would show
            // unmarked (nginx review round 2).
            if args.iter().any(|a| a.line != name.line) {
                return refuse(format!("line {}: {} must be on one line", name.line, name.raw));
            }
            self.flagged.push(line);
        }
        let nm = name.raw.as_str();
        // A `\` is nginx's escape: allowed only where a regex is (a location uri, rewrite's
        // pattern, an if test; map keys are checked in map_body).
        if !matches!(ctx, NginxCtx::MapBody { .. }) {
            let regex_args: &[Tok] = match nm {
                "location" | "if" => args,
                "rewrite" => args.get(..1).unwrap_or(&[]),
                _ => &[],
            };
            for a in args {
                if a.backslash && !regex_args.iter().any(|r| std::ptr::eq(r, a)) {
                    return refuse(format!("line {line}: a backslash in {nm} outside a regex"));
                }
            }
        }
        // `$` may appear only in the arguments of the directives that name it.
        if !matches!(ctx, NginxCtx::MapBody { .. }) && !dollar_ok(nm) {
            for a in args {
                if a.raw.contains('$') {
                    return refuse(format!("a $ in {nm} is not allowed"));
                }
            }
        }
        match ctx {
            NginxCtx::ConfTop => self.conf_top(nm, args),
            NginxCtx::Server => self.server_body(nm, args),
            NginxCtx::SnipTop => self.inside(nm, args, None),
            NginxCtx::Location { kind } => self.inside(nm, args, Some(kind)),
            NginxCtx::IfBody => self.if_body(nm, args),
            NginxCtx::MapBody { map } => self.map_body(map, name, args),
            NginxCtx::Upstream => self.upstream_body(nm, args),
        }
    }

    /// conf.d top level: only the http-level building blocks.
    fn conf_top(&mut self, name: &str, args: &[Tok]) -> Result<(), Refused> {
        match name {
            "map" => self.map_or_geo("map", true, args),
            "geo" => self.map_or_geo("geo", false, args),
            "upstream" => self.upstream_head(args),
            "limit_req_zone" => self.limit_req_zone(args),
            "limit_conn_zone" => self.limit_conn_zone(args),
            "log_format" => self.log_format(args),
            "server" => {
                self.servers += 1;
                need_none(args)
            }
            _ => refuse(format!("{name} is not allowed at the top of a conf.d file")),
        }
    }

    /// A server body: the inside set plus listen and server_name.
    fn server_body(&mut self, name: &str, args: &[Tok]) -> Result<(), Refused> {
        match name {
            "listen" => self.listen(args),
            "server_name" => self.server_name(args),
            _ => self.inside(name, args, None),
        }
    }

    fn if_body(&mut self, name: &str, args: &[Tok]) -> Result<(), Refused> {
        match name {
            "return" => self.return_directive(args),
            "set" => self.set(args),
            "add_header" => self.add_header(args),
            _ => refuse(format!("{name} is not allowed in an if block")),
        }
    }

    /// A map/geo body: `<key> <value>;`, `default <value>;`, and (map) `hostnames;`/`volatile;`.
    fn map_body(&mut self, is_map: bool, key: &Tok, args: &[Tok]) -> Result<(), Refused> {
        match key.raw.as_str() {
            "hostnames" if is_map => {
                if !args.is_empty() {
                    return refuse("hostnames takes no argument");
                }
                Ok(())
            }
            "volatile" if is_map => {
                if !args.is_empty() {
                    return refuse("volatile takes no argument");
                }
                Ok(())
            }
            "default" => {
                if args.len() != 1 {
                    return refuse("a default is not one field");
                }
                self.no_backslash(&args[0])
            }
            _ => {
                // `<key> <value>;`: the key is the first token and is a map key, not a name.
                if args.len() != 1 {
                    return refuse("a map pair is not key and value");
                }
                if matches!(key.raw.as_str(), "include" | "ranges" | "proxy" | "delete") {
                    return refuse(format!("a map body has the reserved key {:?}", key.raw));
                }
                self.map_key(key)?;
                self.no_backslash(&args[0])
            }
        }
    }

    /// An upstream body: only keepalive and server.
    fn upstream_body(&mut self, name: &str, args: &[Tok]) -> Result<(), Refused> {
        match name {
            "keepalive" => self.keepalive(args),
            "server" => self.upstream_server(args),
            _ => refuse(format!("{name} is not allowed in an upstream")),
        }
    }

    /// The inside-server-and-location (and Snippet top level) set.
    fn inside(&mut self, name: &str, args: &[Tok], alias_kind: Option<LocKind>) -> Result<(), Refused> {
        match name {
            "location" => Ok(()),
            "internal" => need_none(args),
            "default_type" => need_one_plain(args),
            "charset" => need_one_plain(args),
            "expires" => need_one_plain(args),
            "client_max_body_size" => need_one_plain(args),
            "return" => self.return_directive(args),
            "try_files" => self.try_files(args),
            "rewrite" => self.rewrite(args),
            "index" => self.index(args),
            "error_page" => self.error_page(args),
            "if" => self.if_directive(args),
            "proxy_pass" => self.proxy_pass(args),
            "proxy_set_header" => self.proxy_set_header(args),
            "proxy_http_version" => need_one_plain(args),
            "proxy_read_timeout" => need_one_plain(args),
            "proxy_connect_timeout" => need_one_plain(args),
            "proxy_send_timeout" => need_one_plain(args),
            "proxy_buffering" => need_one_plain(args),
            "proxy_redirect" => self.proxy_redirect(args),
            "proxy_hide_header" => need_one_plain(args),
            "proxy_pass_request_body" => need_one_plain(args),
            "proxy_ssl_server_name" => need_one_plain(args),
            "proxy_ssl_name" => need_one_plain(args),
            "proxy_ssl_verify" => need_one_plain(args),
            "proxy_ssl_verify_depth" => need_one_int(args),
            "proxy_ssl_trusted_certificate" => self.trusted_certificate(args),
            "add_header" => self.add_header(args),
            "more_clear_input_headers" => need_at_least_one(args),
            "set" => self.set(args),
            "auth_request" => self.auth_request(args),
            "auth_request_set" => self.auth_request_set(args),
            "allow" => need_one_plain(args),
            "deny" => need_one_plain(args),
            "limit_req" => self.limit_req(args),
            "limit_conn" => self.limit_conn(args),
            "gzip" => need_none_or_plain(args),
            "gzip_types" => need_at_least_one(args),
            "root" => self.root(args),
            "alias" => self.alias(alias_kind, args),
            "include" => self.include(args),
            "ssl_certificate" => self.tls_file(args),
            "ssl_certificate_key" => self.tls_file(args),
            "ssl_protocols" => need_at_least_one(args),
            "ssl_ciphers" => need_one_plain(args),
            "ssl_prefer_server_ciphers" => need_one_plain(args),
            "ssl_session_timeout" => need_one_plain(args),
            "access_log" => self.log(args, false),
            "error_log" => self.log(args, true),
            _ => refuse(format!("{name} is not allowed here")),
        }
    }

    // ---- directive argument checks -------------------------------------

    fn map_or_geo(&mut self, name: &str, is_map: bool, args: &[Tok]) -> Result<(), Refused> {
        // map <source> <result> { }  or  geo [<source>] <result> { }
        if is_map {
            if args.len() != 2 {
                return refuse("a map is not two fields");
            }
            if !is_var_ref(&args[0]) {
                return refuse("a map source is not a variable");
            }
            self.def_var(&args[1].raw, args[1].line)
        } else {
            match args.len() {
                1 => self.def_var(&args[0].raw, args[0].line),
                2 => {
                    if !is_var_ref(&args[0]) {
                        return refuse("a geo source is not a variable");
                    }
                    self.def_var(&args[1].raw, args[1].line)
                }
                _ => refuse(format!("{name} is not one or two fields")),
            }
        }
    }

    fn upstream_head(&mut self, args: &[Tok]) -> Result<(), Refused> {
        if args.len() != 1 {
            return refuse("an upstream is not one field");
        }
        let name = &args[0].raw;
        if !name.starts_with(self.rules.nginx_prefix) || !plain_ident(name) {
            return refuse("an upstream name is not prefixed and plain");
        }
        self.upstreams_defined.push(name.clone());
        Ok(())
    }

    fn keepalive(&self, args: &[Tok]) -> Result<(), Refused> {
        if args.len() != 1 || !args[0].raw.bytes().all(|b| b.is_ascii_digit()) {
            return refuse("a keepalive is not a number");
        }
        Ok(())
    }

    fn upstream_server(&self, args: &[Tok]) -> Result<(), Refused> {
        if args.len() != 1 {
            return refuse("an upstream server is not one field");
        }
        self.upstream_target(&args[0].raw)
    }

    fn upstream_target(&self, raw: &str) -> Result<(), Refused> {
        // exactly 127.0.0.1:<port in ports>, [::1]:<port in ports> or <upstreams address>:443
        if let Some(port) = local_port(raw) {
            if !self.rules.ports.contains(&port) {
                return refuse(format!("an upstream port {port} is not listed"));
            }
            return Ok(());
        }
        let Some((addr, port)) = raw.rsplit_once(':') else {
            return refuse("an upstream target has no :port");
        };
        if port != "443" {
            return refuse("an upstream https target is not :443");
        }
        let ip: std::net::Ipv4Addr = addr.parse().map_err(|_| Refused("an upstream https address is not an IPv4 address".into()))?;
        if !self.rules.upstreams.contains(&ip) {
            return refuse("an upstream https address is not listed");
        }
        Ok(())
    }

    fn limit_req_zone(&mut self, args: &[Tok]) -> Result<(), Refused> {
        // <key> zone=<prefix>…:<size> rate=<n>r/s|r/m
        if args.len() != 3 {
            return refuse("a limit_req_zone is not three fields");
        }
        self.var_ref(&args[0])?;
        self.zone_key(&args[1])?;
        if !is_rate(&args[2].raw) {
            return refuse("a limit_req_zone rate is not rate=<n>r/s or rate=<n>r/m");
        }
        Ok(())
    }

    fn limit_conn_zone(&mut self, args: &[Tok]) -> Result<(), Refused> {
        // <key> zone=<prefix>…:<size>
        if args.len() != 2 {
            return refuse("a limit_conn_zone is not two fields");
        }
        self.var_ref(&args[0])?;
        self.zone_key(&args[1])
    }

    /// A `zone=<prefix>…:<size>` argument: name prefixed, size a number then k or m.
    fn zone_key(&self, tok: &Tok) -> Result<(), Refused> {
        let s = tok.raw.as_str();
        let rest = s.strip_prefix("zone=").ok_or_else(|| Refused("a zone key is not zone=…".into()))?;
        let colon = rest.rfind(':').ok_or_else(|| Refused("a zone key has no :<size>".into()))?;
        let (name, rest2) = rest.split_at(colon);
        let size = &rest2[1..]; // drop the ':'
        if !name.starts_with(self.rules.nginx_prefix) || !plain_ident(&name[self.rules.nginx_prefix.len()..]) {
            return refuse("a zone name is not prefixed and plain");
        }
        if !is_zone_size(size) {
            return refuse("a zone size is not a number then k or m");
        }
        Ok(())
    }

    fn log_format(&mut self, args: &[Tok]) -> Result<(), Refused> {
        // <name> <fields…>  where the name is prefixed; fields may hold variables.
        if args.len() < 2 {
            return refuse("a log_format is not at least two fields");
        }
        let name = &args[0].raw;
        if !name.starts_with(self.rules.nginx_prefix) || !plain_ident(&name[self.rules.nginx_prefix.len()..]) {
            return refuse("a log_format name is not prefixed and plain");
        }
        Ok(())
    }

    fn listen(&self, args: &[Tok]) -> Result<(), Refused> {
        // listen <addr> [ssl] [http2]; addr is 80 or [::]:80 (no ssl) or 443/[::]:443 (needs ssl)
        if args.is_empty() || args.len() > 3 {
            return refuse("a listen is not one to three fields");
        }
        let addr = args[0].raw.as_str();
        let is_tls = matches!(addr, "443" | "[::]:443");
        if !is_tls && !matches!(addr, "80" | "[::]:80") {
            return refuse(format!("listen {addr:?} is not an allowed address"));
        }
        if args.len() >= 2 {
            if is_tls {
                if args[1].raw != "ssl" {
                    return refuse("a 443 listen option is not ssl");
                }
                if args.len() == 3 && args[2].raw != "http2" {
                    return refuse("a 443 listen option is not http2");
                }
            } else if args[1].raw != "http2" {
                return refuse("an 80 listen option is not http2");
            }
        } else if is_tls {
            return refuse("a 443 listen has no ssl");
        }
        Ok(())
    }

    /// A `location` head: `location [=|~|~*|^~] <uri>` or `location <uri>`; returns what an
    /// `alias` in the body may do.
    fn location_kind(&self, args: &[Tok]) -> Result<LocKind, Refused> {
        if args.is_empty() || args.len() > 2 {
            return refuse("a location is not one or two fields");
        }
        let (modifier, uri) = if args.len() == 2 { (args[0].raw.as_str(), &args[1]) } else { ("", &args[0]) };
        match modifier {
            "=" => {
                if !plain_path(uri) {
                    return refuse("a location = uri is not a plain path");
                }
                Ok(LocKind::Free)
            }
            "~" | "~*" => {
                self.regex_named_groups(&uri.raw)?;
                Ok(LocKind::Forbidden)
            }
            "^~" | "" => {
                if !plain_path(uri) {
                    return refuse("a location uri is not a plain path");
                }
                Ok(if uri.raw.ends_with('/') { LocKind::Trailing } else { LocKind::Forbidden })
            }
            _ => refuse("a location modifier is not =, ~, ~* or ^~"),
        }
    }

    /// An `if` test: exactly `($v)` or `($v <op> <literal>)`, no file tests.
    fn if_directive(&self, args: &[Tok]) -> Result<(), Refused> {
        if args.len() != 1 && args.len() != 3 {
            return refuse("an if test is not ($v) or ($v <op> <literal>)");
        }
        if args.len() == 1 {
            let inner = args[0].raw.strip_prefix('(').and_then(|x| x.strip_suffix(')')).ok_or_else(|| Refused("an if test is not ($v)".into()))?;
            if !is_var_str(inner) {
                return refuse("an if test is not a variable");
            }
            return Ok(());
        }
        let var = args[0].raw.strip_prefix('(').ok_or_else(|| Refused("an if test is not (…".into()))?;
        if !is_var_str(var) {
            return refuse("an if test is not a variable");
        }
        let op = args[1].raw.as_str();
        if !matches!(op, "=" | "!=" | "~" | "~*" | "!~" | "!~*") {
            return refuse("an if test operator is not allowed");
        }
        let lit = args[2].raw.strip_suffix(')').ok_or_else(|| Refused("an if test is not closed".into()))?;
        if lit.is_empty() || lit.starts_with('(') {
            return refuse("an if test literal is not plain");
        }
        if matches!(op, "~" | "~*" | "!~" | "!~*") {
            self.regex_named_groups(lit)?;
        }
        Ok(())
    }

    fn server_name(&mut self, args: &[Tok]) -> Result<(), Refused> {
        if args.is_empty() {
            return refuse("a server_name has no name");
        }
        for a in args {
            if !self.rules.hostnames.contains(&a.raw) {
                return refuse(format!("server_name {:?} is not listed", a.raw));
            }
        }
        Ok(())
    }

    fn return_directive(&mut self, args: &[Tok]) -> Result<(), Refused> {
        // return <3 digits> [<text or URL>]
        if args.len() != 1 && args.len() != 2 {
            return refuse("a return is not one or two fields");
        }
        if !is_code3(&args[0].raw) {
            return refuse("a return code is not three digits");
        }
        Ok(())
    }

    fn try_files(&mut self, args: &[Tok]) -> Result<(), Refused> {
        // each arg $uri, $uri/ or a literal path; the last may instead be =<3> or @<name>
        if args.is_empty() {
            return refuse("a try_files has no argument");
        }
        for (i, a) in args.iter().enumerate() {
            let last = i + 1 == args.len();
            let s = a.raw.as_str();
            if s == "$uri" || s == "$uri/" {
                continue;
            }
            if last && (s.strip_prefix('=').is_some_and(is_code3) || s.strip_prefix('@').is_some_and(plain_ident)) {
                continue;
            }
            check_abs_path(a)?;
        }
        Ok(())
    }

    fn rewrite(&mut self, args: &[Tok]) -> Result<(), Refused> {
        // rewrite <regex> <replacement> [last|break|redirect|permanent]
        if args.len() != 3 && args.len() != 4 {
            return refuse("a rewrite is not three or four fields");
        }
        // The regex argument: backslashes allowed; named groups must be prefixed.
        self.regex_named_groups(&args[0].raw)?;
        // The replacement: only $1..$9 variables, no . or .. part.
        check_replacement(&args[1].raw)?;
        if args.len() == 4 && !matches!(args[3].raw.as_str(), "last" | "break" | "redirect" | "permanent") {
            return refuse("a rewrite flag is not last, break, redirect or permanent");
        }
        Ok(())
    }

    fn index(&mut self, args: &[Tok]) -> Result<(), Refused> {
        if args.is_empty() || args.len() > 4 {
            return refuse("an index has no names or more than four");
        }
        for a in args {
            if a.quoted || !is_index_name(&a.raw) {
                return refuse(format!("an index name {:?} is not plain", a.raw));
            }
        }
        Ok(())
    }

    fn error_page(&mut self, args: &[Tok]) -> Result<(), Refused> {
        // error_page <codes…> [=<code>] <target>; target a path or a $<prefix> variable
        if args.len() < 2 {
            return refuse("an error_page has no code or target");
        }
        let mut has_eq = false;
        for a in &args[..args.len() - 1] {
            let s = a.raw.as_str();
            if let Some(code) = s.strip_prefix('=') {
                if has_eq || !is_code3(code) {
                    return refuse("an error_page has a bad =<code>");
                }
                has_eq = true;
            } else if !is_code3(s) {
                return refuse("an error_page code is not three digits");
            }
        }
        let target = &args[args.len() - 1].raw;
        if target.starts_with('/') {
            check_abs_path(&args[args.len() - 1])?;
        } else {
            let var = target.strip_prefix('$').unwrap_or("");
            if !var.starts_with(self.rules.nginx_prefix) || !plain_ident(&var[self.rules.nginx_prefix.len()..]) {
                return refuse("an error_page target is not a path or a prefixed variable");
            }
        }
        Ok(())
    }

    fn proxy_pass(&mut self, args: &[Tok]) -> Result<(), Refused> {
        // proxy_pass <url>
        if args.len() != 1 {
            return refuse("a proxy_pass is not one field");
        }
        self.proxy_pass_url(&args[0].raw)?;
        if let Some(rest) = args[0].raw.strip_prefix("http://") {
            let host = rest.split('/').next().unwrap_or("");
            if local_port(host).is_none() {
                self.upstreams_used.push(host.to_string());
            }
        }
        Ok(())
    }

    fn proxy_pass_url(&self, raw: &str) -> Result<(), Refused> {
        if raw.starts_with('$') {
            return refuse("a proxy_pass is a variable");
        }
        let (scheme, rest) = match raw.split_once("://") {
            Some(p) => p,
            None => return refuse("a proxy_pass has no scheme"),
        };
        let (host, path) = match rest.find('/') {
            Some(p) => (&rest[..p], &rest[p..]),
            None => (rest, ""),
        };
        if !path_ok_chars(path) || has_bad_dot_part(path) {
            return refuse("a proxy_pass path is not plain");
        }
        match scheme {
            "http" => {
                if let Some(port) = local_port(host) {
                    if !self.rules.ports.contains(&port) {
                        return refuse(format!("port {port} is not listed"));
                    }
                } else if let Some(stripped) = host.strip_prefix(self.rules.nginx_prefix) {
                    let _ = stripped;
                    if !plain_ident(host) {
                        return refuse("a proxy_pass upstream name is not plain");
                    }
                } else {
                    return refuse("a proxy_pass host is not 127.0.0.1, [::1] or a prefixed upstream");
                }
            }
            "https" => {
                let v4: Result<std::net::Ipv4Addr, _> = host.parse();
                match v4 {
                    Ok(ip) => {
                        if !self.rules.upstreams.contains(&ip) {
                            return refuse("a proxy_pass https address is not listed");
                        }
                    }
                    Err(_) => return refuse("a proxy_pass https host is not a listed address"),
                }
            }
            _ => return refuse("a proxy_pass scheme is not http or https"),
        }
        Ok(())
    }

    fn proxy_set_header(&mut self, args: &[Tok]) -> Result<(), Refused> {
        // proxy_set_header <name> <value>; value may hold variables, name may not
        if args.len() != 2 {
            return refuse("a proxy_set_header is not two fields");
        }
        if args[0].raw.contains('$') || args[0].raw.contains(' ') || !args[0].raw.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')) {
            return refuse("a proxy_set_header name is not plain");
        }
        Ok(())
    }

    fn proxy_redirect(&mut self, args: &[Tok]) -> Result<(), Refused> {
        // proxy_redirect <off|redirect…>  (only off is safe; a redirect rewrites Location)
        if args.len() != 1 || args[0].raw != "off" {
            return refuse("a proxy_redirect is not off");
        }
        Ok(())
    }

    fn trusted_certificate(&mut self, args: &[Tok]) -> Result<(), Refused> {
        if args.len() != 1 {
            return refuse("a trusted certificate is not one field");
        }
        if args[0].raw != "/etc/ssl/certs/ca-certificates.crt" {
            return refuse("a trusted certificate is not ca-certificates.crt");
        }
        Ok(())
    }

    fn add_header(&mut self, args: &[Tok]) -> Result<(), Refused> {
        // add_header <name> <value> [always]
        if args.len() != 2 && args.len() != 3 {
            return refuse("an add_header is not two or three fields");
        }
        if args.len() == 3 && args[2].raw != "always" {
            return refuse("an add_header option is not always");
        }
        Ok(())
    }

    fn set(&mut self, args: &[Tok]) -> Result<(), Refused> {
        // set $<prefix>… <value>
        if args.len() != 2 {
            return refuse("a set is not two fields");
        }
        self.def_var(&args[0].raw, args[0].line)?;
        Ok(())
    }

    fn auth_request(&mut self, args: &[Tok]) -> Result<(), Refused> {
        // auth_request <uri>
        if args.len() != 1 {
            return refuse("an auth_request is not one field");
        }
        if !args[0].raw.starts_with('/') {
            return refuse("an auth_request is not a /uri");
        }
        check_abs_path(&args[0])?;
        Ok(())
    }

    fn auth_request_set(&mut self, args: &[Tok]) -> Result<(), Refused> {
        // auth_request_set $<prefix>… <value>
        if args.len() != 2 {
            return refuse("an auth_request_set is not two fields");
        }
        self.def_var(&args[0].raw, args[0].line)?;
        Ok(())
    }

    fn limit_req(&mut self, args: &[Tok]) -> Result<(), Refused> {
        // limit_req [zone=<prefix>…] [burst=<n>] [nodelay]
        if args.is_empty() || args.len() > 3 {
            return refuse("a limit_req has too many arguments");
        }
        for a in args {
            let s = a.raw.as_str();
            if let Some(zone) = s.strip_prefix("zone=") {
                if !zone.starts_with(self.rules.nginx_prefix) || !plain_ident(&zone[self.rules.nginx_prefix.len()..]) {
                    return refuse("a limit_req zone is not prefixed and plain");
                }
            } else if let Some(burst) = s.strip_prefix("burst=") {
                if !burst.bytes().all(|b| b.is_ascii_digit()) {
                    return refuse("a limit_req burst is not a number");
                }
            } else if s != "nodelay" {
                return refuse("a limit_req argument is not zone=, burst= or nodelay");
            }
        }
        Ok(())
    }

    fn limit_conn(&mut self, args: &[Tok]) -> Result<(), Refused> {
        // limit_conn <prefix>… <n>
        if args.len() != 2 {
            return refuse("a limit_conn is not two fields");
        }
        let name = &args[0].raw;
        if !name.starts_with(self.rules.nginx_prefix) || !plain_ident(&name[self.rules.nginx_prefix.len()..]) {
            return refuse("a limit_conn zone is not prefixed and plain");
        }
        if !args[1].raw.bytes().all(|b| b.is_ascii_digit()) {
            return refuse("a limit_conn count is not a number");
        }
        Ok(())
    }

    fn root(&mut self, args: &[Tok]) -> Result<(), Refused> {
        if args.len() != 1 {
            return refuse("a root is not one field");
        }
        in_dir(&args[0], self.rules.www_dirs)
    }

    fn alias(&self, kind: Option<LocKind>, args: &[Tok]) -> Result<(), Refused> {
        if args.len() != 1 {
            return refuse("an alias is not one field");
        }
        in_dir(&args[0], self.rules.www_dirs)?;
        match kind {
            Some(LocKind::Free) => Ok(()),
            Some(LocKind::Trailing) => {
                if !args[0].raw.ends_with('/') {
                    return refuse("an alias in a prefix location must end in /");
                }
                Ok(())
            }
            Some(LocKind::Forbidden) | None => refuse("an alias is not allowed here"),
        }
    }

    fn include(&mut self, args: &[Tok]) -> Result<(), Refused> {
        if args.len() != 1 {
            return refuse("an include is not one field");
        }
        let s = check_abs_path(&args[0])?;
        if s == "/etc/nginx/mime.types" || self.rules.includes.iter().any(|p| p.as_path() == Path::new(s)) || own_snippet(s, self.rules.file_prefix) {
            self.includes.push(PathBuf::from(s));
            return Ok(());
        }
        refuse(format!("include {s:?} is not allowed"))
    }

    fn tls_file(&mut self, args: &[Tok]) -> Result<(), Refused> {
        if args.len() != 1 {
            return refuse("a TLS file is not one field");
        }
        let s = check_abs_path(&args[0])?;
        if !self.rules.tls_files.iter().any(|p| p.as_path() == Path::new(s)) {
            return refuse(format!("TLS file {s:?} is not listed"));
        }
        Ok(())
    }

    fn log(&mut self, args: &[Tok], error_log: bool) -> Result<(), Refused> {
        // access_log/error_log <path|off|syslog:…> [<format>]
        if args.is_empty() {
            return refuse("a log has no argument");
        }
        if args[0].raw == "off" {
            if args.len() != 1 {
                return refuse("a log is just off");
            }
            return Ok(());
        }
        if args[0].raw.starts_with("syslog:") {
            let s = args[0].raw.as_str();
            if s == "syslog:server=unix:/dev/log" {
                if args.len() != 1 {
                    return refuse("a syslog log has extra arguments");
                }
                return Ok(());
            }
            let prefix = "syslog:server=unix:/dev/log,tag=";
            if let Some(tag) = s.strip_prefix(prefix) {
                if args.len() != 1 || !tag.starts_with(self.rules.nginx_prefix) || !plain_ident(&tag[self.rules.nginx_prefix.len()..]) {
                    return refuse("a syslog log tag is not a prefixed name");
                }
                return Ok(());
            }
            return refuse("a syslog log server is not unix:/dev/log");
        }
        let s = check_abs_path(&args[0])?;
        let ap = format!("/var/log/nginx/{}access.log", self.rules.file_prefix);
        let ep = format!("/var/log/nginx/{}error.log", self.rules.file_prefix);
        if s != ap && s != ep {
            return refuse(format!("log {s:?} is not this env's log"));
        }
        if args.len() > 2 {
            return refuse("a log has too many arguments");
        }
        if args.len() == 2 && error_log {
            if !matches!(args[1].raw.as_str(), "debug" | "info" | "notice" | "warn" | "error" | "crit" | "alert" | "emerg") {
                return refuse("an error_log level is not a plain level");
            }
        } else if args.len() == 2 {
            let f = &args[1].raw;
            if !f.starts_with(self.rules.nginx_prefix) || !plain_ident(&f[self.rules.nginx_prefix.len()..]) {
                return refuse("a log format is not a prefixed name");
            }
        }
        Ok(())
    }

    fn map_key(&mut self, tok: &Tok) -> Result<(), Refused> {
        let s = tok.raw.as_str();
        if tok.quoted {
            let content = &s[1..s.len() - 1];
            if let Some(stripped) = content.strip_prefix('~') {
                return self.regex_named_groups(stripped);
            }
            return self.no_backslash(tok);
        }
        if tok.backslash {
            return refuse("a map key has a backslash");
        }
        if s.bytes().any(|b| !b.is_ascii_alphanumeric() && !matches!(b, b'.' | b'_')) {
            return refuse("a map key has a bad character");
        }
        Ok(())
    }

    /// A variable reference in an argument that only references (never defines).
    fn var_ref(&self, tok: &Tok) -> Result<(), Refused> {
        if !tok.raw.starts_with('$') || tok.raw.len() < 2 || tok.quoted {
            return refuse("an argument is not a plain variable");
        }
        Ok(())
    }

    /// A variable this file defines (a `map`/`geo` result, `set`, `auth_request_set` target) must
    /// start with the nginx prefix and be a plain name after it.
    fn def_var(&self, raw: &str, line: usize) -> Result<(), Refused> {
        let name = raw.strip_prefix('$').unwrap_or("");
        if name.is_empty() {
            return refuse("a defined variable has no name");
        }
        if !name.starts_with(self.rules.nginx_prefix) {
            return refuse(format!("line {line}: the defined variable {raw} is not prefixed"));
        }
        let rem = &name[self.rules.nginx_prefix.len()..];
        if !rem.is_empty() && !plain_ident(rem) {
            return refuse(format!("line {line}: the defined variable {raw} is not plain"));
        }
        Ok(())
    }

    /// Named groups in a regex (a `~` map key, a `location ~` uri, a `rewrite` regex, an `if`
    /// regex) must all start with the nginx prefix.
    fn regex_named_groups(&self, raw: &str) -> Result<(), Refused> {
        check_named_groups(raw, self.rules.nginx_prefix)
    }

    /// A backslash (any escape other than the already-refused \n, \r, \t) is only legal in a
    /// regex argument; everywhere else it is nginx's escape and is refused.
    fn no_backslash(&self, tok: &Tok) -> Result<(), Refused> {
        if tok.backslash {
            return refuse("a backslash outside a regex argument");
        }
        Ok(())
    }

    fn flagged_by(&self, name: &str) -> bool {
        // Everything that changes where traffic goes or what it carries.
        matches!(
            name,
            "allow"
                | "map"
                | "geo"
                | "proxy_ssl_verify"
                | "proxy_ssl_verify_depth"
                | "proxy_ssl_name"
                | "proxy_ssl_server_name"
                | "proxy_ssl_trusted_certificate"
                | "deny"
                | "internal"
                | "location"
                | "if"
                | "error_page"
                | "try_files"
                | "set"
                | "proxy_pass"
                | "root"
                | "alias"
                | "auth_request"
                | "auth_request_set"
                | "add_header"
                | "proxy_set_header"
                | "proxy_hide_header"
                | "more_clear_input_headers"
                | "include"
                | "rewrite"
                | "return"
                | "server"
        )
    }
}

/// A directive name is unquoted and made only of `[a-z0-9_]`.
fn is_directive_name(tok: &Tok) -> bool {
    !tok.quoted && !tok.raw.is_empty() && tok.raw.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// A token that is a variable reference: unquoted `$…`, or quoted and starting `$`.
fn is_var_ref(tok: &Tok) -> bool {
    if tok.quoted { tok.raw.len() > 2 && tok.raw.as_bytes().get(1) == Some(&b'$') } else { tok.raw.starts_with('$') && tok.raw.len() > 1 }
}

fn need_none(args: &[Tok]) -> Result<(), Refused> {
    if args.is_empty() { Ok(()) } else { refuse("too many arguments") }
}

fn need_one_plain(args: &[Tok]) -> Result<(), Refused> {
    if args.len() == 1 && !args[0].quoted && !args[0].backslash { Ok(()) } else { refuse("one plain argument expected") }
}

fn need_one_int(args: &[Tok]) -> Result<(), Refused> {
    if args.len() == 1 && !args[0].quoted && args[0].raw.bytes().all(|b| b.is_ascii_digit()) { Ok(()) } else { refuse("one number expected") }
}

fn need_at_least_one(args: &[Tok]) -> Result<(), Refused> {
    if !args.is_empty() { Ok(()) } else { refuse("at least one argument expected") }
}

fn need_none_or_plain(args: &[Tok]) -> Result<(), Refused> {
    if args.is_empty() || (args.len() == 1 && !args[0].quoted) { Ok(()) } else { refuse("no or one plain argument expected") }
}

/// A path argument: absolute, no `.` or `..` part, no `//`, only `[A-Za-z0-9/._-]`, and not
/// quoted (a quoted path could hold a `\`).
fn check_abs_path(tok: &Tok) -> Result<&str, Refused> {
    if tok.quoted || tok.backslash {
        return refuse("a path is quoted or escaped");
    }
    let s = tok.raw.as_str();
    if !s.starts_with('/') {
        return refuse("a path is not absolute");
    }
    for c in s.bytes() {
        if !(c.is_ascii_alphanumeric() || matches!(c, b'.' | b'/' | b'_' | b'-')) {
            return refuse(format!("a path has a bad byte 0x{c:02x}"));
        }
    }
    let parts: Vec<&str> = s[1..].split('/').collect();
    for (idx, part) in parts.iter().enumerate() {
        let is_last = idx + 1 == parts.len();
        if part.is_empty() {
            if !is_last {
                return refuse("a path has a // part");
            }
            continue;
        }
        if part.bytes().all(|b| b == b'.') {
            return refuse("a path has a . or .. part");
        }
    }
    Ok(s)
}

fn in_dir(tok: &Tok, dirs: &[PathBuf]) -> Result<(), Refused> {
    let s = check_abs_path(tok)?;
    if !dirs.iter().any(|d| Path::new(s).starts_with(d)) {
        return refuse(format!("path {s:?} is outside the allowed folders"));
    }
    Ok(())
}

fn own_snippet(s: &str, prefix: &str) -> bool {
    const DIR: &str = "/etc/nginx/snippets/";
    // Directly in the snippets folder: no subfolder after the prefix.
    s.strip_prefix(DIR).is_some_and(|rest| rest.starts_with(prefix) && rest.ends_with(".conf") && rest.len() > prefix.len() + 5 && !rest.contains('/'))
}

/// The `host` of an `http://` proxy_pass: `127.0.0.1:<port>` / `[::1]:<port>` give the port.
fn local_port(host: &str) -> Option<u16> {
    for prefix in ["127.0.0.1:", "[::1]:"] {
        if let Some(p) = host.strip_prefix(prefix) {
            return p.parse().ok();
        }
    }
    None
}

fn is_rate(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("rate=") else {
        return false;
    };
    let Some((left, unit)) = rest.split_once('/') else {
        return false;
    };
    let Some(num) = left.strip_suffix('r') else {
        return false;
    };
    !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit()) && (unit == "s" || unit == "m")
}

fn is_zone_size(s: &str) -> bool {
    let mut saw_digit = false;
    for (i, c) in s.bytes().enumerate() {
        if i + 1 == s.len() {
            if !c.is_ascii_lowercase() || !matches!(c, b'k' | b'm') {
                return false;
            }
        } else if !c.is_ascii_digit() {
            return false;
        } else {
            saw_digit = true;
        }
    }
    saw_digit
}

fn is_code3(s: &str) -> bool {
    s.len() == 3 && s.bytes().all(|b| b.is_ascii_digit())
}

fn plain_ident(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// A `rewrite` replacement: only `$1`..`$9` variables, no `.` or `..` part.
fn check_replacement(s: &str) -> Result<(), Refused> {
    let b = s.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'$' {
            // A capture beside a `/` could be `..` at run time: nginx doesn't clean the result.
            if (i > 0 && b[i - 1] == b'/') || b.get(i + 2) == Some(&b'/') {
                return refuse("a rewrite replacement has a capture beside a /");
            }
            if i + 1 < b.len() && b[i + 1].is_ascii_digit() && b[i + 1] >= b'1' && b[i + 1] <= b'9' {
                i += 2;
                continue;
            }
            return refuse("a rewrite replacement has a variable that is not $1 to $9");
        }
        i += 1;
    }
    if has_bad_dot_part(s) {
        return refuse("a rewrite replacement has a . or .. part");
    }
    Ok(())
}

fn has_bad_dot_part(s: &str) -> bool {
    s.split('/').any(|p| p == "." || p == "..")
}

fn path_ok_chars(s: &str) -> bool {
    s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'/' | b'_' | b'-'))
}

/// An absolute path of `[A-Za-z0-9/._-]`, not quoted or escaped, with no `.` or `..` part.
fn plain_path(tok: &Tok) -> bool {
    !tok.quoted && !tok.backslash && tok.raw.starts_with('/') && path_ok_chars(&tok.raw) && !has_bad_dot_part(&tok.raw)
}

/// A `$`-variable reference as a string (a map source, an `if` test variable).
fn is_var_str(s: &str) -> bool {
    s.starts_with('$') && s.len() > 1
}

/// Directives whose arguments may hold a `$` variable (the rest are refused if any do).
fn dollar_ok(name: &str) -> bool {
    matches!(
        name,
        "map"
            | "geo"
            | "try_files"
            | "return"
            | "rewrite"
            | "set"
            | "if"
            | "add_header"
            | "proxy_set_header"
            | "auth_request_set"
            | "limit_req"
            | "limit_conn"
            | "limit_req_zone"
            | "limit_conn_zone"
            | "log_format"
            | "location"
            | "error_page"
    )
}

fn is_index_name(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')) && !s.bytes().all(|b| b == b'.')
}

/// Every named regex group (`(?<n>`, `(?P<n>` or `(?'n'`) must start with `prefix`.
fn check_named_groups(raw: &str, prefix: &str) -> Result<(), Refused> {
    let b = raw.as_bytes();
    let n = b.len();
    let mut i = 0usize;
    while i < n {
        if b[i] == b'(' && i + 1 < n && b[i + 1] == b'?' {
            // Locate the named-group opening: (?<  (?P<  or (?' .
            let (start, close) = if i + 2 < n && b[i + 2] == b'<' {
                (i + 3, b'>')
            } else if i + 3 < n && b[i + 2] == b'P' && b[i + 3] == b'<' {
                (i + 4, b'>')
            } else if i + 2 < n && b[i + 2] == b'\'' {
                (i + 3, b'\'')
            } else {
                i += 1;
                continue;
            };
            if let Some((name, next)) = group_name(b, start, close)? {
                check_group_prefix(name, prefix)?;
                i = next;
                continue;
            }
        }
        i += 1;
    }
    Ok(())
}

/// Read a group name up to `close`; returns the name and the index just past it.
fn group_name(b: &[u8], start: usize, close: u8) -> Result<Option<(&str, usize)>, Refused> {
    let mut end = start;
    while end < b.len() && b[end] != close {
        end += 1;
    }
    if end >= b.len() {
        return Ok(None);
    }
    let name = match std::str::from_utf8(&b[start..end]) {
        Ok(s) => s,
        Err(_) => return Ok(None),
    };
    if name.is_empty() || !name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_') {
        return Ok(None);
    }
    Ok(Some((name, end + 1)))
}

fn check_group_prefix(name: &str, prefix: &str) -> Result<(), Refused> {
    if name.starts_with(prefix) { Ok(()) } else { refuse(format!("a regex group {name:?} is not prefixed")) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn acc_rules<'a>(accounts: &'a [String], homes: &'a [PathBuf]) -> AccountRules<'a> {
        AccountRules { accounts, homes }
    }

    fn acc<'a>(text: &str, accounts: &'a [String], homes: &'a [PathBuf]) -> Result<Vec<AccountLine>, Refused> {
        check_accounts(text, acc_rules(accounts, homes))
    }

    #[test]
    fn each_account_refusal_says_its_own_reason() {
        let (a, h) = (vec!["signin".to_string(), "lego".to_string()], vec![PathBuf::from("/etc/signin"), PathBuf::from("/var/lib/lego")]);
        let cases: &[(&str, &str)] = &[
            ("", "the account file makes nothing"),
            ("m signin sudo\n", "an account line is not a u or g line"),
            ("u signin -\n", "a u line is not five or six fields"),
            ("u root - \"x\" /nonexistent\n", "user name \"root\" is not allowed"),
            ("u signin 0 \"x\" /nonexistent\n", "a u line's id is not -"),
            ("u signin - x /nonexistent\n", "the comment is not double-quoted"),
            ("u signin - \"\" /nonexistent\n", "the comment is empty or over 100 characters"),
            ("u signin - \"a:b\" /nonexistent\n", "the comment has a forbidden character"),
            ("u signin - \"x\" /home\n", "home \"/home\" is not allowed"),
            ("u signin - \"x\" /nonexistent /bin/sh\n", "a u line's shell is not /usr/sbin/nologin"),
            ("u signin - \"x\" /nonexistent\nu signin - \"y\" /nonexistent\n", "user signin appears twice"),
            ("u signin - \"x\" /nonexistent\ng signin -\n", "group signin is also a user line"),
            ("g signin - extra\n", "a g line is not three fields"),
            ("g root -\n", "group name \"root\" is not allowed"),
            ("g signin 0\n", "a g line's id is not -"),
            ("g signin -\nu signin - \"x\" /nonexistent\n", "user signin is also a group line"),
            ("g signin -\ng signin -\n", "group signin appears twice"),
            ("u signin - \"x /nonexistent\n", "an account line has an unclosed quote"),
            ("u signin - \"x\"y /nonexistent\n", "an account line has text straight after a closing quote"),
            ("u signin\r - \"x\" /nonexistent\n", "a control byte 0x0d at byte 8"),
            (&format!("u signin - \"{}\" /nonexistent\n", "x".repeat(600)), "an account line is over 512 bytes"),
            ("u signin - \"x\" /nonexistent\ng signin é\n", "an account line is not ASCII"),
            ("u signin - \"100%\" /nonexistent\n", "% in an account line"),
        ];
        for (text, why) in cases {
            assert_eq!(acc(text, &a, &h).unwrap_err().0, *why, "{text:?}");
        }
        let names: Vec<String> = (0..65).map(|i| format!("u{i}")).collect();
        let many: String = names.iter().map(|n| format!("g {n} -\n")).collect();
        assert_eq!(acc(&many, &names, &h).unwrap_err().0, "more than 64 account lines");
    }

    #[test]
    fn an_allowed_account_file_gives_its_lines_back() {
        let (a, h) = (vec!["lego".to_string()], vec![PathBuf::from("/var/lib/lego")]);
        let lines = acc("u lego - \"ACME client\" /var/lib/lego /usr/sbin/nologin\ng lego2 -\n", &a, &h);
        // lego2 is not allowed: the file refuses.
        assert_eq!(lines.unwrap_err().0, "group name \"lego2\" is not allowed");
        let lines = acc("u lego - \"ACME client\" /var/lib/lego /usr/sbin/nologin\ng lego -\n", &a, &h);
        // lego in both: refuses.
        assert_eq!(lines.unwrap_err().0, "group lego is also a user line");
        let lines = acc("u lego - \"ACME client\" /var/lib/lego\n", &a, &h).unwrap();
        assert_eq!(lines, vec![AccountLine::User { name: "lego".into(), comment: "ACME client".into(), home: "/var/lib/lego".into() }]);
    }

    fn tmp_rules<'a>(dirs: &'a [PathBuf], users: &'a [String], groups: &'a [String], secret: &'a [PathBuf]) -> TmpRules<'a> {
        TmpRules { dirs, users, groups, secret_dirs: secret }
    }

    #[test]
    fn each_tmpfiles_refusal_says_its_own_reason() {
        let dirs = vec![PathBuf::from("/etc/signin"), PathBuf::from("/var/lib/lego")];
        let names = vec!["root".to_string(), "signin".to_string(), "lego".to_string()];
        let secret = vec![PathBuf::from("/etc/signin")];
        let cases: &[(&str, &str)] = &[
            ("", "the tmpfiles file makes nothing"),
            ("e /var/lib/lego 0750 lego lego -\n", "tmpfiles type \"e\" is not d, z or f"),
            ("d var/lib/lego 0750 lego lego -\n", "a tmpfiles path is not absolute"),
            ("d /var/lib//lego 0750 lego lego -\n", "a tmpfiles path has an empty part"),
            ("d /var/lib/... 0750 lego lego -\n", "a tmpfiles path part is only dots"),
            ("d /var/lib/lego/%x 0750 lego lego -\n", "a tmpfiles path part has a bad byte 0x25"),
            ("z /var/lib/lego/x*y*z 0640 lego lego -\n", "a tmpfiles path has more than one * in its last part"),
            ("d /elsewhere 0750 lego lego -\n", "path \"/elsewhere\" is outside the allowed folders"),
            ("d /var/lib/lego 750 lego lego -\n", "mode \"750\" is not four octal digits"),
            ("d /var/lib/lego 4750 lego lego -\n", "mode \"4750\" sets setuid, setgid or sticky"),
            ("d /var/lib/lego 0752 lego lego -\n", "mode \"0752\" gives others write"),
            ("d /var/lib/lego 0750 0 lego -\n", "user \"0\" is not allowed"),
            ("d /var/lib/lego 0750 lego 0 -\n", "group \"0\" is not allowed"),
            ("d /var/lib/lego 0750 lego lego 1d\n", "a tmpfiles age is not -"),
            ("d /var/lib/lego 0750 lego lego - x\n", "a tmpfiles argument is not -"),
            ("d /var/lib/lego 0750 lego lego\n", "a tmpfiles line is not six or seven fields"),
            ("d /var/lib/lego/2024* 0750 lego lego -\n", "only a z line may use * or ?"),
            ("f /etc/signin/new 0640 root signin -\n", "a secret folder may not hold a file line"),
            ("z /etc/signin/* 0644 root signin -\n", "a secret folder's mode gives others something"),
            (&format!("d /var/lib/lego/{} 0750 lego lego -\n", "x".repeat(600)), "a tmpfiles line is over 512 bytes"),
            (&(0..65).map(|i| format!("d /var/lib/lego/d{i} 0750 lego lego -\n")).collect::<String>(), "more than 64 tmpfiles lines"),
        ];
        for (text, why) in cases {
            assert_eq!(check_tmpfiles(text, tmp_rules(&dirs, &names, &names, &secret)).unwrap_err().0, *why, "{text:?}");
        }
    }

    #[test]
    fn an_allowed_tmpfiles_line_gives_its_fields_back() {
        let dirs = vec![PathBuf::from("/etc/signin"), PathBuf::from("/var/lib/lego")];
        let names = vec!["root".to_string(), "signin".to_string(), "lego".to_string()];
        let secret = vec![PathBuf::from("/etc/signin")];
        let line = check_tmpfiles("f /var/lib/lego/accounts.json 0640 lego lego - -\n", tmp_rules(&dirs, &names, &names, &secret)).unwrap();
        assert_eq!(line, vec![TmpLine { kind: TmpKind::File, path: "/var/lib/lego/accounts.json".into(), mode: 0o640, user: "lego".into(), group: "lego".into() }]);
    }

    #[test]
    fn within_is_by_whole_parts() {
        assert!(within(Path::new("/etc/signin"), Path::new("/etc/signin")));
        assert!(within(Path::new("/etc/signin/sub"), Path::new("/etc/signin")));
        assert!(!within(Path::new("/etc/signin2"), Path::new("/etc/signin")));
        assert!(!within(Path::new("/etc"), Path::new("/etc/signin")));
    }

    fn ngx_rules<'a>(hostnames: &'a [String], www: &'a [PathBuf]) -> NginxRules<'a> {
        NginxRules { file_prefix: "auth-", nginx_prefix: "auth_", hostnames, www_dirs: www, tls_files: &[], ports: &[8080u16], upstreams: &[], includes: &[] }
    }

    fn ngx_conf(text: &str, hostnames: &[String], www: &[PathBuf]) -> Result<NginxSummary, Refused> {
        check_nginx(text, NginxPlace::ConfD, ngx_rules(hostnames, www))
    }

    fn ngx_snip(text: &str, hostnames: &[String], www: &[PathBuf]) -> Result<NginxSummary, Refused> {
        check_nginx(text, NginxPlace::Snippet, ngx_rules(hostnames, www))
    }

    #[test]
    fn each_nginx_reading_and_shape_refusal_says_its_own_reason() {
        let hostnames = vec!["auth.example".to_string()];
        let www = vec![PathBuf::from("/var/www/auth")];
        let cases: &[(&str, &str)] = &[
            ("", "a file with no directive"),
            ("}", "an unbalanced brace (an extra })"),
            ("server { listen 80; server_name auth.example;", "an unbalanced brace (a missing })"),
            ("server { };", "an empty statement"),
            ("include /etc/nginx/mime.types", "a directive with no ;"),
            ("listen 80 { }", "a { after listen is not allowed"),
            ("include /etc/nginx/mime.types#x;", "a #, quote, } or backslash inside an unquoted token"),
            ("include ${x};", "${ in an unquoted token"),
            ("set $a \"x; y;", "an unterminated quote"),
            ("set $a \"a\\nb\" y;", "a \\110 escape in a quoted token"),
            ("set $a \"x\"y z;", "text straight after a closing quote"),
            ("set $a \"é\" b;", "non-ASCII in a token"),
            ("set $a ", "a token is over 1024 bytes"),
        ];
        for (text, why) in cases.iter().map(|(t, w)| (if t.ends_with(' ') { format!("{t}{}", "x".repeat(1100)) } else { t.to_string() }, *w)) {
            assert_eq!(ngx_snip(&text, &hostnames, &www).unwrap_err().0, *why, "{text:?}");
        }
        let many = "gzip;\n".repeat(2001);
        assert_eq!(ngx_snip(&many, &hostnames, &www).unwrap_err().0, "more than 2000 directives");
        let deep = "server { location /a { location /b { location /c { location /d { return 404; } } } }";
        assert_eq!(ngx_conf(deep, &hostnames, &www).unwrap_err().0, "nesting over 4 deep");
    }

    #[test]
    fn each_nginx_context_refusal_says_its_own_reason() {
        let hostnames = vec!["auth.example".to_string()];
        let www = vec![PathBuf::from("/var/www/auth")];
        let cases: &[(&str, bool, &str)] = &[
            ("listen 80;", false, "listen is not allowed at the top of a conf.d file"),
            ("server { listen 80; }", false, "a server has no server_name"),
            ("server { server_name notlisted; listen 80; }", false, "server_name \"notlisted\" is not listed"),
            ("server { server_name auth.example; listen 80; }", true, "server is not allowed here"),
            ("listen 80;", true, "listen is not allowed here"),
            ("set $nope x;", true, "line 1: the defined variable $nope is not prefixed"),
            ("expires $x;", true, "a $ in expires is not allowed"),
            ("ex-pires 1d;", true, "a directive name \"ex-pires\" on line 1 is not plain"),
            ("root /elsewhere;", true, "path \"/elsewhere\" is outside the allowed folders"),
            ("map $a $auth_b { location / { return 404; } }", false, "line 1: a block inside a map, geo, upstream or if body"),
        ];
        for (text, snip, why) in cases {
            let r = if *snip { ngx_snip(text, &hostnames, &www) } else { ngx_conf(text, &hostnames, &www) };
            assert_eq!(r.unwrap_err().0, *why, "{text:?}");
        }
    }

    #[test]
    fn an_include_of_mime_types_passes_and_is_recorded() {
        let hostnames = vec!["auth.example".to_string()];
        let www = vec![PathBuf::from("/var/www/auth")];
        let s = ngx_snip("include /etc/nginx/mime.types;", &hostnames, &www).unwrap();
        assert_eq!(s.includes, vec![PathBuf::from("/etc/nginx/mime.types")]);
        assert_eq!(s.flagged, vec![1]);
        assert_eq!(s.servers, 0);
    }
}
