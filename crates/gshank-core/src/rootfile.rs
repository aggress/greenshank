//! Root files (docs/apply-root.md): the checks and the screen text shared by the build host's
//! approval page and the machine's `gshank-apply-root`, so both say the same thing.

/// The largest root file accepted, in bytes.
pub const MAX_ROOT_FILE: usize = 64 * 1024;

/// A root file must be reviewable as text: printable ASCII (0x20–0x7e), tab and newline
/// only, at most `MAX_ROOT_FILE` bytes, and not empty. `Err` says why, naming the first bad
/// byte's offset and value (never the byte itself).
pub fn check_text(bytes: &[u8]) -> Result<(), String> {
    if bytes.is_empty() {
        return Err("the file is empty".to_string());
    }
    if bytes.len() > MAX_ROOT_FILE {
        return Err(format!("the file is {} bytes; at most {} are accepted", bytes.len(), MAX_ROOT_FILE));
    }
    for (i, &b) in bytes.iter().enumerate() {
        if b != b'\t' && b != b'\n' && !matches!(b, 0x20..=0x7e) {
            return Err(format!("byte {i} is {b:#04x}, not printable ASCII"));
        }
    }
    Ok(())
}

/// A whole multi-line text (a root file) made safe for a terminal: every byte outside
/// printable ASCII, newline and tab is written as `\xNN` (two lowercase hex digits); a
/// backslash itself is written as `\\`, so the output can't be mistaken for an escape that
/// wasn't there. (A page must still HTML-escape the result.)
pub fn escape(bytes: &[u8]) -> String {
    escape_bytes(bytes, true)
}

/// `escape` for text that must stay on one line (a log line, a machine's message): newline
/// and tab are escaped too (`\x0a`, `\x09`), so it can't print a fake line under itself.
pub fn escape_line(bytes: &[u8]) -> String {
    escape_bytes(bytes, false)
}

/// Shared body for `escape` and `escape_line`; `keep_line_and_tab` keeps `\n` and `\t`
/// as themselves (otherwise they are escaped like any other special byte).
fn escape_bytes(bytes: &[u8], keep_line_and_tab: bool) -> String {
    let mut out = String::with_capacity(bytes.len() + bytes.len() / 8);
    for &b in bytes {
        match b {
            b'\\' => out.push_str("\\\\"),
            b'\n' if keep_line_and_tab => out.push('\n'),
            b'\t' if keep_line_and_tab => out.push('\t'),
            0x20..=0x7e => out.push(b as char),
            other => out.push_str(&format!("\\x{other:02x}")),
        }
    }
    out
}

/// The short code shown for a root file on both screens: the first 8 characters of its
/// sha256 hex. `None` unless `sha256_hex` is exactly 64 lowercase hex characters.
pub fn short_code(sha256_hex: &str) -> Option<&str> {
    let bytes = sha256_hex.as_bytes();
    if bytes.len() == 64 && bytes.iter().all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f')) { Some(&sha256_hex[..8]) } else { None }
}

/// One line of a unit file worth the approver's look, with why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LookAt {
    /// 1-based line number in the file.
    pub line: usize,
    /// The setting's name as systemd reads it (e.g. `StandardOutput`).
    pub key: String,
    /// Why, in plain words.
    pub why: String,
}

/// The settings in a unit file (or drop-in) that deserve a look before approving
/// (docs/apply-root.md §3). Lines are read the way systemd reads them:
/// - leading and trailing whitespace is ignored;
/// - a line starting with `#` or `;` is a comment and is skipped first, even in the middle of
///   a continuation, and a comment never continues onto the next line;
/// - a line ending in an odd number of `\` continues on the next (an even number is an
///   escaped backslash and doesn't); the joined line is reported at its first line, and a
///   `[...]` line inside a continuation is just text;
/// - `[Section]` headers are tracked;
/// - the line splits at its first `=`, with whitespace around it ignored.
///
/// A reset (`key=` with an empty value) of any key named below is reported too, including
/// `Exec*`, `Standard*` and `Environment` (in a drop-in, `ExecStart=` replaces the command).
/// The list:
/// - `User` (any value, including empty, `root` and `0`), `Group`, `SupplementaryGroups`,
///   `DynamicUser`;
/// - `NoNewPrivileges` set to anything but `yes`/`true`/`1`/`on`;
/// - `AmbientCapabilities`, `CapabilityBoundingSet`, `PermissionsStartOnly`;
/// - any `Exec*` setting where a command's prefix (its leading run of `+ ! @ - : |`)
///   includes `+` or `!`; a value can hold several commands separated by a `;` standing
///   alone as a word, and each command's prefix counts;
/// - `StandardInput`, `StandardOutput`, `StandardError` when the value starts with `file:`,
///   `append:`, `truncate:` or `tty`;
/// - `EnvironmentFile`, `Environment` (when it sets `LD_` or `PATH`), `LoadCredential*`,
///   `SetCredential*`, `ImportCredential`, `OpenFile`, `BindPaths`, `BindReadOnlyPaths`,
///   `RootImage`, `RootDirectory`, `PAMName`, `TTYPath`;
/// - `StateDirectory`, `RuntimeDirectory`, `CacheDirectory`, `LogsDirectory`,
///   `ConfigurationDirectory`;
/// - `MountImages`, `ExtensionImages`, `ExtensionDirectories`, `NetworkNamespacePath`,
///   `IPCNamespacePath`, `JoinsNamespaceOf`, `Sockets`;
/// - any key ending in `Action` (e.g. `FailureAction`), `OnFailure`, `OnSuccess`,
///   `Conflicts`, `Upholds`, `Requires`, `Requisite`, `Wants`, `BindsTo`, `PartOf`,
///   `PropagatesReloadTo`;
/// - in `[Timer]`: `Unit`;
/// - in `[Install]`: `WantedBy`, `RequiredBy`, `UpheldBy`, `Alias`, `Also`.
///
/// Returned in line order. Never fails: unreadable lines are simply not settings.
pub fn look_at(unit_text: &str) -> Vec<LookAt> {
    let mut out = Vec::new();
    let mut section = String::new();
    // A line ending in an odd number of backslashes is being joined; remember what has
    // been pushed so far and the number of its first physical line.
    let mut join: Option<(String, usize)> = None;
    // Lines end at a newline, and also at a carriage return or NUL as systemd's reader does
    // (text that passed `check_text` has neither).
    for (idx, raw) in unit_text.split(['\n', '\r', '\0']).enumerate() {
        let n = idx + 1;
        let t = raw.trim();
        // A comment is skipped first, even in the middle of a continuation, and it never
        // continues onto the next line.
        if t.starts_with('#') || t.starts_with(';') {
            continue;
        }
        match join.take() {
            Some((mut buf, start)) => {
                if trailing_backslashes(t) % 2 == 1 {
                    // systemd replaces the joining backslash with a space.
                    buf.push_str(&t[..t.len() - 1]);
                    buf.push(' ');
                    join = Some((buf, start));
                } else {
                    buf.push_str(t);
                    handle_line(&mut out, &mut section, &buf, start);
                }
            }
            None => {
                if trailing_backslashes(t) % 2 == 1 {
                    join = Some((format!("{} ", &t[..t.len() - 1]), n));
                } else {
                    handle_line(&mut out, &mut section, t, n);
                }
            }
        }
    }
    // A trailing `\\` on the last line ends with whatever has been joined so far.
    if let Some((buf, start)) = join {
        handle_line(&mut out, &mut section, &buf, start);
    }
    out
}

/// How many `\\` end the line (0 means none).
fn trailing_backslashes(line: &str) -> usize {
    line.bytes().rev().take_while(|&b| b == b'\\').count()
}

/// One logical (joined) line, at its first physical line's number: either a section
/// header or a `key=value` setting worth a look.
fn handle_line(out: &mut Vec<LookAt>, section: &mut String, line: &str, n: usize) {
    if line.len() > 2 && line.starts_with('[') && line.ends_with(']') {
        *section = line[1..line.len() - 1].trim().to_string();
        return;
    }
    let Some((key, value)) = line.split_once('=') else {
        return; // not a setting
    };
    let (key, value) = (key.trim(), value.trim());
    if key.is_empty() {
        return; // a lone `=` is not a setting
    }
    if let Some(why) = why(key, value, section) {
        out.push(LookAt { line: n, key: key.to_string(), why: why.to_string() });
    }
}

/// The plain-word reason a setting deserves a look, or `None` if it is routine.
fn why(key: &str, value: &str, section: &str) -> Option<&'static str> {
    // Section-limited keys count only inside their section.
    if section == "Timer" && key == "Unit" {
        return Some("starts this unit on schedule");
    }
    if section == "Install" && matches!(key, "WantedBy" | "RequiredBy" | "UpheldBy" | "Alias" | "Also") {
        return Some("is pulled in by this unit");
    }
    // Exec* : several commands, one per `;` word; each command's prefix is the leading
    // run of `+ ! @ - : |` on its first word.
    if key == "ExecSearchPath" {
        return Some("changes the command search path");
    }
    if key.starts_with("Exec") {
        return exec_prefix_reason(value).or_else(|| value.is_empty().then_some("clears this command"));
    }
    match key {
        "User" => Some("runs as this user"),
        "Group" => Some("runs in this group"),
        "SupplementaryGroups" => Some("adds these extra groups"),
        "DynamicUser" => Some("runs in a throwaway user"),
        "NoNewPrivileges" => match value.to_ascii_lowercase().as_str() {
            "yes" | "true" | "1" | "on" => None,
            _ => Some("does not refuse new privileges"),
        },
        "AmbientCapabilities" => Some("grants these capabilities"),
        "CapabilityBoundingSet" => Some("limits the capabilities to these"),
        "PermissionsStartOnly" => Some("runs setup commands with full privileges"),
        "StandardInput" => std_reason(value, "reads from"),
        "StandardOutput" => std_reason(value, "writes to"),
        "StandardError" => std_reason(value, "writes errors to"),
        "Environment" => {
            if value.is_empty() {
                Some("clears the environment")
            } else if env_touches_ld_or_path(value) {
                Some("changes the library or command search path")
            } else {
                None
            }
        }
        "EnvironmentFile" => Some("reads this file as root"),
        _ if key.starts_with("LoadCredential") || key.starts_with("SetCredential") => Some("hands this credential to the service"),
        "ImportCredential" => Some("imports this credential into the service"),
        "OpenFile" => Some("systemd opens this path as root"),
        "BindPaths" | "BindReadOnlyPaths" => Some("mounts these paths into the service"),
        "RootImage" => Some("runs the service from this image"),
        "RootDirectory" => Some("runs the service in this directory"),
        "PAMName" => Some("authenticates with this PAM service"),
        "TTYPath" => Some("opens this terminal device"),
        "StateDirectory" | "RuntimeDirectory" | "CacheDirectory" | "LogsDirectory" | "ConfigurationDirectory" => Some("systemd keeps and manages this directory"),
        "MountImages" | "ExtensionImages" | "ExtensionDirectories" => Some("mounts these into the service"),
        "NetworkNamespacePath" | "IPCNamespacePath" => Some("joins this namespace"),
        "JoinsNamespaceOf" => Some("joins another unit's namespace"),
        "Sockets" => Some("activates the service on these sockets"),
        "OnFailure" => Some("starts another unit when this one fails"),
        "OnSuccess" => Some("starts another unit when this one succeeds"),
        _ if key.ends_with("Action") => Some("runs another unit or command on an event"),
        "Conflicts" | "Upholds" | "Requires" | "Requisite" | "Wants" | "BindsTo" | "PartOf" | "PropagatesReloadTo" => Some("links this unit's fate to other units"),
        _ => None,
    }
}

/// `None` unless the value is flagged: a `file:`/`append:`/`truncate:` path, a `tty`, or an
/// empty value (a reset, which is reported for the `Standard*` keys).
fn std_reason(value: &str, verb: &str) -> Option<&'static str> {
    if value.starts_with("file:") || value.starts_with("append:") || value.starts_with("truncate:") {
        Some("systemd opens this path as root")
    } else if value.starts_with("tty") {
        match verb {
            "reads from" => Some("reads from a terminal directly"),
            "writes to" => Some("writes to a terminal directly"),
            _ => Some("writes errors to a terminal directly"),
        }
    } else if value.is_empty() {
        Some("clears this setting")
    } else {
        None
    }
}

/// `+` or `!` in any command's prefix means the command runs with more privilege.
fn exec_prefix_reason(value: &str) -> Option<&'static str> {
    let (mut plus, mut bang, mut next_is_first_word) = (false, false, true);
    for word in value.split_whitespace() {
        if word == ";" {
            next_is_first_word = true; // a lone `;` word starts a new command
            continue;
        }
        if next_is_first_word {
            next_is_first_word = false;
            // systemd unquotes and unescapes the first word before reading its prefix, so a
            // quote is looked through and an escape could hide one: flag it.
            if word.contains('\\') {
                plus = true;
            }
            let prefix = word.chars().filter(|c| !matches!(c, '"' | '\'')).take_while(|c| matches!(c, '+' | '!' | '@' | '-' | ':' | '|')).collect::<String>();
            plus |= prefix.contains('+');
            bang |= prefix.contains('!');
        }
    }
    if plus {
        Some("runs this command with full privileges")
    } else if bang {
        Some("runs this command with elevated privileges")
    } else {
        None
    }
}

/// Whether any quoted-or-bare assignment in an `Environment` value sets `LD_` or `PATH=`.
fn env_touches_ld_or_path(value: &str) -> bool {
    value.split_whitespace().any(|w| {
        // systemd unquotes and unescapes each word: quotes anywhere are looked through, and
        // an escape could spell anything, so it counts.
        let w: String = w.chars().filter(|c| !matches!(c, '"' | '\'')).collect();
        w.contains('\\') || w.starts_with("LD_") || w.starts_with("PATH=")
    })
}
