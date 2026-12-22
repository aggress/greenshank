//! Attack tests for `server.toml` parsing (task t45): a settings file is root's, and every
//! safety limit comes from it, so a typo the parser silently accepts is a limit that is off.
//! 12 Oct precedent: `metrics` under `[build]` failed to take effect. Each test names the
//! attack; a failing test is a finding (kept on purpose, per the task rules).

use gshank_server::config::Config;

/// A valid minimal config; the users line is the part the attacks change.
fn base(users: &str) -> String {
    format!("socket = \"/s.sock\"\ndb = \"/s.db\"\nartifacts = \"/a\"\nusers = {{ {users} }}\n")
}

/// The valid `[build]` table plus the attacker's extra line(s).
fn build(extra: &str) -> String {
    format!("[build]\nmirrors = \"/m\"\nbuilds = \"/b\"\nsteps = \"/s\"\ncargo_home = \"/c\"\ntoolchain = \"/t\"\nresults = \"/r\"\n{extra}")
}

/// The valid `[ssh]` table plus the attacker's extra line(s).
fn ssh(extra: &str) -> String {
    format!("[ssh]\nkey = \"/k\"\nknown_hosts = \"/kh\"\nuser = \"deploy\"\n{extra}")
}

const USERS: &str = "alice = \"owner\", agent = \"agent\"";

/// The valid `[web]` table with a chosen approver.
fn web(approver: &str) -> String {
    format!("[web]\nsocket = \"/run/gshank/web.sock\"\norigin = \"https://greenshank.example.com\"\napprover = \"{approver}\"\n")
}

/// Parse and return the full error chain (anyhow's plain message is only the outer context).
fn err_of(t: &str) -> String {
    format!("{:?}", Config::parse(t).unwrap_err())
}

// --- Unknown and repeated keys: a typo in a limit means the limit is off ------------------

#[test]
fn unknown_key_at_top_level_is_refused() {
    // An attacker (or typo) hides a stray setting instead of learning the real one is missing.
    let e = err_of(&format!("{}sockt = \"/x\"\n", base(USERS)));
    assert!(e.contains("unknown"), "{e}");
}

#[test]
fn key_in_wrong_table_is_refused() {
    // The 12 Oct incident: `metrics` under [build]; a refused typo beats a silently off limit.
    let e = err_of(&format!("{}{}metrics = \"/m.txt\"", base(USERS), build("")));
    assert!(e.contains("unknown"), "{e}");
}

#[test]
fn unknown_key_in_web_table_is_refused() {
    // A mistyped web setting would be ignored while the UI runs with the default behaviour.
    let text = format!("{}[web]\nsocket = \"/run/gshank/web.sock\"\noriginn = \"https://greenshank.example.com\"\napprover = \"alice\"\n", base(USERS));
    let e = err_of(&text);
    assert!(e.contains("unknown"), "{e}");
}

#[test]
fn unknown_key_in_ssh_table_is_refused() {
    // A mistyped ssh setting (e.g. a host-key check flag) would be silently ignored.
    let e = err_of(&format!("{}{}", base(USERS), ssh("keey = \"/k\"\n")));
    assert!(e.contains("unknown"), "{e}");
}

#[test]
fn duplicate_key_is_refused() {
    // Two values for one setting: the wrong one could win and the right one vanish.
    let text = "socket = \"/s.sock\"\nsocket = \"/again.sock\"\ndb = \"/s.db\"\nartifacts = \"/a\"\nusers = { alice = \"owner\" }\n";
    let e = err_of(text);
    assert!(e.to_lowercase().contains("duplicate") || e.contains("socket"), "{e}");
}

#[test]
fn duplicate_table_is_refused() {
    // A second [build] block could hide limits that the first block set.
    let text = format!("{}{}{}", base(USERS), build(""), build("poll_minutes = 5\n"));
    let e = err_of(&text);
    assert!(e.to_lowercase().contains("duplicate") || e.contains("build") || e.contains("redefin"), "{e}");
}

#[test]
fn wrong_type_is_refused() {
    // A setting with the wrong type could be dropped instead of flagged at start-up.
    let text = "socket = \"/s.sock\"\ndb = 42\nartifacts = \"/a\"\nusers = { alice = \"owner\" }\n";
    let e = err_of(text);
    assert!(e.contains("invalid type"), "{e}");
}

// --- Paths: relative, empty and climbing, for every path setting --------------------------

#[test]
fn relative_build_folder_is_refused() {
    // A relative build folder would be resolved against the server's cwd, not the root-owned tree.
    let text = format!("{}[build]\nmirrors = \"mirrors\"\nbuilds = \"/b\"\nsteps = \"/s\"\ncargo_home = \"/c\"\ntoolchain = \"/t\"\nresults = \"/r\"\n", base(USERS));
    assert!(Config::parse(&text).is_err(), "relative [build] mirrors should be refused");
}

#[test]
fn relative_toolchain_is_refused() {
    // A relative toolchain could point at a repo-owned rustc instead of the root-owned one.
    let text = format!("{}[build]\nmirrors = \"/m\"\nbuilds = \"/b\"\nsteps = \"/s\"\ncargo_home = \"/c\"\ntoolchain = \"opt/rust/bin\"\nresults = \"/r\"\n", base(USERS));
    assert!(Config::parse(&text).is_err(), "relative [build] toolchain should be refused");
}

#[test]
fn empty_build_folder_is_refused() {
    // An empty path resolves to the current directory, so builds could work in the wrong place.
    let text = format!("{}[build]\nmirrors = \"\"\nbuilds = \"/b\"\nsteps = \"/s\"\ncargo_home = \"/c\"\ntoolchain = \"/t\"\nresults = \"/r\"\n", base(USERS));
    assert!(Config::parse(&text).is_err(), "empty [build] mirrors should be refused");
}

#[test]
fn empty_top_level_path_is_refused() {
    // An empty db path resolves to cwd: state could be written anywhere the server runs.
    let e = err_of("socket = \"/s.sock\"\ndb = \"\"\nartifacts = \"/a\"\nusers = { alice = \"owner\" }\n");
    assert!(e.contains("absolute"), "{e}");
}

#[test]
fn dotdot_top_level_paths_parse() {
    // Accepted today: `/a/../s` is still absolute and the server runs as one fixed user, so a
    // climb lands back in the same trusted tree. Recorded as accepted, not a finding.
    assert!(Config::parse("socket = \"/a/../s.sock\"\ndb = \"/s.db\"\nartifacts = \"/a\"\nusers = { alice = \"owner\" }\n").is_ok());
}

#[test]
fn relative_ssh_key_is_refused() {
    // A relative key would be read from the server's cwd: a non-root file could sign ssh logins.
    let text = ssh("").replace("key = \"/k\"", "key = \"id_ed25519\"");
    let text = format!("{}{}", base(USERS), text);
    assert!(Config::parse(&text).is_err(), "relative [ssh] key should be refused");
}

#[test]
fn relative_ssh_known_hosts_is_refused() {
    // A relative known_hosts would be read from cwd: pinning could come from a writable file.
    let text = format!("{}{}", base(USERS), "[ssh]\nkey = \"/k\"\nknown_hosts = \"known_hosts\"\nuser = \"deploy\"\n");
    assert!(Config::parse(&text).is_err(), "relative [ssh] known_hosts should be refused");
}

#[test]
fn relative_fetch_key_ring_is_refused() {
    // A relative keyring would be found inside a repo: fetch "signatures" from the release itself.
    let text = format!("{}{}fetch_keys = {{ up = \"keys/up.gpg\" }}\n", base(USERS), build(""));
    let e = err_of(&text);
    assert!(e.contains("absolute"), "{e}");
}

#[test]
fn relative_zig_is_refused() {
    // A relative zig could be a repo-owned binary running in the release build.
    let text = format!("{}{}zigbuild = \"/zb\"\nzig = \"zig\"\n", base(USERS), build(""));
    let e = err_of(&text);
    assert!(e.contains("absolute"), "{e}");
}

#[test]
fn zig_without_zigbuild_is_refused() {
    // One of the pair set is a half-typed aarch64 setup that would fail mid-build.
    let text = format!("{}{}zig = \"/zig\"\n", base(USERS), build(""));
    let e = err_of(&text);
    assert!(e.contains("zig"), "{e}");
}

// --- [users]: who may do what ---------------------------------------------------------------

#[test]
fn user_listed_twice_is_refused() {
    // A second role line for one name could flip an agent to owner (or hide a demotion).
    let e = err_of(&base("alice = \"owner\", alice = \"agent\""));
    assert!(e.to_lowercase().contains("duplicate") || e.contains("alice"), "{e}");
}

#[test]
fn empty_user_name_parses() {
    // Accepted today: `"" = "owner"` satisfies the "someone owns it" check, but no Linux user is
    // named "", so it grants nothing. Recorded as accepted, not a finding.
    assert!(Config::parse(&base("\"\" = \"owner\"")).is_ok());
}

#[test]
fn unknown_role_is_refused() {
    // A role typo ("ownr") would make the whole file unusable at login time, not start-up.
    let e = err_of(&base("alice = \"ownr\""));
    assert!(e.contains("ownr"), "{e}");
}

#[test]
fn users_without_owner_is_refused() {
    // An owner-less file would let the server run with nobody authorised for gated steps.
    let e = err_of(&base("agent = \"agent\""));
    assert!(e.contains("owner"), "{e}");
}

// --- [web] approver: must name a real owner --------------------------------------------------

#[test]
fn approver_with_different_case_is_refused() {
    // A cased approver would fail the exact-name lookup: the UI is unusable, or a match is guessed.
    let e = err_of(&format!("{}{}", base(USERS), web("Alice")));
    assert!(e.contains("approver"), "{e}");
}

#[test]
fn approver_with_trailing_space_is_refused() {
    // A stray space would make the sign-in user not the approver: approvals stop working silently.
    let e = err_of(&format!("{}{}", base(USERS), web("alice ")));
    assert!(e.contains("approver"), "{e}");
}

// --- [ssh] addresses: name to "address" or "address:port" -----------------------------------

#[test]
fn address_without_port_parses() {
    // Documented as valid: "address" or "address:port". A plain address must keep working.
    assert!(Config::parse(&format!("{}{}", base(USERS), ssh("addresses = { mon1 = \"10.0.0.5\" }\n"))).is_ok());
}

#[test]
fn address_with_port_zero_is_refused() {
    // `host:0` parses today and becomes `ssh -p 0`: a deploy target that silently stops answering.
    let text = format!("{}{}", base(USERS), ssh("addresses = { mon1 = \"10.0.0.5:0\" }\n"));
    assert!(Config::parse(&text).is_err(), "port 0 should be refused");
}

#[test]
fn address_with_port_above_max_is_refused() {
    // `host:70000` fails the u16 check and is then used as a broken host name: deploy fails opaquely.
    let text = format!("{}{}", base(USERS), ssh("addresses = { mon1 = \"10.0.0.5:70000\" }\n"));
    assert!(Config::parse(&text).is_err(), "port above 65535 should be refused");
}

#[test]
fn address_name_with_spaces_is_refused() {
    // A name with a space is almost always a typo; unflagged, it hides a machine nobody can reach.
    let text = format!("{}{}", base(USERS), ssh("addresses = { \"edge 4\" = \"10.0.0.5\" }\n"));
    assert!(Config::parse(&text).is_err(), "a name with spaces should be refused");
}

#[test]
fn address_ipv6_without_brackets_is_refused() {
    // `2001:db8::1` is split on the last colon into a broken address and port 1: deploys fail opaquely.
    let text = format!("{}{}", base(USERS), ssh("addresses = { mon1 = \"2001:db8::1\" }\n"));
    assert!(Config::parse(&text).is_err(), "an unbracketed IPv6 address should be refused");
}

// --- fetch hosts and limits ------------------------------------------------------------------

#[test]
fn fetch_host_with_scheme_is_refused() {
    // A scheme would let a fetch bypass the plain-DNS-name rule and its "no IPs" guarantee.
    let text = format!("{}{}fetch_hosts = [\"https://github.com\"]\n", base(USERS), build(""));
    let e = err_of(&text);
    assert!(e.contains("fetch host"), "{e}");
}

#[test]
fn fetch_host_with_path_is_refused() {
    // A path would smuggle a second host past the allow-list: files fetched from anywhere.
    let text = format!("{}{}fetch_hosts = [\"github.com/evil\"]\n", base(USERS), build(""));
    let e = err_of(&text);
    assert!(e.contains("fetch host"), "{e}");
}

#[test]
fn fetch_host_with_wildcard_is_refused() {
    // A wildcard would widen the allow-list to an open set of hosts.
    let text = format!("{}{}fetch_hosts = [\"*.github.com\"]\n", base(USERS), build(""));
    let e = err_of(&text);
    assert!(e.contains("fetch host"), "{e}");
}

#[test]
fn fetch_host_empty_is_refused() {
    // An empty entry could be read as "any host" by a sloppier consumer of the list.
    let text = format!("{}{}fetch_hosts = [\"\"]\n", base(USERS), build(""));
    let e = err_of(&text);
    assert!(e.contains("fetch host"), "{e}");
}

#[test]
fn fetch_max_mb_negative_is_refused() {
    // A negative cap cannot be a u64: it must be a hard parse error, not a wrap to "unlimited".
    let text = format!("{}{}fetch_max_mb = -5\n", base(USERS), build(""));
    assert!(Config::parse(&text).is_err(), "negative fetch_max_mb should be refused");
}

#[test]
fn fetch_max_mb_huge_parses() {
    // Accepted today: no upper bound on the cap. The value can only loosen the limit, and the approver
    // types it themselves into a root file, so a big cap is a choice, not an attack. Recorded, not a finding.
    assert!(Config::parse(&format!("{}{}fetch_max_mb = 999999999\n", base(USERS), build(""))).is_ok());
}

#[test]
fn poll_minutes_zero_parses() {
    // Accepted today: 0 is treated as "off" (the API filters `m > 0`), the same as leaving it out.
    // Recorded as accepted; the doc could say so.
    assert!(Config::parse(&format!("{}{}poll_minutes = 0\n", base(USERS), build(""))).is_ok());
}

#[test]
fn poll_minutes_overflow_parses() {
    // Accepted today: u64 max is fine; the API clamps the interval to seven days. Recorded, not a finding.
    assert!(Config::parse(&format!("{}{}poll_minutes = 18446744073709551615\n", base(USERS), build(""))).is_ok());
}
