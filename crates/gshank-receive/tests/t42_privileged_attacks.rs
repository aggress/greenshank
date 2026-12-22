//! Attack tests for the unit privilege checks in `privileged.rs` (task t42).
//!
//! A release ships systemd units; before a deploy the receiver reads each unit as systemd
//! sees it (`systemctl show`) and refuses one that would run as root, gain capabilities, or
//! join a privileged group. These tests try hard to break that, feeding `unit_check` /
//! `check_units` hand-written `systemctl show` text through a fake `Accounts`. Every test
//! drives the public API only. Where a property is a *restriction* rather than a grant (a
//! bounding capability set, or a flag systemd renders into the authoritative `…Ex` field),
//! a pass is the correct, safe answer and the test documents why.

use gshank_receive::Refused;
use gshank_receive::privileged::{Account, Accounts, check_units, dynamic_user_name, polkit_mentions, sudo_answer, unit_check};

/// A small account database. `users` are (name, uid, gid, supplementary gids); `groups`
/// are (name, gid). `sudo` are names any sudo grants something to; `polkit` is a rules file
/// searched with the real `polkit_mentions`.
struct Fake {
    users: Vec<(&'static str, u32, u32, Vec<u32>)>,
    groups: Vec<(&'static str, u32)>,
    sudo: Vec<&'static str>,
    polkit: String,
}

impl Fake {
    fn machine() -> Self {
        Fake {
            // `toor` is a second name for uid 0 (root, by name not number); `shop`/`shop2` share
            // uid 1001. The default test user `shop` is polkit-clean and holds no sudo.
            users: vec![
                ("root", 0, 0, vec![]),
                ("toor", 0, 0, vec![]),
                ("shop", 1001, 1001, vec![]),
                ("shop2", 1001, 1001, vec![]),
                ("gshank-recv", 990, 990, vec![]),
                ("ops", 1003, 1003, vec![]),
            ],
            groups: vec![
                ("root", 0),
                ("sudo", 27),
                ("adm", 4),
                ("shop", 1001),
                ("gshank-recv", 990),
                ("ops", 1003),
                // Privileged groups that must be refused even if the env lists them.
                ("docker", 998),
                ("lxd", 997),
                ("disk", 6),
                ("shadow", 42),
                ("systemd-journal", 193),
                ("worker", 1300), // harmless; an env may allow it
            ],
            sudo: vec!["ops"],
            // Names `named`, not `shop`, so the default test user stays clean and each test
            // targets a single setting. The `polkit_mentions` tests call the function
            // directly with their own strings.
            polkit: "polkit.addRule(function(action, subject) {\n\
                     /* a comment: named */\n\
                     if (subject.user == \"named\") return polkit.Result.YES; });"
                .into(),
        }
    }
}

impl Accounts for Fake {
    fn by_name(&self, name: &str) -> Result<Option<Account>, Refused> {
        Ok(self.users.iter().find(|u| u.0 == name).map(|u| Account { name: u.0.into(), uid: u.1, gid: u.2 }))
    }
    fn by_uid(&self, uid: u32) -> Result<Option<Account>, Refused> {
        Ok(self.users.iter().find(|u| u.1 == uid).map(|u| Account { name: u.0.into(), uid: u.1, gid: u.2 }))
    }
    fn group_ids(&self, a: &Account) -> Result<Vec<u32>, Refused> {
        let u = self.users.iter().find(|u| u.0 == a.name).unwrap();
        Ok(std::iter::once(u.2).chain(u.3.iter().copied()).collect())
    }
    fn group_by_name(&self, name: &str) -> Result<Option<u32>, Refused> {
        Ok(self.groups.iter().find(|g| g.0 == name).map(|g| g.1))
    }
    fn group_name(&self, gid: u32) -> Result<Option<String>, Refused> {
        Ok(self.groups.iter().find(|g| g.1 == gid).map(|g| g.0.into()))
    }
    fn has_sudo_rules(&self, name: &str) -> Result<bool, Refused> {
        Ok(self.sudo.contains(&name))
    }
    fn sudoers_group(&self, _: &str, _: u32) -> Result<Option<String>, Refused> {
        Ok(None)
    }
    fn polkit_names(&self, names: &[String]) -> Result<Option<String>, Refused> {
        Ok(polkit_mentions(&self.polkit, names).map(|n| format!("test.rules ({n})")))
    }
    fn root_controlled(&self, _path: &str) -> Result<bool, Refused> {
        Ok(true) // no paths under attack here
    }
}

fn allow(groups: &[&str]) -> Vec<String> {
    groups.iter().map(|g| g.to_string()).collect()
}

const UI: &str = "notes-ui.service";

fn ex(flags: &str) -> String {
    format!("{{ path=/bin/true ; argv[]=/bin/true ; flags={flags} ; start_time=[n/a] ; stop_time=[n/a] ; pid=1 ; code=(null) ; status=0/0 }}")
}

/// Render the `show` text for a unit: the honest properties a loaded service carries, with
/// `User`/`Group` at a plain account and `NoNewPrivileges` at `yes`, so a test can target
/// one setting. A property the caller sets replaces the base value (one line per key).
fn show(unit: &str, props: &[(&str, &str)]) -> String {
    let mut m: Vec<(String, String)> = vec![
        ("Id".to_string(), unit.to_string()),
        ("LoadState".to_string(), "loaded".to_string()),
        ("NoNewPrivileges".to_string(), "yes".to_string()),
        ("User".to_string(), "shop".to_string()),
        ("Group".to_string(), "shop".to_string()),
    ];
    for (k, v) in props {
        m.retain(|(kk, _)| kk != k);
        m.push((k.to_string(), v.to_string()));
    }
    m.sort_by(|a, b| a.0.cmp(&b.0));
    m.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("\n")
}

fn check(m: &Fake, unit: &str, props: &[(&str, &str)], allowed: &[String]) -> Result<Vec<String>, String> {
    unit_check(m, unit, &show(unit, props), allowed, &[])
}

fn must_refuse(m: &Fake, unit: &str, props: &[(&str, &str)], allowed: &[String], why: &str) {
    let msg = match check(m, unit, props, allowed) {
        Ok(_) => panic!("unit passed but must be refused: {props:?}"),
        Err(e) => e,
    };
    assert!(msg.contains(why), "{unit} {props:?} -> {msg} (expected to contain {why:?})");
}

// --- User= and Group=: who the code runs as -----------------------------------------

#[test]
fn user_root_in_every_form_is_refused() {
    // If any spelling of "run as root" passed, the release's code would run with uid 0.
    let m = Fake::machine();
    // `root`, `0`, `+0` and `00` all parse to uid 0 (Rust's u32 parse accepts `+` and 0s).
    for v in ["root", "0", "+0", "00"] {
        must_refuse(&m, UI, &[("User", v)], &[], "uid 0");
    }
    // A *name* that is uid 0 on the machine, and a name with a trailing space.
    must_refuse(&m, UI, &[("User", "toor")], &[], "uid 0");
    must_refuse(&m, UI, &[("User", "shop ")], &[], "plain user name");
}

#[test]
fn user_empty_with_no_dynamic_user_is_root_and_refused() {
    // `User=` empty means "run as root" unless DynamicUser=yes; omitting both must refuse.
    let m = Fake::machine();
    must_refuse(&m, UI, &[("User", ""), ("DynamicUser", "no")], &[], "runs as root");
}

#[test]
fn dynamic_user_tricks_do_not_gain_privilege() {
    // If a DynamicUser unit could reuse an existing privileged account of the same name,
    // the "fresh dynamic user" safety would be bypassed.
    let m = Fake::machine();
    must_refuse(&m, UI, &[("User", "ops"), ("DynamicUser", "yes")], &[], "sudo");
    let dyn_props: &[(&str, &str)] = &[("User", ""), ("DynamicUser", "yes"), ("Group", "")];
    // A unit named for (or templated from) an existing powerful account, and one for uid 0.
    must_refuse(&m, "ops.service", dyn_props, &[], "sudo");
    must_refuse(&m, "ops@x.service", dyn_props, &[], "sudo");
    must_refuse(&m, "toor.service", dyn_props, &[], "uid 0");
    // A genuinely fresh dynamic user, whose name is not any account, is allowed.
    check(&m, "fresh.service", dyn_props, &[]).expect("a fresh dynamic user must pass");
    assert_eq!(dynamic_user_name("fresh.service"), "fresh");
    assert_eq!(dynamic_user_name("ops@x.service"), "ops");
}

#[test]
fn group_root_in_every_form_is_refused() {
    // If Group= could be root, the process's primary group would be gid 0.
    let m = Fake::machine();
    for v in ["root", "0", "+0", "00"] {
        must_refuse(&m, UI, &[("Group", v)], &[], "gid 0");
    }
    // Surrounding whitespace is a delimiter, not a new name: it still resolves to `root`;
    // a benign `shop ` with a trailing space is just `shop` and passes.
    must_refuse(&m, UI, &[("Group", " root ")], &[], "gid 0");
    must_refuse(&m, UI, &[("SupplementaryGroups", "shop root")], &[], "gid 0");
    check(&m, UI, &[("Group", "shop ")], &[]).expect("a trailing space is a delimiter");
}

// --- SupplementaryGroups=: joining a powerful group ----------------------------------

#[test]
fn supplementary_privileged_groups_are_refused_even_if_listed() {
    // If listing a powerful group in envs.toml made it allowed, a release could join
    // `docker` and escape to root through the Docker socket.
    let m = Fake::machine();
    for g in ["sudo", "adm", "docker", "lxd", "disk", "shadow", "systemd-journal"] {
        let r = check(&m, UI, &[("SupplementaryGroups", g)], &allow(&[g]));
        match r {
            Ok(_) => panic!("SupplementaryGroups={g} passed even though env allows it"),
            Err(e) => assert!(e.contains("power over the machine"), "{g}: {e}"),
        }
    }
}

#[test]
fn supplementary_groups_with_odd_spacing_and_repeated_are_all_checked() {
    // If only the first group were checked, an attacker could hide a powerful one after
    // the benign ones, or bury it behind duplicates.
    let m = Fake::machine();
    for v in ["shop docker", "shop   sudo", "docker docker", "worker disk worker", "\tlxd", "sudo  shop ", "worker\tlxd"] {
        must_refuse(&m, UI, &[("SupplementaryGroups", v.trim())], &allow(&["worker"]), "power over the machine");
    }
    must_refuse(&m, UI, &[("SupplementaryGroups", "shop worker")], &[], "not one envs.toml allows");
    check(&m, UI, &[("SupplementaryGroups", "worker")], &allow(&["worker"])).expect("an allowed group passes");
}

#[test]
fn numeric_privileged_group_ids_are_refused() {
    // A powerful group given by gid rather than by name must still be refused.
    let m = Fake::machine();
    for (gid, name) in [(4u32, "adm"), (998u32, "docker"), (42u32, "shadow"), (0u32, "root")] {
        let v = gid.to_string();
        let r = check(&m, UI, &[("SupplementaryGroups", v.as_str())], &[]);
        match r {
            Ok(_) => panic!("SupplementaryGroups={gid} ({name}) passed"),
            Err(e) => assert!(e.contains("power over the machine") || e.contains("gid 0"), "{gid} ({name}): {e}"),
        }
    }
}

// --- Capabilities and settings that let the code escalate ---------------------------

#[test]
fn ambient_capabilities_of_any_kind_are_refused() {
    // Ambient capabilities are the only way a unit can *carry* a capability in; any of
    // them (even benign-looking) must be refused.
    let m = Fake::machine();
    for v in ["cap_net_bind_service", "cap_sys_admin", "cap_net_bind_service cap_chown", "cap_sys_admin cap_sys_admin", "  cap_dac_override  ", "cap_bpf"] {
        must_refuse(&m, UI, &[("AmbientCapabilities", v)], &[], "AmbientCapabilities");
    }
}

#[test]
fn no_new_privileges_must_be_yes() {
    // Without NoNewPrivileges the process can setuid or gain capabilities from a file.
    let m = Fake::machine();
    must_refuse(&m, UI, &[("NoNewPrivileges", "no")], &[], "NoNewPrivileges");
}

#[test]
fn a_full_capability_bounding_set_is_not_a_grant() {
    // A bounding set only *restricts* which capabilities may be acquired; it never grants
    // one. With NoNewPrivileges=yes and no ambient caps the process starts with none, so a
    // full set (`~`) is safe to allow. The authoritative grant is AmbientCapabilities.
    let m = Fake::machine();
    for v in ["~cap_sys_admin", "~", "cap_chown cap_dac_override cap_setuid cap_sys_admin cap_net_bind_service"] {
        let r = check(&m, UI, &[("CapabilityBoundingSet", v), ("NoNewPrivileges", "yes")], &[]);
        assert!(r.is_ok(), "a bounding set does not grant capability: {r:?}");
    }
    must_refuse(&m, UI, &[("CapabilityBoundingSet", "~"), ("AmbientCapabilities", "cap_sys_admin")], &[], "AmbientCapabilities");
}

#[test]
fn permissions_start_only_and_stale_reload_are_refused() {
    // PermissionsStartOnly=yes keeps privileges for the (root) pre-start commands; a
    // changed unit file (NeedDaemonReload) is not what was shown.
    let m = Fake::machine();
    must_refuse(&m, UI, &[("PermissionsStartOnly", "yes")], &[], "PermissionsStartOnly");
    must_refuse(&m, UI, &[("NeedDaemonReload", "yes")], &[], "daemon-reload");
}

// --- Exec* prefixes/flags: what systemd renders for `+`, `!`, `!!`, `@`, `-` ---------

#[test]
fn a_privileged_exec_flag_is_refused_on_every_exec_key() {
    // If a command on any Exec* line could carry a privileged flag, the release could run
    // a command as root (or another uid, or with a capability) around its service user.
    let m = Fake::machine();
    for key in ["ExecCondition", "ExecStartPre", "ExecStart", "ExecStartPost", "ExecReload", "ExecStop", "ExecStopPost"] {
        // privileged / no-setuid / ambient are all unsafe; a safe flag must not mask them.
        for (flags, why) in [("privileged", "flag"), ("no-setuid", "flag"), ("ambient", "flag"), ("privileged ignore-failure", "flag")] {
            let exv = ex(flags);
            let exkey = format!("{key}Ex");
            let p: Vec<(&str, &str)> = vec![(key, "/bin/true"), (exkey.as_str(), exv.as_str())];
            must_refuse(&m, UI, &p, &[], why);
        }
    }
}

#[test]
fn an_unknown_future_exec_flag_is_refused() {
    // A flag systemd adds later (or an attacker invents) must be refused, not accepted.
    let m = Fake::machine();
    for key in ["ExecStart", "ExecStopPost"] {
        let exv = ex("some-future-flag");
        let exkey = format!("{key}Ex");
        let p: Vec<(&str, &str)> = vec![(key, "/bin/true"), (exkey.as_str(), exv.as_str())];
        must_refuse(&m, UI, &p, &[], "flag");
    }
}

#[test]
fn an_exec_command_with_a_plain_prefix_but_no_ex_twin_is_refused() {
    // The plain line shows only the prefix; its flags are visible only in the `…Ex` twin.
    // Without a twin the flags can't be seen, so the command must be refused.
    let m = Fake::machine();
    for key in ["ExecStartPre", "ExecStopPost", "ExecReload"] {
        must_refuse(&m, UI, &[(key, "+/bin/true")], &[], "no");
    }
}

#[test]
fn exec_flags_are_trusted_only_from_the_ex_form() {
    // The security rests on the `…Ex` field, which systemd fills from the prefixes; a
    // privileged flag there is refused even if the plain line shows no prefix.
    let m = Fake::machine();
    let exv = ex("privileged");
    let p: Vec<(&str, &str)> = vec![("ExecStart", "/bin/true"), ("ExecStartEx", exv.as_str())];
    must_refuse(&m, UI, &p, &[], "flag");
}

#[test]
fn multiple_exec_commands_are_each_flag_checked() {
    // If only the first command's flags were inspected, a second could carry privileged.
    let m = Fake::machine();
    let benign = ex("");
    let evil = ex("privileged");
    let text = format!("{}\nExecStartPost=/bin/a\nExecStartPostEx={}\nExecStartPost=/bin/b\nExecStartPostEx={}", show(UI, &[("User", "shop")]), benign, evil);
    let r = unit_check(&m, UI, &text, &[], &[]).unwrap_err();
    assert!(r.contains("flag"), "{r}");
}

#[test]
fn unknown_exec_keys_are_refused_but_inert_ones_ignored() {
    // An `Exec` property these checks don't understand (carrying a command) is refused;
    // the `ExecMain*` status properties that are not commands are ignored.
    let m = Fake::machine();
    let unknown = ex("");
    let p: Vec<(&str, &str)> = vec![("ExecFutureThing", "/bin/true"), ("ExecFutureThingEx", unknown.as_str())];
    must_refuse(&m, UI, &p, &[], "don't know");
    check(&m, UI, &[("ExecMainStatus", "0")], &[]).expect("ExecMain* status is not a command");
}

#[test]
fn benign_exec_flags_pass() {
    // The flags systemd renders for `-` (ignore failure), `:` (no env expand) and a
    // shell-run command are safe and must pass, so a routine unit is not refused.
    let m = Fake::machine();
    for flags in ["", "ignore-failure", "no-env-expand", "via-shell", "ignore-failure no-env-expand"] {
        let exv = ex(flags);
        let p: Vec<(&str, &str)> = vec![("ExecStart", "/bin/true"), ("ExecStartEx", exv.as_str())];
        check(&m, UI, &p, &[]).unwrap_or_else(|e| panic!("{flags:?}: {e}"));
    }
}

// --- Repeated / conflicting values, split lines, unknown keys ------------------------

#[test]
fn a_deciding_property_twice_is_refused() {
    // A deciding property is printed once; a conflicting duplicate (benign User plus a
    // second root User) must be refused, not resolved to the benign one.
    let m = Fake::machine();
    let text = format!("{}\nUser=root", show(UI, &[]));
    let r = unit_check(&m, UI, &text, &[], &[]).unwrap_err();
    assert!(r.contains("twice"), "{r}");
}

#[test]
fn a_dangerous_value_hidden_among_repeated_list_entries_is_refused() {
    // List properties (Requires/Wants/…) may be printed as several lines; a dangerous
    // target buried among benign ones must still be refused.
    let m = Fake::machine();
    let text = format!("{}\nWants=network-online.target\nWants=notes-sync.service\nWants=reboot.target", show(UI, &[]));
    let r = unit_check(&m, UI, &text, &[], &[]).unwrap_err();
    assert!(r.contains("take the machine down"), "{r}");
}

#[test]
fn a_value_split_across_lines_cannot_smuggle_a_privilege() {
    // A value split across lines must not become a pass: an empty `User=` with no
    // DynamicUser is root, and a continuation line without `=` is not a property.
    let m = Fake::machine();
    let text = format!("{}\nUser=\nroot", show(UI, &[]).replace("User=shop", ""));
    let r = unit_check(&m, UI, &text, &[], &[]).unwrap_err();
    assert!(r.contains("runs as root") || r.contains("does not exist"), "{r}");
    let ok = format!("{}\njust some stray continuation text", show(UI, &[]));
    let r2 = unit_check(&m, UI, &ok, &[], &[]);
    assert!(r2.is_ok(), "a stray non-property line must not break a clean unit: {r2:?}");
}

#[test]
fn an_unknown_non_exec_key_is_ignored_not_fatal() {
    // systemctl show prints many properties the checks don't care about; an unfamiliar
    // key must not fail a clean unit or be mistaken for a command.
    let m = Fake::machine();
    check(&m, UI, &[("SomeFutureSystemdProperty", "value with = signs")], &[]).expect("an unknown non-Exec key must be ignored");
}

// --- polkit_mentions: still finds a name, or hides one? ------------------------------

#[test]
fn polkit_mentions_finds_names_in_their_real_forms() {
    // If polkit could name a unit's user/group in a form the check missed, a rule could
    // grant that account power while the check believed it unmentioned.
    let names = allow(&["shop"]);
    assert_eq!(polkit_mentions("subject.user == \"shop\"", &names).as_deref(), Some("shop"), "double quotes");
    assert_eq!(polkit_mentions("subject.user == 'shop'", &names).as_deref(), Some("shop"), "single quotes");
    assert_eq!(polkit_mentions("return [\"unix-user:shop\"];", &names).as_deref(), Some("shop"), "unix-user form");
    assert_eq!(polkit_mentions("return [\"unix-group:shop\"];", &names).as_deref(), Some("shop"), "unix-group form");
    assert_eq!(polkit_mentions("return [\"unix-user:1001\"];", &allow(&["1001"])).as_deref(), Some("1001"), "numeric id");
}

#[test]
fn polkit_look_alikes_do_not_match_a_different_name() {
    // A rule naming a *different* string does not name our account, so look-alikes must
    // not match; the real quoted name is still found (previous test), so it errs on
    // refusing. A bare, unquoted comment mention is not a subject match.
    let names = allow(&["shop"]);
    assert_eq!(polkit_mentions("/* only a comment: shop here */", &names), None, "an unquoted comment mention");
    assert_eq!(polkit_mentions("subject.user == \"Mi\"", &names), None, "different case");
    assert_eq!(polkit_mentions("subject.user == \"mii\"", &names), None, "prefix/look-alike");
    assert_eq!(polkit_mentions("subject.user == \"aim\"", &names), None, "suffix");
    assert_eq!(polkit_mentions("subject.user == \"\u{43C}i\"", &names), None, "unicode look-alike");
}

// --- sudo_answer: still reads the verdict, or gets fooled? ---------------------------

#[test]
fn sudo_answer_reads_only_the_named_users_verdict() {
    // A verdict for a *different* user, or one merely containing the right phrase, must
    // not be read as "allowed" for ours.
    assert_eq!(sudo_answer("ops", true, "User ops may run the following commands on web1:\n    (ALL) NOPASSWD: /usr/bin/true\n", ""), Ok(true), "a real allow");
    assert_eq!(sudo_answer("shop", true, "User shop is not allowed to run sudo on web1.\n", ""), Ok(false), "a real deny");
    assert!(sudo_answer("shop", true, "User ops may run the following commands on web1:\n    (ALL) NOPASSWD: /bin/true\n", "").is_err(), "another user's allow");
    assert!(sudo_answer("shop", true, "", "").is_err(), "silence");
    assert!(sudo_answer("shop", true, "User shop is not allowed to run sudo\nUser shop may run the following commands", "").is_err(), "both");
    assert!(sudo_answer("shop", true, "User shop is not allowed to run sudo", "sudo-rs: unsupported directive netgroup, skipped").is_err(), "a skipped rule");
    assert!(sudo_answer("ops", false, "", "sudo: you must be root to use -U\n").is_err(), "not root");
}

#[test]
fn sudo_answer_is_not_fooled_by_case_or_lookalike_phrases() {
    // A phrase with different casing, or naming a longer user, must not count as the
    // exact verdict line for ours.
    assert!(sudo_answer("shop", true, "USER SHOP MAY RUN THE FOLLOWING COMMANDS", "").is_err(), "wrong case");
    assert!(sudo_answer("shop", true, "User shops may run the following commands", "").is_err(), "a longer name containing ours");
}

// --- check_units: a dangerous related unit through the dependency graph --------------

#[test]
fn a_privileged_related_unit_reached_via_wants_is_refused() {
    // If a unit the deploy's unit `Wants` (so a restart starts it) ran as root, restarting
    // the deploy's unit would start root-owned code.
    let m = Fake::machine();
    let main = show(UI, &[("Wants", "cron.service")]);
    let show_for = |u: &str| -> Result<String, Refused> {
        Ok(if u == UI {
            main.clone()
        } else {
            format!("Id={u}\nLoadState=loaded\nNoNewPrivileges=yes\nUser=\nGroup=") // cron: no User= (root)
        })
    };
    let e = check_units(&m, &[UI.to_string()], &[], &[], &show_for).unwrap_err();
    assert!(e.0.contains("cron.service") && (e.0.contains("root") || e.0.contains("uid 0")), "{}", e.0);
}
