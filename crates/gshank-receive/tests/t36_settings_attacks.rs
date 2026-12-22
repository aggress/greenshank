//! Attack tests for `Settings::load` / `parse` (task t36). Each value is crafted to
//! overlap another env's path, escape an allowed folder, or smuggle a name the checks
//! should refuse; if it parsed, a deploy could write where it shouldn't.

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};

use gshank_receive::settings::{Settings, duration_secs};

/// The minimal ungated env, with `extra` lines appended.
fn env(extra: &str) -> String {
    format!("host = \"web1\"\n[env.a1]\napp = \"shop\"\napp_dir = \"/services/shop\"\napp_user = \"shop\"\ngated = false\n{extra}")
}

/// The minimal ungated env for `name` with app_dir `dir` and `extra` lines.
fn env2(name: &str, dir: &str, extra: &str) -> String {
    format!("[env.{name}]\napp = \"app-{name}\"\napp_dir = \"{dir}\"\napp_user = \"u-{name}\"\ngated = false\n{extra}")
}

/// A one-line `units` entry: `units = [{unit}]`.
fn unit(unit: &str) -> String {
    format!("units = [\"{unit}\"]")
}

// ---- paths ------------------------------------------------------------------

#[test]
fn state_path_with_dot_component_is_refused() {
    // If accepted, the snapshot would copy a file reached through /./ that the
    // plain-string check pretends to have seen.
    let e = Settings::parse(&env("state = [\"/services/./shop/x.db\"]")).expect_err("dot component");
    assert!(e.0.contains("plain absolute"), "{e}");
}

#[test]
fn state_path_with_trailing_slash_is_refused() {
    // A trailing slash makes a folder, which is copied back as a folder at restore.
    let e = Settings::parse(&env("state = [\"/services/shop/data/\"]")).expect_err("trailing slash");
    assert!(e.0.contains("plain absolute"), "{e}");
}

#[test]
fn app_dir_must_be_one_level_under_apps_root() {
    // If any of these parsed, a deploy would switch the release for the whole machine.
    for dir in ["/", "/etc", "/usr", "/home"] {
        let e = Settings::parse(&format!("host = \"web1\"\n{}", env2("a1", dir, ""))).expect_err(dir);
        assert!(e.0.contains("app_dir"), "{dir}: {e}");
    }
}

#[test]
fn state_path_under_home_is_refused() {
    // Would snapshot a dotfile from a person's home folder.
    let e = Settings::parse(&env("state = [\"/home/shop/x.db\"]")).expect_err("/home");
    assert!(e.0.contains("inside app_dir or /var/lib"), "{e}");
}

#[test]
fn two_envs_cannot_share_one_app_dir() {
    // If accepted, both envs' deploys would switch the same release atomically over each other.
    let e = Settings::parse(&format!("host = \"web1\"\n{}{}", env2("a1", "/services/shop", ""), env2("a2", "/services/shop", ""))).expect_err("same dir");
    assert!(e.0.contains("share or nest"), "{e}");
}

#[test]
fn snapshot_dir_inside_the_receivers_state_folder_is_refused() {
    // Would write snapshots on top of the receiver's own state files.
    let e = Settings::parse(&env("snapshot_dir = \"/services/greenshank-receive/state/a1\"")).expect_err("receiver state");
    assert!(e.0.contains("only be"), "{e}");
}

#[test]
fn snapshot_dir_inside_another_envs_app_dir_is_refused() {
    // Would snapshot and restore over another env's release folders.
    let e = Settings::parse(&format!("host = \"web1\"\n{}{}", env2("a1", "/services/shop", ""), env2("a2", "/services/b2", "snapshot_dir = \"/services/shop/a2\"")))
        .expect_err("cross env");
    assert!(e.0.contains("overlaps env"), "{e}");
}

#[test]
fn state_path_that_is_a_symlink_is_invisible_to_the_string_checks() {
    // GAP: if a state file were a symlink to /etc/shadow, the snapshot would copy the
    // target's contents. `load` only sees strings and accepts this; the snapshot reader
    // must open with O_NOFOLLOW (asserted here so a future parse-time check flips it).
    let dir = tempfile::tempdir().unwrap();
    let services = dir.path().join("services");
    let app = services.join("shop");
    fs::create_dir_all(&app).unwrap();
    symlink("/etc/hostname", app.join("link.db")).unwrap();
    let f = dir.path().join("envs.toml");
    fs::write(
        &f,
        format!(
            "host = \"web1\"\napps_root = \"{}\"\n[env.a1]\napp = \"shop\"\napp_dir = \"{}\"\napp_user = \"shop\"\ngated = false\nstate = [\"{}\"]\n",
            services.display(),
            app.display(),
            app.join("link.db").display()
        ),
    )
    .unwrap();
    assert!(Settings::load(&f).is_ok(), "a symlinked state path parses: string checks can't see it");
}

// ---- names ------------------------------------------------------------------

#[test]
fn env_and_app_names_with_hostile_characters_are_refused() {
    // If accepted, a name could collide with another env's key space or a folder name.
    for name in ["a/b", "..", "a b", "-a", "a\u{e9}", &"a".repeat(65)] {
        let text = format!("host = \"web1\"\n[env.\"{name}\"]\napp = \"app-a\"\napp_dir = \"/services/app-a\"\napp_user = \"u-a\"\ngated = false\n");
        let e = Settings::parse(&text).expect_err(name);
        assert!(e.0.contains("names must be"), "{name}: {e}");
    }
    for app in ["a/b", "..", "a b", "-a", "a\u{e9}"] {
        let text = format!("host = \"web1\"\n[env.a1]\napp = \"{app}\"\napp_dir = \"/services/shop\"\napp_user = \"shop\"\ngated = false\n");
        let e = Settings::parse(&text).expect_err(app);
        assert!(e.0.contains("names must be"), "{app}: {e}");
    }
}

#[test]
fn hostile_unit_names_are_refused() {
    // If accepted, a crafted unit name could stop or start a unit that is not the env's own.
    for u in [
        "x",                                     // no suffix at all
        "x.service.d",                           // a drop-in folder, not a unit
        "..service",                             // a dot-only stem (a GAP if accepted: systemd won't load such a unit, but settings should not bless a name it can't be)
        ".service",                              // empty stem
        "a/b.service",                           // a slash in the name
        "a b.service",                           // a space in the name
        "a\u{e9}.service",                       // unicode
        &format!("{}.service", "a".repeat(101)), // stem over 100
    ] {
        let e = Settings::parse(&env(&unit(u))).expect_err(u);
        assert!(e.0.contains("is not a .service or .timer unit name"), "{u}: {e}");
    }
}

#[test]
fn unit_names_that_start_with_a_dash_or_dot_are_refused() {
    // A leading dash could read as a systemctl option where `--` was forgotten; a leading
    // dot is a name systemd won't load. Both are refused when envs.toml is read (13 Oct).
    for u in ["-x.service", ".x.service", "..service"] {
        assert!(Settings::parse(&env(&unit(u))).is_err(), "{u}");
    }
}

// ---- the toml file itself -----------------------------------------------------

#[test]
fn unknown_keys_at_each_level_are_refused() {
    // An unknown key is how a future, unreviewed privilege would sneak in.
    assert!(Settings::parse("host = \"web1\"\nnope = 1\n").is_err(), "top level");
    assert!(Settings::parse(&env("mystery = 1")).is_err(), "env level");
    assert!(Settings::parse(&env(&unit("{ name = \"x.service\", bogus = 1 }"))).is_err(), "unit table");
}

#[test]
fn a_key_given_twice_is_refused() {
    // Two values for one key could each be reviewed but both applied.
    assert!(Settings::parse("host = \"web1\"\nhost = \"build1\"\n").is_err(), "top level");
    assert!(Settings::parse(&env("app = \"other\"")).is_err(), "env level");
    assert!(Settings::parse(&env(&unit("{ name = \"x.service\", name = \"y.service\" }"))).is_err(), "unit table");
}

#[test]
fn wrong_types_are_refused() {
    // A wrong type that still deserialized could smuggle a value past the string checks.
    assert!(Settings::parse(&env("app_user = 42").replace("app_user = \"shop\"\n", "")).is_err(), "app_user");
    assert!(Settings::parse(&env("units = \"x.service\"")).is_err(), "units");
    assert!(Settings::parse(&env("gated = \"yes\"\n").replace("gated = false\n", "")).is_err(), "gated");
}

#[test]
fn a_duplicate_table_is_refused() {
    // A second [env.a1] could redefine gated without being noticed.
    let text = "host = \"web1\"\n[env.a1]\napp = \"shop\"\napp_dir = \"/services/shop\"\napp_user = \"shop\"\ngated = false\n[env.a1]\ngated = false\n";
    assert!(Settings::parse(text).is_err(), "duplicate [env.a1]");
}

// ---- durations ----------------------------------------------------------------

#[test]
fn duration_edges() {
    // An overflow or a second unit hidden in the digits could make the settle or hook
    // limit run for far longer than approved.
    assert_eq!(duration_secs("18446744073709551616s"), None, "u64 overflow");
    assert_eq!(duration_secs("18446744073709551615s"), None, "u64 max is out of range");
    for bad in ["", "-5s", "0m", "0h", "1h1h", "1s1s", "100ms", "5x"] {
        assert_eq!(duration_secs(bad), None, "{bad:?}");
    }
    assert_eq!(duration_secs("0007s"), Some(7), "leading zeros are just 7s");
    assert_eq!(duration_secs("1s"), Some(1), "the floor");
    assert_eq!(duration_secs("10800s"), Some(10800), "exactly 3h");
    assert_eq!(duration_secs("3h"), Some(10800), "exactly 3h");
    assert_eq!(duration_secs("10801s"), None, "one second over 3h");
}

#[test]
fn settle_and_hook_timeout_edges() {
    // A settle of 0 would let a restarting unit pass the check at once.
    for (extra, why) in [
        ("settle = \"0s\"", "settle"),
        ("settle = \"3h\"", "settle"), // legal duration, past the 10m settle cap
        ("[env.a1.hook.install]\ntimeout = \"0s\"", "timeout"),
    ] {
        let e = Settings::parse(&env(extra)).expect_err(extra);
        assert!(e.0.contains(why), "{extra}: {e}");
    }
    assert!(Settings::parse(&env("settle = \"10m\"")).is_ok(), "10m is the settle cap");
    assert!(Settings::parse(&env("[env.a1.hook.install]\ntimeout = \"3h\"")).is_ok(), "3h is the hook cap");
}

// ---- the file itself ------------------------------------------------------------

#[test]
fn load_does_not_check_ownership_or_write_bits() {
    // If a non-root, world-writable envs.toml were trusted, a local user could edit what a
    // deploy may touch and gain root. FINDING: `load` only reads text; it checks neither
    // ownership nor mode. Asserted here so a future ownership check flips the test.
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("envs.toml");
    fs::write(&f, "host = \"web1\"\n[env.a1]\napp = \"a1\"\napp_dir = \"/services/a1\"\napp_user = \"u1\"\ngated = false\n").unwrap();
    assert!(Settings::load(&f).is_ok(), "a user-owned 0644 file loads");
    fs::set_permissions(&f, fs::Permissions::from_mode(0o666)).unwrap();
    assert!(Settings::load(&f).is_ok(), "a world-writable file loads too");
}
