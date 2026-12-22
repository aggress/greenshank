//! Module envs, step 1: what `envs.toml` accepts for a module env, and every refusal the
//! design lists (docs/module-envs.md, "What a module env is").

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use gshank_receive::settings::Settings;
use p256::ecdsa::SigningKey;

fn passkey() -> String {
    let k = SigningKey::from_slice(&[7u8; 32]).unwrap();
    format!("es256:{}", URL_SAFE_NO_PAD.encode(k.verifying_key().to_sec1_point(false).as_bytes()))
}

/// A valid module env, with `extra` env keys and `module` keys replaced or added.
fn text(env_extra: &str, module: &str) -> String {
    let module = if module.is_empty() {
        "service = \"auth\"\nmodules_dir = \"/etc/mon/modules.d\"\nprogram = \"/usr/local/bin/mon\"\nunit = \"mon.service\"\nrelease_dir = \"mon\"\npass_metric = \"mon_last_pass_timestamp_seconds\"\nenv_only = []\nconfig = \"/etc/mon/mon.toml\"\ncheck_net = [\"192.0.2.18\"]\nhealth = \"http://127.0.0.1:8787/healthz\"\n".to_string()
    } else {
        module.to_string()
    };
    format!(
        "host = \"mon1\"\n\n[env.mon1-auth-module]\napp = \"auth-module\"\napp_dir = \"/services/auth-module\"\nunits = [\"mon.service\"]\ngated = true\npasskeys = [\"{}\"]\norigin = \"https://greenshank.example.com\"\n{env_extra}\n[env.mon1-auth-module.module]\n{module}",
        passkey()
    )
}

fn refused(t: &str, why: &str) {
    let e = Settings::parse(t).map(|_| ()).expect_err(why).0;
    assert!(e.contains("envs.toml"), "{why}: {e}");
}

#[test]
fn a_valid_module_env_loads_and_names_its_file() {
    let s = Settings::parse(&text("", "")).unwrap();
    let e = &s.env["mon1-auth-module"];
    let m = e.module.as_ref().unwrap();
    assert!(e.app_user.is_empty());
    assert_eq!(m.path().to_string_lossy(), "/etc/mon/modules.d/auth.toml");
    assert_eq!(m.from(), "mon/auth.toml");
}

#[test]
fn a_module_env_is_gated_and_has_no_account_state_root_files_or_hooks() {
    refused(&text("", "").replace("gated = true", "gated = false"), "ungated");
    refused(&text("app_user = \"mon\"", ""), "app_user");
    refused(&text("state = [\"/services/auth-module/data/x.db\"]", ""), "state");
    refused(
        &text("[[env.mon1-auth-module.root_paths]]\npath = \"/etc/systemd/system/mon.service\"\nkind = \"unit\"\nowner = \"root\"\ngroup = \"root\"\nmode = \"0644\"\n", ""),
        "root_paths",
    );
    refused(&text("[env.mon1-auth-module.hook.health]\ntimeout = \"1m\"\n", ""), "a hook");
}

#[test]
fn a_module_envs_only_unit_is_mon_restarted() {
    refused(&text("", "").replace("units = [\"mon.service\"]", "units = [\"mon.service\", \"x.service\"]"), "two units");
    refused(&text("", "").replace("units = [\"mon.service\"]", "units = [\"other.service\"]"), "another unit");
    refused(&text("", "").replace("units = [\"mon.service\"]", "units = [{ name = \"mon.service\", action = \"reload\" }]"), "reload");
}

#[test]
fn every_module_setting_is_checked() {
    let m = |k: &str, v: &str| {
        let base = "service = \"auth\"\nmodules_dir = \"/etc/mon/modules.d\"\nprogram = \"/usr/local/bin/mon\"\nunit = \"mon.service\"\nrelease_dir = \"mon\"\npass_metric = \"mon_last_pass_timestamp_seconds\"\nenv_only = []\nconfig = \"/etc/mon/mon.toml\"\ncheck_net = [\"192.0.2.18\"]\nhealth = \"http://127.0.0.1:8787/healthz\"\n";
        let line = base.lines().find(|l| l.starts_with(k)).unwrap();
        text("", &base.replace(line, &format!("{k} = {v}")))
    };
    for bad in ["\"\"", "\"../x\"", "\"Auth\"", "\"a/b\"", "\"a.b\""] {
        refused(&m("service", bad), &format!("service {bad}"));
    }
    for k in ["modules_dir", "program", "config"] {
        for bad in ["\"etc/x\"", "\"/etc/../x\"", "\"/etc//x\"", "\"/etc/x y\""] {
            refused(&m(k, bad), &format!("{k} {bad}"));
        }
    }
    for bad in ["[\"web1\"]", "[\"192.0.2.18:9428\"]", "[\"::1\"]", "[\"192.0.2\"]"] {
        refused(&m("check_net", bad), &format!("check_net {bad}"));
    }
    for bad in [
        "\"http://localhost:8787/healthz\"",
        "\"https://127.0.0.1:8787/healthz\"",
        "\"http://127.0.0.1:8787/\"",
        "\"http://127.0.0.1:0/healthz\"",
        "\"http://127.0.0.1:99999/healthz\"",
        "\"http://127.0.0.1:8787/healthz?x\"",
    ] {
        refused(&m("health", bad), &format!("health {bad}"));
    }
    refused(&text("", "service = \"auth\"\n"), "missing keys");
    refused(
        &text(
            "",
            &format!(
                "{}extra = 1\n",
                "service = \"auth\"\nmodules_dir = \"/etc/mon/modules.d\"\nprogram = \"/usr/local/bin/mon\"\nunit = \"mon.service\"\nrelease_dir = \"mon\"\npass_metric = \"mon_last_pass_timestamp_seconds\"\nenv_only = []\nconfig = \"/etc/mon/mon.toml\"\nhealth = \"http://127.0.0.1:8787/healthz\"\n"
            ),
        ),
        "an unknown key",
    );
}

#[test]
fn the_module_file_never_lands_on_a_protected_path() {
    let at = |dir: &str| {
        text(
            "",
            &format!(
                "service = \"auth\"\nmodules_dir = \"{dir}\"\nprogram = \"/usr/local/bin/mon\"\nunit = \"mon.service\"\nrelease_dir = \"mon\"\npass_metric = \"mon_last_pass_timestamp_seconds\"\nenv_only = []\nconfig = \"/etc/mon/mon.toml\"\nhealth = \"http://127.0.0.1:8787/healthz\"\n"
            ),
        )
    };
    for dir in
        ["/etc/ssh", "/etc/sudoers.d", "/etc/pam.d", "/root", "/services/greenshank-receive", "/services/greenshank/x", "/etc/logrotate.d", "/etc/apt/apt.conf.d", "/etc/monx"]
    {
        refused(&at(dir), dir);
    }
    refused(&text("secret_paths = [\"/etc/mon/modules.d/\"]", ""), "inside a secret path");
}

#[test]
fn the_module_file_never_lands_in_another_envs_folders() {
    let mine = text("", "");
    let other =
        "\n[env.shop]\napp = \"shop\"\napp_dir = \"/services/shop\"\napp_user = \"shop\"\nunits = [\"shop.service\"]\ngated = false\nsecret_paths = [\"/etc/mon/modules.d/\"]\n";
    refused(&format!("{mine}{other}"), "inside another env's secret path");
}

#[test]
fn no_two_module_envs_deploy_the_same_service() {
    let one = text("", "");
    let two =
        one.replace("mon1-auth-module", "mon1-auth2-module").replace("/services/auth-module", "/services/auth2-module").replace("app = \"auth-module\"", "app = \"auth2-module\"");
    let both = format!("{one}\n{}", two.split_once("\n\n").unwrap().1);
    refused(&both, "the same service twice");
    assert!(Settings::parse(&both.replacen("service = \"auth\"", "service = \"auth2\"", 2).replacen("service = \"auth2\"", "service = \"auth\"", 1)).is_ok(), "two services load");
}

#[test]
fn an_ordinary_env_still_needs_its_app_user() {
    let t = text("", "").split("\n[env.mon1-auth-module.module]").next().unwrap().replace("units = [\"mon.service\"]", "units = [\"x.service\"]");
    refused(&t, "no app_user without a module");
}

/// The program itself deployed by Greenshank: `program_env` names its env, and
/// `mon` must then be exactly that env's live binary.
#[test]
fn program_env_names_the_env_that_deploys_mon() {
    let program_env = "\n[env.mon1-mon]\napp = \"mon\"\napp_dir = \"/services/mon\"\napp_user = \"mon\"\nunits = [\"mon.service\"]\ngated = true\npasskeys = [\"PK\"]\norigin = \"https://greenshank.example.com\"\nstate = [\"/var/lib/mon/mon.db\"]\n";
    let with = |mon: &str, ce: &str, other: &str| {
        text("", "").replace("program = \"/usr/local/bin/mon\"\n", &format!("program = \"{mon}\"\nprogram_env = \"{ce}\"\n")) + &other.replace("PK", &passkey())
    };
    let s = Settings::parse(&with("/services/mon/current/bin/mon", "mon1-mon", program_env)).unwrap();
    assert_eq!(s.env["mon1-auth-module"].module.as_ref().unwrap().program_env.as_deref(), Some("mon1-mon"));
    refused(&with("/services/mon/current/bin/mon", "mon1-mon", ""), "no such env");
    refused(&with("/services/mon/releases/v1/bin/mon", "mon1-mon", program_env), "not the live binary");
    refused(&with("/usr/local/bin/mon", "mon1-mon", program_env), "another binary");
    refused(
        &with("/services/mon/current/bin/mon", "mon1-mon", &program_env.replace("units = [\"mon.service\"]", "units = [\"other.service\"]")),
        "an env that doesn't deploy mon.service",
    );
    refused(&with("/services/auth-module/current/bin/mon", "mon1-auth-module", ""), "a module env");
    let shop = "\n[env.shop]\napp = \"shop\"\napp_dir = \"/services/shop\"\napp_user = \"shop\"\nunits = [\"mon.service\"]\ngated = false\n";
    refused(&with("/services/mon/current/bin/mon", "mon1-mon", &format!("{program_env}{shop}")), "a third env listing mon.service (review round 3)");
}
