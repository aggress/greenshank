//! The root helper (design §4.5): the only part of Greenshank that runs as root on a target.
//! The receiver calls it through one sudo rule. It trusts nothing but its arguments' shape
//! and the root-owned envs.toml. Its verbs (docs/receiver-wiring.md):
//!
//! - `check <env>`: the root-only checks before a deploy is accepted;
//! - `apply <env> <folder> <seq>`: hand the deploy to `gshank-apply@<env>`;
//! - from that unit: `preflight|install|health <env> <folder>`, `stop`, `start`, `timers`,
//!   `snapshot|restore <env> <taken>` and `switch <env> <folder>` (for the receiver's user, only
//!   from there and only for that deploy's releases: gate.rs);
//! - for a module env, `module-restore <env> <seq>`, and `after-apply <env>` from the unit's
//!   ExecStopPost (docs/module-envs.md);
//! - `seal <env>`: root's copy, check, unpack and seal of a release; `unseal <env> <folder>`,
//!   `prune <env>` and, for the move, `seal-existing <env>` (docs/sealed-releases.md);
//! - `seed-applied <env>`: the operator's, at a receiver upgrade, in its hold (gate::Applied::seed);
//! - `add-key` (the receiver's, with `{statement, approval}` on stdin), and the operator's own
//!   `passkey-list` and `passkey-cancel <fingerprint>` (docs/passkey-add.md).

use std::process::ExitCode;

use gshank_receive::helper;
use gshank_receive::hookcmd::HookName;
use gshank_receive::privileged::{Accounts, System};
use gshank_receive::settings::{EnvSettings, Settings};

/// The app's account, as the snapshot's owner.
fn owner(e: &EnvSettings) -> Result<gshank_receive::snapshot::Owner, String> {
    let a = System.by_name(&e.app_user).map_err(|e| e.0)?.ok_or_else(|| format!("app_user {} does not exist", e.app_user))?;
    Ok(gshank_receive::snapshot::Owner { uid: a.uid, gid: a.gid })
}

const SETTINGS: &str = "/services/greenshank-receive/envs.toml";
const BASE: &str = "/services/greenshank-receive";

/// Root's record of each env's previous release.
fn previous() -> gshank_receive::seal::Previous<'static> {
    gshank_receive::seal::Previous { dir: std::path::Path::new("/services/greenshank-receive/previous") }
}

/// A release root runs or points `current` at must be sealed (root's, writable by no one).
fn sealed(settings: &Settings, env: &str, folder: &str) -> Result<(), String> {
    let e = settings.env(env).map_err(|e| e.0)?;
    if !gshank_receive::helper::plain_folder(folder) {
        return Err(format!("{folder:?} is not a release folder name"));
    }
    gshank_receive::seal::check_sealed(&e.app_dir.join("releases").join(folder), gshank_receive::seal::ROOT).map_err(|e| e.0)
}
/// apply-root's record (its BASE), read by `seal` for the env's floor.
const APPLY_ROOT_RECORD: &str = "/var/lib/gshank-apply-root/record.json";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("gshank-recv-helper: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Result<(), String> {
    let settings = Settings::load(std::path::Path::new(SETTINGS)).map_err(|e| e.0)?;
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    // A module env (docs/module-envs.md) has no state, root files or release scripts: its
    // preflight, install and health are its own, and these verbs are refused. Every verb
    // names its env second.
    let run_dir = std::path::Path::new("/run/gshank-apply");
    let module = a.get(1).is_some_and(|name| settings.env.get(*name).is_some_and(|e| e.module.is_some()));
    if module && matches!(a.first(), Some(&("snapshot" | "restore" | "root-install" | "root-restore"))) {
        return Err(format!("{} is a module env: it has no state or root files", a[1]));
    }
    if !module && a.first() == Some(&"module-restore") {
        return Err("module-restore is only for module envs".into());
    }
    // A module env's program watches the machine: called by the receiver's user, a module env's stop, start
    // and switch run only inside its own deploy. The operator's runbook steps (sudo from their own
    // account) still work.
    if module && matches!(a.first(), Some(&("stop" | "start" | "switch"))) && gshank_receive::moduleenv::called_by_receiver(&System) {
        gshank_receive::moduleenv::request(&System, a[1], None, run_dir).map_err(|e| e.0)?;
    }
    // Any other env (security audit 27 Dec, F1; gate.rs): the receiver's user reaches a deploy's
    // verbs only from inside that env's deploy, and only for what root's request for it names.
    let receiver = gshank_receive::moduleenv::called_by_receiver(&System);
    let running = match a.as_slice() {
        [verb, env, ..] if !module && receiver && gshank_receive::gate::DEPLOY_VERBS.contains(verb) => {
            let e = settings.env(env).map_err(|e| e.0)?;
            let r = gshank_receive::moduleenv::running(&System, env, run_dir).map_err(|e| e.0)?;
            let (live, prev) = (gshank_receive::seal::live_name(&e.app_dir), previous().of(&e.app_dir, env));
            let taken = gshank_receive::gate::taken_of(run_dir, env, 0);
            gshank_receive::gate::deploy_verb_allowed(verb, a.get(2).copied(), &r, live.as_deref(), prev.as_deref(), taken).map_err(|e| e.0)?;
            Some(r)
        }
        // Root files only for the deploy running, from inside it (audit F1, challenger M2).
        ["root-install" | "root-restore", env, seq] if !module && receiver => {
            let r = gshank_receive::moduleenv::running(&System, env, run_dir).map_err(|e| e.0)?;
            if seq.parse::<u64>().ok() != Some(r.seq) {
                return Err(format!("the deploy running for {env} is seq {}, not {seq}", r.seq));
            }
            Some(r)
        }
        _ => None,
    };
    let applied_dir = std::path::Path::new(BASE).join("applied");
    let applied = gshank_receive::gate::Applied { dir: &applied_dir };
    let alert_dir = settings.alert_dir.clone().unwrap_or_else(|| "/var/lib/node_exporter/textfile-root".into());
    let keys = gshank_receive::addedkeys::Paths { settings: std::path::Path::new(SETTINGS), alert_dir: &alert_dir, run_dir, owner: 0 };
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    match a.as_slice() {
        ["add-key"] => {
            use std::io::Read;
            let mut text = String::new();
            std::io::stdin().take(gshank_receive::addedkeys::MAX_REQUEST + 1).read_to_string(&mut text).map_err(|e| e.to_string())?;
            if text.len() as u64 > gshank_receive::addedkeys::MAX_REQUEST {
                return Err("add-key: the request is too long".into());
            }
            let req: gshank_receive::addedkeys::Request = serde_json::from_str(&text).map_err(|e| format!("add-key: {e}"))?;
            println!("{}", gshank_receive::addedkeys::add(&settings, &keys, &req, now).map_err(|e| e.0)?);
            Ok(())
        }
        // The operator's, at the machine: never through the receiver, which could otherwise
        // cancel a key the operator uses.
        ["passkey-cancel" | "passkey-list", ..] if gshank_receive::moduleenv::called_by_receiver(&System) => Err("passkey-cancel and passkey-list are for the operator at the machine, not the receiver".into()),
        ["passkey-cancel", fingerprint] => {
            println!("{}", gshank_receive::addedkeys::cancel(&keys, fingerprint, now).map_err(|e| e.0)?);
            Ok(())
        }
        ["passkey-list"] => {
            if let Some(e) = &settings.added_error {
                println!("the added keys can't be read, so none count: {e}");
            }
            print!("{}", gshank_receive::addedkeys::list(&keys, now).map_err(|e| e.0)?);
            Ok(())
        }
        ["check", env] | ["check", env, _] if module => {
            let e = settings.env(env).map_err(|e| e.0)?;
            gshank_receive::moduleenv::check(&System, &settings, e, gshank_receive::moduleenv::module_of(e).map_err(|e| e.0)?).map_err(|e| e.0)?;
            println!("ok state_bytes=0");
            Ok(())
        }
        [verb @ ("preflight" | "install" | "health"), env, folder] if module => {
            // Not stopped half way by a signal from its caller (sudo passes them on).
            helper::ignore_signals();
            // Under the env's lock, as root files are: an install never runs while a
            // preflight is still checking or replacing the copy.
            let _lock = if *verb == "health" { None } else { Some(helper::env_lock(env, run_dir).map_err(|e| e.0)?) };
            let out = match *verb {
                "preflight" => gshank_receive::moduleenv::preflight(&System, &settings, env, folder, run_dir),
                "install" => gshank_receive::moduleenv::install(&System, &settings, env, folder, run_dir),
                _ => gshank_receive::moduleenv::health(&settings, env, folder),
            };
            print!("{}", out.map_err(|e| e.0)?);
            Ok(())
        }
        // A module env's gshank-apply@ unit runs this as root after every deploy
        // (ExecStopPost=+), however it ended: the env's program is never left stopped, even
        // when its deploy was killed between stop and start. Anyone may ask; it only ever
        // starts the env's own unit.
        ["after-apply", env] => {
            if module {
                let e = settings.env(env).map_err(|e| e.0)?;
                gshank_receive::moduleenv::after_apply(gshank_receive::moduleenv::module_of(e).map_err(|e| e.0)?).map_err(|e| e.0)?;
            }
            Ok(())
        }
        ["module-restore", env, seq] => {
            helper::ignore_signals();
            let seq: u64 = seq.parse().map_err(|_| "seq must be a number".to_string())?;
            let _lock = helper::env_lock(env, run_dir).map_err(|e| e.0)?;
            gshank_receive::moduleenv::restore(&System, &settings, env, seq, run_dir).map_err(|e| e.0)
        }
        // Sealed releases (docs/sealed-releases.md): root checks and unpacks the receiver's
        // copy of the deploy, seals it and prints the folder's name.
        ["seal", env] if !module => {
            helper::ignore_signals();
            let _lock = helper::env_lock(env, run_dir).map_err(|e| e.0)?;
            let base = std::path::Path::new(BASE);
            let (inputs, record) = (base.join("sealing").join(env), base.join("sealed").join(format!("{env}.json")));
            let at = gshank_receive::seal::Places { inputs: &inputs, record: &record, apply_root_record: std::path::Path::new(APPLY_ROOT_RECORD), freeze_root: &base.join("freeze") };
            println!("sealed {}", gshank_receive::seal::seal_release(&settings, env, &at, gshank_receive::seal::ROOT, now).map_err(|e| e.0)?);
            Ok(())
        }
        ["unseal", env, folder] if !module => {
            helper::ignore_signals();
            let _lock = helper::env_lock(env, run_dir).map_err(|e| e.0)?;
            gshank_receive::seal::unseal(&settings, env, folder, &previous(), run_dir, gshank_receive::seal::ROOT).map_err(|e| e.0)
        }
        ["prune", env] if !module => {
            helper::ignore_signals();
            let _lock = helper::env_lock(env, run_dir).map_err(|e| e.0)?;
            for name in gshank_receive::seal::prune(&settings, env, &previous(), run_dir, gshank_receive::seal::ROOT).map_err(|e| e.0)? {
                println!("pruned {name}");
            }
            Ok(())
        }
        // The operator's, at each receiver upgrade: never the receiver's.
        ["seed-applied", _] if receiver => Err("seed-applied is for the upgrade script, not the receiver".into()),
        ["seed-applied", env] if module => Err(format!("{env} is a module env: it has no applied record")),
        ["seed-applied", env] => {
            helper::ignore_signals();
            let _lock = helper::env_lock(env, run_dir).map_err(|e| e.0)?;
            if !settings.env(env).map_err(|e| e.0)?.gated {
                println!("seed-applied {env}: ungated, nothing to seed");
                return Ok(());
            }
            // Inside the upgrade's hold: a deploy sealed but not yet applied would be refused.
            let recv = System.by_name("gshank-recv").map_err(|e| e.0)?.ok_or("no gshank-recv account")?;
            if let Some(pid) = gshank_receive::seal::process_of(recv.uid) {
                return Err(format!("stop gshank-recv first: pid {pid} is still running"));
            }
            let highest = gshank_receive::seal::Sealed::load(&std::path::Path::new(BASE).join("sealed").join(format!("{env}.json"))).map_err(|e| e.0)?.highest;
            match applied.seed(env, highest).map_err(|e| e.0)? {
                Some(n) => println!("seed-applied {env}: seq {n}, the highest sealed"),
                None => println!("seed-applied {env}: kept, seq {}", applied.last(env).map_err(|e| e.0)?),
            }
            Ok(())
        }
        // The operator's, once per env when a machine moves to sealed releases: never the receiver's.
        ["seal-existing", _] if gshank_receive::moduleenv::called_by_receiver(&System) => Err("seal-existing is for the move script, not the receiver".into()),
        ["seal-existing", env] if !module => {
            helper::ignore_signals();
            let _lock = helper::env_lock(env, run_dir).map_err(|e| e.0)?;
            // Its own folders change hands: no receiver process may still hold one open.
            let recv = System.by_name("gshank-recv").map_err(|e| e.0)?.ok_or("no gshank-recv account")?;
            if let Some(pid) = gshank_receive::seal::process_of(recv.uid) {
                return Err(format!("stop gshank-recv first: pid {pid} is still running"));
            }
            for name in gshank_receive::seal::seal_existing(&settings, env, &previous(), run_dir, &std::path::Path::new(BASE).join("sealed").join(format!("{env}.json")), now, gshank_receive::seal::ROOT).map_err(|e| e.0)? {
                println!("sealed {name}");
            }
            Ok(())
        }
        ["switch", env, folder] if module => {
            let e = settings.env(env).map_err(|e| e.0)?;
            gshank_receive::unpack::switch_current(&e.app_dir, folder).map_err(|e| e.0)
        }
        ["switch", env, folder] => {
            let e = settings.env(env).map_err(|e| e.0)?;
            let _lock = helper::env_lock(env, run_dir).map_err(|e| e.0)?;
            sealed(&settings, env, folder)?;
            previous().record_switch(&e.app_dir, env, folder).map_err(|e| e.0)?;
            gshank_receive::unpack::switch_current(&e.app_dir, folder).map_err(|e| e.0)
        }
        // The detached deploy's verbs (docs/receiver-wiring.md v3).
        ["check", env] | ["check", env, _] => {
            // With the release folder, units whose files it changes are checked after
            // root-install instead.
            let skip = match a.as_slice() {
                ["check", _, folder] => {
                    // Root reads the release's declarations, so only from a sealed one.
                    sealed(&settings, env, folder)?;
                    helper::changed_units(settings.env(env).map_err(|e| e.0)?, folder)
                }
                _ => vec![],
            };
            helper::check_skipping(&System, &settings, env, &helper::all_services().map_err(|e| e.0)?, &skip).map_err(|e| e.0)?;
            // The state's size, which the receiver's own user can't see.
            let e = settings.env(env).map_err(|e| e.0)?;
            let bytes: u64 = e.state.iter().flat_map(|p| gshank_receive::snapshot::SIDECARS.iter().map(move |s| format!("{}{s}", p.display()))).filter_map(|f| std::fs::symlink_metadata(f).ok()).filter(|m| m.is_file()).map(|m| m.len()).sum();
            println!("ok state_bytes={bytes}");
            Ok(())
        }
        [verb @ ("preflight" | "install" | "health"), env, folder] => {
            // Under the env's lock, as for a module env: the release can't be unsealed between
            // the check and the hook (health runs while the deploy holds nothing).
            let _lock = if *verb == "health" { None } else { Some(helper::env_lock(env, run_dir).map_err(|e| e.0)?) };
            sealed(&settings, env, folder)?;
            let hook = match *verb {
                "preflight" => HookName::Preflight,
                "install" => HookName::Install,
                _ => HookName::Health,
            };
            print!("{}", helper::hook(&System, &settings, env, hook, folder).map_err(|e| e.0)?);
            Ok(())
        }
        // Taken with the env's lock, so units never start or stop while root files change.
        ["stop", env] => {
            let _lock = helper::env_lock(env, std::path::Path::new("/run/gshank-apply")).map_err(|e| e.0)?;
            helper::stop(settings.env(env).map_err(|e| e.0)?).map_err(|e| e.0)
        }
        ["start", env] => {
            let _lock = helper::env_lock(env, std::path::Path::new("/run/gshank-apply")).map_err(|e| e.0)?;
            helper::start(&System, &settings, env).map_err(|e| e.0)
        }
        ["timers", env] => helper::timers(settings.env(env).map_err(|e| e.0)?).map_err(|e| e.0),
        ["snapshot", env, taken] => {
            let e = settings.env(env).map_err(|e| e.0)?;
            let taken: i64 = taken.parse().map_err(|_| "taken must be a number".to_string())?;
            // The env's snapshot folder, root's alone, made on first use.
            let dir = e.snapshot_dir(env);
            if !dir.exists() {
                use std::os::unix::fs::DirBuilderExt;
                std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&dir).map_err(|err| format!("{}: {err}", dir.display()))?;
            }
            let r = gshank_receive::snapshot::snapshot(&dir, &e.state, owner(e)?, taken).map_err(|e| e.0)?;
            // For this deploy's restore, the only one it may ask for.
            if let Some(run) = &running {
                gshank_receive::gate::note_taken(run_dir, env, run.seq, r.taken).map_err(|e| e.0)?;
            }
            println!("{}", r.taken);
            Ok(())
        }
        ["restore", env, taken] => {
            let e = settings.env(env).map_err(|e| e.0)?;
            let taken: i64 = taken.parse().map_err(|_| "taken must be a number".to_string())?;
            gshank_receive::snapshot::restore(&e.snapshot_dir(env), &e.state, owner(e)?, taken).map_err(|e| e.0)
        }
        ["apply", env, folder, seq] => {
            let seq: u64 = seq.parse().map_err(|_| "seq must be a number".to_string())?;
            // The same lock gshank-apply-root takes around its own request and start, and
            // the machine's, so two envs' checks for a running deploy can't both pass.
            let _lock = helper::env_lock(env, std::path::Path::new("/run/gshank-apply")).map_err(|e| e.0)?;
            let _machine = helper::machine_lock(std::path::Path::new("/run/gshank-apply")).map_err(|e| e.0)?;
            if !module {
                sealed(&settings, env, folder)?;
                // The receiver's user starts only the release root sealed last, once (audit F1).
                // Gated envs only: an ungated seal checks no seq order, so a forged huge seq
                // there would lock out every later deploy.
                if receiver && settings.env(env).map_err(|e| e.0)?.gated {
                    let highest = gshank_receive::seal::Sealed::load(&std::path::Path::new(BASE).join("sealed").join(format!("{env}.json"))).map_err(|e| e.0)?.highest;
                    let floor = gshank_receive::applyroot::Record::load(std::path::Path::new(APPLY_ROOT_RECORD)).map_err(|e| e.0)?.floor.get(*env).copied();
                    let e = settings.env(env).map_err(|e| e.0)?;
                    let kept = [gshank_receive::seal::live_name(&e.app_dir), previous().of(&e.app_dir, env)].iter().flatten().filter_map(|n| gshank_receive::seal::seq_of(n)).max().unwrap_or(0);
                    gshank_receive::gate::apply_allowed(folder, seq, highest, applied.last(env).map_err(|e| e.0)?, floor, kept).map_err(|e| e.0)?;
                    // A release whose root files differ waits for gshank-apply-root (challenger S1).
                    let changed = gshank_receive::serve::root_changes(e, &e.app_dir.join("releases").join(folder), "").map_err(|e| e.0)?;
                    if !changed.is_empty() {
                        return Err(format!("{folder} changes {} root file(s); it waits for gshank-apply-root", changed.len()));
                    }
                }
                // Noted first: a refusal below still uses the seq up (the server sends a new one).
                applied.note(env, seq).map_err(|e| e.0)?;
            }
            helper::apply(&settings, env, folder, seq, std::path::Path::new("/run/gshank-apply")).map_err(|e| e.0)
        }
        // apply-root's verbs (docs/apply-root.md §7): only from inside the env's own deploy,
        // only for the seq root confirmed, each once.
        [verb @ ("root-install" | "root-restore"), env, seq] => {
            // Not stopped half way by a signal from its caller (sudo passes them on).
            helper::ignore_signals();
            let seq: u64 = seq.parse().map_err(|_| "seq must be a number".to_string())?;
            let _lock = helper::env_lock(env, std::path::Path::new("/run/gshank-apply")).map_err(|e| e.0)?;
            let dir = helper::root_gate(env, seq, std::path::Path::new("/run/gshank-apply")).map_err(|e| e.0)?;
            let m = helper::RootMachine { acc: &System };
            if *verb == "root-install" {
                gshank_receive::rootinstall::install(&m, settings.env(env).map_err(|e| e.0)?, &dir, seq).map_err(|e| e.0)
            } else {
                let r = gshank_receive::rootinstall::restore(&m, settings.env(env).map_err(|e| e.0)?, &dir, seq).map_err(|e| e.0);
                // Paths a put-back left because the app changed them since: said where the
                // apply's log shows it.
                if let Ok(t) = std::fs::read_to_string(dir.join(gshank_receive::roottmp::TMPFILES_LEFT)) {
                    eprintln!("root-restore: {} path(s) left as they are: {}", t.lines().count(), gshank_core::rootfile::escape_line(t.replace('\n', "; ").as_bytes()));
                }
                r
            }
        }
        _ => Err("usage: switch <env> <folder> | seal|prune|seal-existing|seed-applied <env> | unseal <env> <folder> | check <env> | preflight|install|health <env> <folder> | stop|start|timers <env> | snapshot|restore <env> <taken> | apply <env> <folder> <seq> | root-install|root-restore|module-restore <env> <seq> | after-apply <env>".into()),
    }
}
