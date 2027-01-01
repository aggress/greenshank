//! The root helper's verbs for a module env (docs/module-envs.md, "A deploy, step by step").
//! A module env's only unit is its program's (`unit` in its module table). Its preflight, install and health verbs
//! replace the hook-running ones, so no release script ever runs for it.
//!
//! Two module deploys never overlap: Accept lets one deploy at a time run on a machine, and
//! `apply-run` holds the machine-wide lock throughout, so each check sees the modules that
//! will really be live.

use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::Refused;
use crate::helper;
use crate::modulecheck;
use crate::privileged::{self, Accounts};
use crate::settings::{EnvSettings, ModuleSettings, Settings};

/// The env's module table, or a refusal if it isn't a module env.
pub fn module_of(e: &EnvSettings) -> Result<&ModuleSettings, Refused> {
    e.module.as_ref().ok_or_else(|| Refused("not a module env".into()))
}

/// Whether the receiver's own user called the helper (through sudo, which sets `SUDO_UID`
/// itself). Root at a terminal, or the operator through sudo, is not: the runbook's steps work.
/// An unknown or unreadable caller counts as the receiver.
pub fn called_by_receiver(acc: &dyn Accounts) -> bool {
    let Ok(uid) = std::env::var("SUDO_UID") else { return false };
    match (uid.parse::<u32>(), acc.by_name("gshank-recv")) {
        (Ok(u), Ok(Some(a))) => u == a.uid,
        _ => true,
    }
}

/// Whether `/proc/self/cgroup` text puts this process exactly in `unit_cgroup`, the system
/// manager's `ControlGroup` of `gshank-apply@<env>.service`, where only systemd can put it.
/// The whole path must match: a user's own unit of the same name lives under `user.slice`.
pub fn in_unit_cgroup(cgroup_text: &str, unit_cgroup: &str) -> bool {
    unit_cgroup.starts_with("/system.slice/") && cgroup_text.lines().any(|l| l.strip_prefix("0::").is_some_and(|p| p.trim_end() == unit_cgroup))
}

/// The seq of the deploy root's request names (`<run_dir>/<env>.json`, written by the helper's
/// own `apply`), checked against `folder` when given. Only while the env's apply unit runs,
/// and, when the receiver's user calls, only from inside that unit: starting a deploy that
/// then waits is no way to reach the program's verbs.
pub fn request(acc: &dyn Accounts, env: &str, folder: Option<&str>, run_dir: &Path) -> Result<u64, Refused> {
    let r = running(acc, env, run_dir)?;
    if folder.is_some_and(|f| r.folder != f) {
        return Err(Refused(format!("root's request for {env} is not for this release")));
    }
    Ok(r.seq)
}

/// Root's request for the env's deploy now running (`<run_dir>/<env>.json`): only while the
/// env's apply unit runs and, when the receiver's user calls, only from inside that unit.
pub fn running(acc: &dyn Accounts, env: &str, run_dir: &Path) -> Result<crate::gate::Running, Refused> {
    if !helper::plain_folder(env) {
        return Err(Refused(format!("{env:?} is not a plain env name")));
    }
    let unit = helper::apply_unit(env);
    if helper::run(&["/usr/bin/systemctl", "is-active", "--quiet", "--", &unit], Duration::from_secs(10)).is_err() {
        return Err(Refused(format!("{unit} isn't running; a deploy's verbs run only inside it")));
    }
    if called_by_receiver(acc)
        && !in_unit_cgroup(
            &std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default(),
            helper::run(&["/usr/bin/systemctl", "show", "-p", "ControlGroup", "--value", "--", &unit], Duration::from_secs(10))?.trim(),
        )
    {
        return Err(Refused(format!("called from outside {unit}; a deploy's verbs run only inside it")));
    }
    let req = run_dir.join(format!("{env}.json"));
    let md = std::fs::symlink_metadata(&req).map_err(|e| Refused(format!("{}: {e}", req.display())))?;
    if !md.is_file() || md.uid() != 0 {
        return Err(Refused(format!("{} is not a plain file written by root", req.display())));
    }
    let v: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&req).map_err(|e| Refused(format!("{}: {e}", req.display())))?).map_err(|e| Refused(format!("{}: {e}", req.display())))?;
    let seq = v["seq"].as_u64().ok_or_else(|| Refused(format!("{} has no seq", req.display())))?;
    let folder = v["folder"].as_str().ok_or_else(|| Refused(format!("{} has no folder", req.display())))?;
    if v["env"].as_str() != Some(env) {
        return Err(Refused(format!("root's request for {env} is not for this env")));
    }
    Ok(crate::gate::Running { seq, folder: folder.to_string() })
}

/// Root's folder for one module deploy's check: `<run_dir>/module-<env>-<seq>`.
pub fn work_dir(run_dir: &Path, env: &str, seq: u64) -> PathBuf {
    run_dir.join(format!("module-{env}-{seq}"))
}

/// Whether `name` is the work folder of `env` for some seq: `module-<env>-<digits>` exactly,
/// so another env whose name starts the same (`<env>-x`) never matches.
pub fn is_work_dir_of(name: &str, env: &str) -> bool {
    name.strip_prefix("module-").and_then(|r| r.strip_prefix(env)).and_then(|r| r.strip_prefix('-')).is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
}

/// Why the unit's `ExecStart` (from `systemctl show`) isn't exactly `<program> -c <config> run`,
/// if it isn't: one command, with those arguments and nothing else.
pub fn exec_start_refusal(show: &str, m: &ModuleSettings) -> Option<String> {
    let want = format!("{} -c {} run", m.program.display(), m.config.display());
    let unit = &m.unit;
    let lines: Vec<&str> = show.lines().filter_map(|l| l.strip_prefix("ExecStart=")).collect();
    let [line] = lines.as_slice() else {
        return Some(format!("{unit} has {} ExecStart lines, not one", lines.len()));
    };
    let argvs: Vec<&str> = line.split("argv[]=").skip(1).map(|r| r.split(" ; ").next().unwrap_or("")).collect();
    match argvs.as_slice() {
        [one] if *one == want => None,
        [one] => Some(format!("{unit} runs {:?}, not {want:?}", modulecheck::clean(one))),
        _ => Some(format!("{unit} runs {} commands, not one", argvs.len())),
    }
}

/// The files of `EnvironmentFiles=` in `systemctl show` output (the `(ignore_errors=…)` part
/// left off).
pub fn environment_files(show: &str) -> Vec<PathBuf> {
    show.lines()
        .filter_map(|l| l.strip_prefix("EnvironmentFiles="))
        .flat_map(|v| v.split(") ").map(|s| s.trim().trim_end_matches(')')))
        .filter_map(|s| s.split(" (ignore_errors=").next())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .collect()
}

/// The account check for a module env: the receiver's unit checks on the env's `unit` alone,
/// its `ExecStart` exactly `<program> -c <config> run`, the module folder and config
/// root-controlled all the way down, and the binary too unless the program deploys through
/// Greenshank (`program_env`): then its env's folder is root-controlled and `current` is root's
/// own link to one release. Returns the binary the check runs.
pub fn check(acc: &dyn Accounts, settings: &Settings, e: &EnvSettings, m: &ModuleSettings) -> Result<modulecheck::LiveProgram, Refused> {
    // The program's own env, when it deploys through Greenshank, names where its unit may load
    // credentials from: one list, not a copy in every module env.
    let credentials = match &m.program_env {
        Some(ce) => &settings.env(ce)?.credentials,
        None => &e.credentials,
    };
    privileged::check_units(acc, std::slice::from_ref(&m.unit), &e.groups, credentials, &|u: &str| helper::show(u))?;
    if let Some(why) = exec_start_refusal(&helper::show(&m.unit)?, m) {
        return Err(Refused(why));
    }
    for p in [&m.modules_dir, &m.config] {
        if !acc.root_controlled(&p.display().to_string())? {
            return Err(Refused(format!("{} isn't root-controlled all the way down", p.display())));
        }
    }
    match &m.program_env {
        None => {
            if !acc.root_controlled(&m.program.display().to_string())? {
                return Err(Refused(format!("{} isn't root-controlled all the way down", m.program.display())));
            }
            Ok(modulecheck::LiveProgram { bin: m.program.clone(), bind: None })
        }
        Some(ce) => {
            let c = settings.env(ce)?;
            let bin = c.app_dir.join("current/bin");
            let name = program_name(&m.program, &bin).ok_or_else(|| Refused(format!("with program_env, program must be {}/<name>", bin.display())))?;
            if !acc.root_controlled(&c.app_dir.display().to_string())? {
                return Err(Refused(format!("{} isn't root-controlled all the way down", c.app_dir.display())));
            }
            live_release(&c.app_dir, name)
        }
    }
}

/// The plain file name of `program` when it is exactly `<bin>/<name>`.
fn program_name<'a>(program: &'a Path, bin: &Path) -> Option<&'a str> {
    if program.parent() != Some(bin) {
        return None;
    }
    program.file_name()?.to_str().filter(|n| !n.is_empty() && *n != "." && *n != ".." && n.bytes().all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c)))
}

/// The program's live release under `app_dir`: `current` must be a link owned by root to
/// `releases/<one plain name>`, and `releases` a real folder. The check sees all of
/// `releases`, never `releases/<name>` alone: the receiver owns `releases` and could swap a
/// release for a link after these checks, and systemd follows links in a bind's source as
/// root. `releases` itself sits in root's `app_dir`, so it can't be swapped, and links inside
/// it resolve within the sandbox. The checks on the release, `bin` and `bin/<name>` are sanity
/// checks only: the receiver can change those at any time. `name` is the program's file name.
pub fn live_release(app_dir: &Path, name: &str) -> Result<modulecheck::LiveProgram, Refused> {
    live_release_owned(app_dir, name, 0)
}

fn live_release_owned(app_dir: &Path, name: &str, root: u32) -> Result<modulecheck::LiveProgram, Refused> {
    let cur = app_dir.join("current");
    let md = std::fs::symlink_metadata(&cur).map_err(|e| Refused(format!("{}: {e}", cur.display())))?;
    if !md.file_type().is_symlink() || md.uid() != root {
        return Err(Refused(format!("{} must be root's own link to a release", cur.display())));
    }
    let to = std::fs::read_link(&cur).map_err(|e| Refused(format!("{}: {e}", cur.display())))?;
    let to = to.to_str().unwrap_or("");
    let id = to.strip_prefix("releases/").unwrap_or("");
    if id.is_empty() || id == "." || id == ".." || !id.bytes().all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c)) {
        return Err(Refused(format!("{} points to {:?}, not releases/<name>", cur.display(), modulecheck::clean(to))));
    }
    let releases = app_dir.join("releases");
    let rel = releases.join(id);
    let bin = rel.join("bin").join(name);
    for (p, dir) in [(releases.clone(), true), (rel.clone(), true), (rel.join("bin"), true), (bin.clone(), false)] {
        let md = std::fs::symlink_metadata(&p).map_err(|e| Refused(format!("{}: {e}", p.display())))?;
        if if dir { !md.file_type().is_dir() } else { !md.file_type().is_file() } {
            return Err(Refused(format!("{} must be a real {}", p.display(), if dir { "folder" } else { "file" })));
        }
    }
    Ok(modulecheck::LiveProgram { bin, bind: Some(releases) })
}

/// Read a root-controlled text file (at most `cap` bytes), never through a link at its name.
fn read_text(p: &Path, cap: u64) -> Result<String, Refused> {
    use std::os::unix::fs::OpenOptionsExt;
    let f = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(p).map_err(|e| Refused(format!("{}: {e}", p.display())))?;
    if !f.metadata().map_err(|e| Refused(format!("{}: {e}", p.display())))?.is_file() {
        return Err(Refused(format!("{} is not a plain file", p.display())));
    }
    let mut b = vec![];
    f.take(cap + 1).read_to_end(&mut b).map_err(|e| Refused(format!("{}: {e}", p.display())))?;
    if b.len() as u64 > cap {
        return Err(Refused(format!("{} is too big", p.display())));
    }
    String::from_utf8(b).map_err(|_| Refused(format!("{} is not UTF-8 text", p.display())))
}

/// Make `p` a new folder of root's, mode 0755 whatever the umask.
fn make_dir(p: &Path) -> Result<(), Refused> {
    std::fs::DirBuilder::new().mode(0o755).create(p).map_err(|e| Refused(format!("{}: {e}", p.display())))?;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).map_err(|e| Refused(format!("{}: {e}", p.display())))
}

/// One doctor run in its own sandbox (status, stdout, stderr), bound to the env's deploy.
fn doctor(env: &str, m: &ModuleSettings, live: &modulecheck::LiveProgram, folder: &Path, only: bool) -> Result<(i32, Vec<u8>, Vec<u8>), Refused> {
    let mut argv = modulecheck::check_argv_with(env, m, live, folder, only)?;
    let apply = helper::apply_unit(env);
    let at = argv.iter().position(|a| a == "--").unwrap_or(argv.len());
    argv.insert(at, format!("--property=BindsTo={apply}"));
    argv.insert(at, format!("--property=After={apply}"));
    let unit = format!("gshank-modcheck-{env}.service");
    let _ = helper::run(&["/usr/bin/systemctl", "stop", "--", &unit], Duration::from_secs(30));
    let _ = helper::run(&["/usr/bin/systemctl", "reset-failed", "--", &unit], Duration::from_secs(10));
    let mut c = std::process::Command::new("/usr/bin/timeout");
    c.args(["--kill-after=10", "150"]).args(&argv).env_clear().env("PATH", "/usr/bin:/bin").env("LC_ALL", "C");
    let (st, out, err) = crate::run_capped(&mut c, modulecheck::MAX_BYTES + 1).map_err(|e| Refused(format!("cannot run systemd-run: {e}")))?;
    Ok((st.code().unwrap_or(-1), out.into_bytes(), err.into_bytes()))
}

/// `preflight <env> <folder>` for a module env (step 2): the account check; the program's
/// config's `modules_dir` is the setting; no `env_only` setting, which doctor can't see, is in
/// the unit's environment (names only); then the module copied once into root's work folder, the live folder staged with it,
/// and doctor run on the staged folder (`--only-module`, must pass) and on the live one (the
/// other modules' FAILs the new one adds refuse). Nothing live changes.
pub fn preflight(acc: &dyn Accounts, settings: &Settings, env: &str, folder: &str, run_dir: &Path) -> Result<String, Refused> {
    let e = settings.env(env)?;
    let m = module_of(e)?;
    let seq = request(acc, env, Some(folder), run_dir)?;
    let live = check(acc, settings, e, m)?;
    match modulecheck::configured_modules_dir(&read_text(&m.config, modulecheck::MAX_BYTES)?)? {
        Some(d) if d == m.modules_dir => {}
        Some(d) => return Err(Refused(format!("{} sets modules_dir = {:?}, not {}", m.config.display(), modulecheck::clean(&d.display().to_string()), m.modules_dir.display()))),
        None => return Err(Refused(format!("{} doesn't set modules_dir, so the program loads no modules", m.config.display()))),
    }
    let show = helper::show(&m.unit)?;
    for f in environment_files(&show) {
        if std::fs::symlink_metadata(&f).is_err() {
            continue;
        }
        let set = modulecheck::env_only_keys_set(&read_text(&f, modulecheck::MAX_BYTES)?, &m.env_only);
        if !set.is_empty() {
            return Err(Refused(modulecheck::env_only_refusal(&set, &f.display().to_string(), &m.config)));
        }
    }
    for (set, prop) in [(modulecheck::unit_env_keys_set(&show, &m.env_only), "Environment="), (modulecheck::unit_pass_keys_set(&show, &m.env_only), "PassEnvironment=")] {
        if !set.is_empty() {
            return Err(Refused(modulecheck::env_only_refusal(&set, &format!("{}'s {prop}", m.unit), &m.config)));
        }
    }
    let dir = helper::release_dir(e, folder)?;
    // Earlier deploys' work folders for this env (a deploy that stopped before its install).
    if let Ok(list) = std::fs::read_dir(run_dir) {
        for d in list.flatten() {
            if is_work_dir_of(&d.file_name().to_string_lossy(), env) && d.file_type().is_ok_and(|t| t.is_dir()) {
                let _ = std::fs::remove_dir_all(d.path());
            }
        }
    }
    let work = work_dir(run_dir, env, seq);
    make_dir(&work)?;
    let checked = (|| {
        let bytes = modulecheck::copy_once(&dir, m, &work.join("module.pending"))?;
        let staged = work.join("staged");
        make_dir(&staged)?;
        modulecheck::stage(&m.modules_dir, m, &bytes, &staged)?;
        let (st, out, err) = doctor(env, m, &live, &staged, true)?;
        modulecheck::judge(st, &out, &err)?;
        let (_, new) = modulecheck::parse_report(&out)?;
        let (_, out, _) = doctor(env, m, &live, &m.modules_dir, false)?;
        let (_, live) = modulecheck::parse_report(&out).map_err(|e| Refused(format!("the live modules' check: {}", e.0)))?;
        let added = modulecheck::new_fails(&live, &new);
        if !added.is_empty() {
            let shown: Vec<String> = added.iter().take(20).cloned().collect();
            return Err(Refused(format!("the new module makes {} other check{} fail: {}", added.len(), if added.len() == 1 { "" } else { "s" }, shown.join("; "))));
        }
        // Only now may install use it: a copy doctor didn't pass is never `module.checked`.
        std::fs::rename(work.join("module.pending"), work.join(CHECKED)).map_err(|e| Refused(format!("{}: {e}", work.display())))?;
        Ok(format!("module {} checked by doctor\n", m.service))
    })();
    if checked.is_err() {
        let _ = std::fs::remove_dir_all(&work);
    }
    checked
}

/// The copy in the work folder that passed both doctor runs; install reads only this.
pub const CHECKED: &str = "module.checked";

/// `install <env> <folder>` for a module env (step 3): the copy preflight checked goes live,
/// and the work folder is removed, whether or not the install worked.
pub fn install(acc: &dyn Accounts, settings: &Settings, env: &str, folder: &str, run_dir: &Path) -> Result<String, Refused> {
    let e = settings.env(env)?;
    let m = module_of(e)?;
    let seq = request(acc, env, Some(folder), run_dir)?;
    let work = work_dir(run_dir, env, seq);
    let r = crate::rootinstall::module_install(&helper::RootMachine { acc }, m, &work.join(CHECKED), &e.snapshot_dir(env), seq);
    let _ = std::fs::remove_dir_all(&work);
    r.map(|()| format!("installed {}\n", m.path().display()))
}

/// `module-restore <env> <seq>` (step 5): put back what this deploy's install replaced.
pub fn restore(acc: &dyn Accounts, settings: &Settings, env: &str, seq: u64, run_dir: &Path) -> Result<(), Refused> {
    let e = settings.env(env)?;
    let m = module_of(e)?;
    if request(acc, env, None, run_dir)? != seq {
        return Err(Refused(format!("root's request for {env} is not seq {seq}")));
    }
    crate::rootinstall::module_restore(&helper::RootMachine { acc }, m, &e.snapshot_dir(env), seq)
}

/// After a module env's deploy (`after-apply <env>`): start the env's unit if it isn't
/// running. A plain start does nothing to a running program, so it never restarts one a deploy
/// just started. No checks first: boot would start it the same way, and a monitoring program
/// must not be left stopped.
pub fn after_apply(m: &ModuleSettings) -> Result<(), Refused> {
    after_apply_with(m, &|u: &str| helper::show(u), &|u: &str| helper::run(&["/usr/bin/systemctl", "start", "--no-block", "--", u], Duration::from_secs(30)).map(|_| ()))
}

/// [`after_apply`], with `systemctl show` and the start given.
/// The unit must still run `<program> -c <config> run`: anyone may ask for this, and root
/// starts what the unit names.
pub fn after_apply_with(m: &ModuleSettings, show: &dyn Fn(&str) -> Result<String, Refused>, start: &dyn Fn(&str) -> Result<(), Refused>) -> Result<(), Refused> {
    if let Some(why) = exec_start_refusal(&show(&m.unit)?, m) {
        return Err(Refused(why));
    }
    start(&m.unit)
}

/// The port of a module env's `health` setting, `http://127.0.0.1:<port>/healthz`.
pub fn health_port(url: &str) -> Result<u16, Refused> {
    url.strip_prefix("http://127.0.0.1:")
        .and_then(|r| r.strip_suffix("/healthz"))
        .filter(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|p| p.parse::<u16>().ok())
        .filter(|p| *p > 0)
        .ok_or_else(|| Refused(format!("health {url:?} is not http://127.0.0.1:<port>/healthz")))
}

/// `GET <path>` from `127.0.0.1:<port>` over HTTP/1.0: the body of a 200 answer, at most
/// [`modulecheck::MAX_BYTES`], within 10 seconds in all.
pub fn http_get(port: u16, path: &str) -> Result<String, Refused> {
    let limit = Duration::from_secs(10);
    let until = Instant::now() + limit;
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let mut s = std::net::TcpStream::connect_timeout(&addr, limit).map_err(|e| Refused(format!("{path}: {e}")))?;
    s.set_write_timeout(Some(limit)).and_then(|()| s.set_read_timeout(Some(Duration::from_secs(2)))).map_err(|e| Refused(format!("{path}: {e}")))?;
    s.write_all(format!("GET {path} HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n").as_bytes()).map_err(|e| Refused(format!("{path}: {e}")))?;
    let mut b = vec![];
    let mut buf = [0u8; 8192];
    loop {
        if Instant::now() >= until {
            return Err(Refused(format!("{path}: no full answer within 10 s")));
        }
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => b.extend_from_slice(&buf[..n]),
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut | std::io::ErrorKind::Interrupted) => continue,
            Err(e) => return Err(Refused(format!("{path}: {e}"))),
        }
        if b.len() as u64 > modulecheck::MAX_BYTES {
            return Err(Refused(format!("{path}: the answer is bigger than {} bytes", modulecheck::MAX_BYTES)));
        }
    }
    let text = String::from_utf8_lossy(&b);
    let (head, body) = text.split_once("\r\n\r\n").ok_or_else(|| Refused(format!("{path}: not an HTTP answer")))?;
    let status = head.lines().next().unwrap_or("");
    if !(status.starts_with("HTTP/1.") && status.split_whitespace().nth(1) == Some("200")) {
        return Err(Refused(format!("{path}: {}", modulecheck::clean(status))));
    }
    Ok(body.to_string())
}

/// The `metric` sample (a module env's `pass_metric`, with no labels) from the program's
/// `/metrics` text, in whole seconds.
pub fn last_pass(metrics: &str, metric: &str) -> Option<i64> {
    metrics.lines().find_map(|l| l.strip_prefix(metric)?.strip_prefix(' ')).and_then(|v| v.trim().parse::<f64>().ok()).filter(|v| v.is_finite()).map(|v| v as i64)
}

/// The program's process as systemd sees it: (`ActiveState`, `MainPID`, `NRestarts`).
fn program_facts(unit: &str) -> Result<(String, u32, String), Refused> {
    let out = helper::run(&["/usr/bin/systemctl", "show", "-p", "ActiveState,MainPID,NRestarts", "--", unit], Duration::from_secs(30))?;
    let m = helper::parse_show(&out).into_iter().next().unwrap_or_default();
    let (state, pid, restarts) = helper::settle_facts(&m);
    Ok((state, pid.parse().unwrap_or(0), restarts))
}

/// When `unit` last became active, from `systemctl show --timestamp=unix` (`@<seconds>`).
fn active_since(unit: &str) -> Result<i64, Refused> {
    let out = helper::run(&["/usr/bin/systemctl", "show", "--timestamp=unix", "-p", "ActiveEnterTimestamp", "--value", "--", unit], Duration::from_secs(30))?;
    out.trim().strip_prefix('@').and_then(|s| s.parse::<i64>().ok()).ok_or_else(|| Refused(format!("{unit}: no start time ({:?})", modulecheck::clean(out.trim()))))
}

/// The socket inodes listening on TCP `port` (any address), from `/proc/net/tcp` and `tcp6`
/// text: a local address ending `:<PORT in hex>` in state `0A` (LISTEN).
pub fn listeners(tables: &[&str], port: u16) -> Vec<u64> {
    let want = format!(":{port:04X}");
    let mut out = vec![];
    for t in tables {
        for l in t.lines().skip(1) {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() > 9
                && f[1].ends_with(&want)
                && f[3] == "0A"
                && let Ok(ino) = f[9].parse::<u64>()
            {
                out.push(ino);
            }
        }
    }
    out
}

/// Whether every socket listening on `port` belongs to process `pid`, so the answers on it
/// are the program's, not another local user's who took the port. `None` while nothing
/// listens (a program may bind its port only after its first pass).
fn port_is_programs(port: u16, pid: u32) -> Result<Option<bool>, Refused> {
    let tables: Vec<String> = ["/proc/net/tcp", "/proc/net/tcp6"].iter().filter_map(|p| std::fs::read_to_string(p).ok()).collect();
    let inodes = listeners(&tables.iter().map(String::as_str).collect::<Vec<_>>(), port);
    if inodes.is_empty() {
        return Ok(None);
    }
    if pid == 0 {
        return Ok(Some(false));
    }
    let fds = std::fs::read_dir(format!("/proc/{pid}/fd")).map_err(|e| Refused(format!("/proc/{pid}/fd: {e}")))?;
    let mine: Vec<u64> = fds
        .flatten()
        .filter_map(|f| std::fs::read_link(f.path()).ok())
        .filter_map(|l| l.to_str().and_then(|s| s.strip_prefix("socket:[")).and_then(|s| s.strip_suffix(']')).and_then(|s| s.parse().ok()))
        .collect();
    Ok(Some(inodes.iter().all(|i| mine.contains(i))))
}

/// One look at the program: the same process as `first` (active, same `MainPID` and
/// `NRestarts`), holding the health port itself, answering `ok` on `/healthz`; returns its
/// last pass time.
fn probe(m: &ModuleSettings, port: u16, first: &(String, u32, String)) -> Result<Option<i64>, Refused> {
    let unit = &m.unit;
    let now = program_facts(unit)?;
    if now.0 != "active" {
        return Err(Refused(format!("{unit} is {}", modulecheck::clean(&now.0))));
    }
    if now.1 != first.1 || now.2 != first.2 {
        return Err(Refused(format!("{unit} restarted since its start (a crash loop?)")));
    }
    match port_is_programs(port, now.1)? {
        None => return Err(Refused(format!("nothing listens on port {port} yet"))),
        Some(false) => return Err(Refused(format!("port {port} isn't held by {unit}'s own process"))),
        Some(true) => {}
    }
    if !http_get(port, "/healthz")?.starts_with("ok") {
        return Err(Refused("/healthz didn't answer ok".into()));
    }
    Ok(last_pass(&http_get(port, "/metrics")?, &m.pass_metric))
}

/// `health <env> <folder>` for a module env (step 4): within the settle time plus 150 s, the
/// program's process that `start` left running (never restarted since) holds its health port,
/// answers `ok` on it, and has finished two passes since it started, the second later than the
/// first, so it is evaluating rules over and over. Then it reports the release of `folder`'s
/// manifest, as a health script would.
pub fn health(settings: &Settings, env: &str, folder: &str) -> Result<String, Refused> {
    let e = settings.env(env)?;
    let m = module_of(e)?;
    let release = helper::read_manifest(&helper::release_dir(e, folder)?)?.release;
    let port = health_port(&m.health)?;
    let since = active_since(&m.unit)?;
    let first = program_facts(&m.unit)?;
    let until = Instant::now() + Duration::from_secs(e.settle_secs() + 150);
    let mut seen: Option<i64> = None;
    loop {
        let why = match probe(m, port, &first) {
            Ok(Some(t)) if t >= since => match seen {
                Some(s) if t > s => return Ok(format!("release={release} ({} is healthy and finishing passes)\n", m.unit)),
                _ => {
                    seen = Some(t);
                    Refused("waiting for a second pass".into())
                }
            },
            Ok(Some(_)) => Refused(format!("no pass has finished since {} started", m.unit)),
            Ok(None) => Refused(format!("/metrics has no {}", m.pass_metric)),
            Err(why) => {
                // A restart or a stolen port is final: waiting longer can't make it healthy.
                if why.0.contains("restarted") || why.0.contains("isn't held") {
                    return Err(Refused(format!("{} isn't healthy: {}", m.unit, why.0)));
                }
                why
            }
        };
        if Instant::now() >= until {
            return Err(Refused(format!("{} isn't healthy: {}", m.unit, why.0)));
        }
        std::thread::sleep(Duration::from_secs(3));
    }
}

#[cfg(test)]
mod tests {
    /// The program's live release: root's own `current` link to `releases/<name>`, real folders and
    /// a regular file all the way; anything else refused.
    #[test]
    fn the_live_program_release_is_found_and_checked() {
        use std::os::unix::fs::symlink;
        let me = unsafe { libc::getuid() };
        let d = tempfile::tempdir().unwrap();
        let app = d.path();
        std::fs::create_dir_all(app.join("releases/v1-4/bin")).unwrap();
        std::fs::write(app.join("releases/v1-4/bin/mon"), "x").unwrap();
        symlink("releases/v1-4", app.join("current")).unwrap();
        let live = live_release_owned(app, "mon", me).unwrap();
        assert_eq!(live.bin, app.join("releases/v1-4/bin/mon"));
        assert!(live_release_owned(app, "other", me).unwrap_err().0.contains("bin/other"), "the program's own name");
        assert_eq!(live.bind, Some(app.join("releases")), "the whole releases folder, which the receiver can't swap");
        assert!(live_release_owned(app, "mon", me + 1).unwrap_err().0.contains("root's own link"), "someone else's link");
        let relink = |to: &str| {
            std::fs::remove_file(app.join("current")).unwrap();
            symlink(to, app.join("current")).unwrap();
            live_release_owned(app, "mon", me)
        };
        for bad in ["/services/mon/releases/v1-4", "releases/../releases/v1-4", "releases/v1-4/", "releases/..", "releases/", "v1-4", "releases/a b"] {
            assert!(relink(bad).unwrap_err().0.contains("not releases/<name>"), "{bad}");
        }
        // A link where a folder or the binary should be.
        std::fs::create_dir_all(app.join("elsewhere/bin")).unwrap();
        std::fs::write(app.join("elsewhere/bin/mon"), "x").unwrap();
        symlink("../elsewhere", app.join("releases/v2-5")).unwrap();
        assert!(relink("releases/v2-5").unwrap_err().0.contains("real folder"));
        std::fs::create_dir_all(app.join("releases/v3-6")).unwrap();
        symlink("../../elsewhere/bin", app.join("releases/v3-6/bin")).unwrap();
        assert!(relink("releases/v3-6").unwrap_err().0.contains("real folder"));
        std::fs::create_dir_all(app.join("releases/v4-7/bin")).unwrap();
        symlink("../../../elsewhere/bin/mon", app.join("releases/v4-7/bin/mon")).unwrap();
        assert!(relink("releases/v4-7").unwrap_err().0.contains("real file"));
        // A plain folder named current, and no current at all.
        std::fs::remove_file(app.join("current")).unwrap();
        assert!(live_release_owned(app, "mon", me).is_err());
        std::fs::create_dir(app.join("current")).unwrap();
        assert!(live_release_owned(app, "mon", me).unwrap_err().0.contains("root's own link"));
    }

    use super::*;

    fn ms() -> ModuleSettings {
        ModuleSettings {
            service: "auth".into(),
            modules_dir: "/etc/mon/modules.d".into(),
            program: "/usr/local/bin/mon".into(),
            program_env: None,
            unit: "mon.service".into(),
            release_dir: "mon".into(),
            config: "/etc/mon/mon.toml".into(),
            check_net: vec![],
            health: "http://127.0.0.1:8787/healthz".into(),
            pass_metric: "mon_last_pass_timestamp_seconds".into(),
            env_only: vec![],
        }
    }

    /// after-apply starts the unit only when it still runs `<program> -c <config> run`.
    #[test]
    fn after_apply_starts_only_the_programs_own_unit() {
        let line = |argv: &str| format!("Id=mon.service\nExecStart={{ path=/x ; argv[]={argv} ; ignore_errors=no }}\n");
        let started = std::cell::RefCell::new(vec![]);
        let start = |u: &str| {
            started.borrow_mut().push(u.to_string());
            Ok(())
        };
        let good = line("/usr/local/bin/mon -c /etc/mon/mon.toml run");
        after_apply_with(&ms(), &|_| Ok(good.clone()), &start).unwrap();
        assert_eq!(*started.borrow(), ["mon.service"]);
        let bad = line("/bin/sh -c evil");
        assert!(after_apply_with(&ms(), &|_| Ok(bad.clone()), &start).unwrap_err().0.contains("runs"));
        assert!(after_apply_with(&ms(), &|_| Err(Refused("no show".into())), &start).is_err());
        assert_eq!(started.borrow().len(), 1, "never started after a refusal");
    }

    #[test]
    fn exec_start_must_be_exactly_program_run() {
        let line = |argv: &str| {
            format!(
                "Id=mon.service\nExecStart={{ path=/usr/local/bin/mon ; argv[]={argv} ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }}\n"
            )
        };
        assert_eq!(exec_start_refusal(&line("/usr/local/bin/mon -c /etc/mon/mon.toml run"), &ms()), None);
        for bad in ["/usr/local/bin/mon run", "/usr/local/bin/mon -c /etc/mon/other.toml run", "/usr/local/bin/mon -c /etc/mon/mon.toml run --modules-dir /tmp", "/bin/sh -c x"] {
            assert!(exec_start_refusal(&line(bad), &ms()).is_some(), "{bad}");
        }
        assert!(exec_start_refusal("Id=mon.service\n", &ms()).is_some(), "none");
        let two = "ExecStart={ path=/a ; argv[]=/usr/local/bin/mon -c /etc/mon/mon.toml run ; ignore_errors=no } { path=/b ; argv[]=/b ; ignore_errors=no }\n";
        assert!(exec_start_refusal(two, &ms()).unwrap().contains("2 commands"));
    }

    #[test]
    fn environment_files_are_read_from_show() {
        assert_eq!(environment_files("EnvironmentFiles=/etc/default/cron (ignore_errors=yes)\n"), [PathBuf::from("/etc/default/cron")]);
        assert_eq!(
            environment_files("EnvironmentFiles=/etc/mon/env (ignore_errors=no)\nEnvironmentFiles=/etc/mon/more (ignore_errors=yes)\n"),
            [PathBuf::from("/etc/mon/env"), PathBuf::from("/etc/mon/more")]
        );
        assert!(environment_files("Id=x\n").is_empty());
    }

    #[test]
    fn only_the_deploys_own_unit_counts() {
        let unit = "/system.slice/system-gshank\\x2dapply.slice/gshank-apply@mon1-auth-module.service";
        assert!(in_unit_cgroup(&format!("0::{unit}\n"), unit));
        for text in [
            "0::/user.slice/user-999.slice/user@999.service/app.slice/app-gshank\\x2dapply.slice/gshank-apply@mon1-auth-module.service\n",
            "0::/user.slice/user-999.slice/session-4.scope\n",
            "0::/system.slice/system-gshank\\x2dapply.slice/gshank-apply@mon1-auth-module.service/x\n",
            "0::/system.slice/system-gshank\\x2dapply.slice/gshank-apply@other.service\n",
            "1:name=systemd:/system.slice/system-gshank\\x2dapply.slice/gshank-apply@mon1-auth-module.service\n",
            "",
        ] {
            assert!(!in_unit_cgroup(text, unit), "{text}");
        }
        // A unit that isn't running has no cgroup to be in.
        assert!(!in_unit_cgroup("0::\n", ""));
        assert!(!in_unit_cgroup(&format!("0::{unit}\n"), "/user.slice/x"));
    }

    #[test]
    fn work_folders_match_their_own_env_only() {
        assert!(is_work_dir_of("module-auth-12", "auth"));
        for (name, env) in
            [("module-auth-x-12", "auth"), ("module-auth-", "auth"), ("module-auth", "auth"), ("auth-12", "auth"), ("module-auth-1-2", "auth"), ("module-autho-12", "auth")]
        {
            assert!(!is_work_dir_of(name, env), "{name}");
        }
        assert_eq!(work_dir(Path::new("/run/gshank-apply"), "auth", 7), Path::new("/run/gshank-apply/module-auth-7"));
    }

    #[test]
    fn health_port_and_last_pass() {
        assert_eq!(health_port("http://127.0.0.1:8787/healthz").unwrap(), 8787);
        for bad in ["http://127.0.0.1:0/healthz", "http://127.0.0.1:+80/healthz", "http://127.0.0.1:/healthz", "http://localhost:80/healthz", "http://127.0.0.1:80/x"] {
            assert!(health_port(bad).is_err(), "{bad}");
        }
        let p = "mon_last_pass_timestamp_seconds";
        let m = "# HELP x\nmon_last_pass_timestamp_seconds_total 5\nmon_last_pass_timestamp_seconds 1792137680\n";
        assert_eq!(last_pass(m, p), Some(1792137680));
        assert_eq!(last_pass(m, "other_last_pass"), None, "only the env's own metric");
        assert_eq!(last_pass("mon_last_pass_timestamp_seconds NaN\n", p), None);
        assert_eq!(last_pass("", p), None);
    }

    #[test]
    fn listeners_are_found_by_port_and_state() {
        let tcp = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0100007F:2253 00000000:0000 0A 00000000:00000000 00:00000000 00000000   999        0 4242 1 0000000000000000 100 0 0 10 0\n   1: 0100007F:2253 0100007F:9C40 01 00000000:00000000 00:00000000 00000000   999        0 4343 1 0000000000000000 100 0 0 10 0\n   2: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 5555 1 0000000000000000 100 0 0 10 0\n";
        let tcp6 = "  sl  local_address remote_address st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 00000000000000000000000000000000:2253 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1001        0 6666 1 0000000000000000 100 0 0 10 0\n";
        assert_eq!(listeners(&[tcp, tcp6], 8787), [4242, 6666], "LISTEN only, on any address, both tables");
        assert_eq!(listeners(&[tcp], 8080), [5555]);
        assert!(listeners(&[tcp], 22).is_empty());
    }

    #[test]
    fn http_get_reads_a_200_body_and_refuses_others() {
        let serve = |answer: &'static [u8]| {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = l.local_addr().unwrap().port();
            std::thread::spawn(move || {
                let (mut s, _) = l.accept().unwrap();
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf);
                let _ = s.write_all(answer);
            });
            port
        };
        assert_eq!(http_get(serve(b"HTTP/1.0 200 OK\r\ncontent-type: text/plain\r\n\r\nok release=v1\n"), "/healthz").unwrap(), "ok release=v1\n");
        assert!(http_get(serve(b"HTTP/1.1 503 Service Unavailable\r\n\r\nno"), "/healthz").is_err());
        assert!(http_get(serve(b"garbage"), "/healthz").is_err());
        // An answer past the cap is refused, not read on.
        // The `serve` above takes a 'static slice, so the one big MiB leaks into the test: fine.
        let big: &'static [u8] = Box::leak({
            let mut b = b"HTTP/1.0 200 OK\r\n\r\n".to_vec();
            b.extend(std::iter::repeat_n(b'x', modulecheck::MAX_BYTES as usize + 10));
            b.into_boxed_slice()
        });
        assert!(http_get(serve(big), "/healthz").unwrap_err().0.contains("bigger than"));
    }

    #[test]
    fn read_text_keeps_the_cap_and_never_follows_links() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("env.txt");
        std::fs::write(&f, "line one\nline two\n").unwrap();
        assert_eq!(read_text(&f, 18).unwrap(), "line one\nline two\n");
        assert!(read_text(&f, 17).unwrap_err().0.contains("too big"), "a file over the cap is refused, not cut");
        std::fs::write(&f, [0xffu8, 0xfe]).unwrap();
        assert!(read_text(&f, 100).unwrap_err().0.contains("not UTF-8 text"));
        std::fs::write(&f, "ok\n").unwrap();
        std::os::unix::fs::symlink(&f, d.path().join("link")).unwrap();
        assert!(read_text(d.path().join("link").as_path(), 10).is_err(), "a link is refused, never followed");
        std::fs::create_dir(d.path().join("sub")).unwrap();
        assert!(read_text(d.path().join("sub").as_path(), 10).unwrap_err().0.contains("not a plain file"));
        assert!(read_text(&d.path().join("absent"), 10).is_err());
    }

    /// The minimal module env `parse` lets through, for the verbs that take an `EnvSettings`.
    fn module_env_toml() -> Settings {
        Settings::parse(&format!(
            "host = \"web1\"\n[env.auth]\napp = \"auth\"\napp_dir = \"/services/auth\"\ngated = true\npasskeys = [\"{k}\"]\norigin = \"{o}\"\nunits = [ {{ name = \"mon.service\", action = \"restart\" }} ]\nmodule = {{ service = \"auth\", modules_dir = \"/etc/mon/modules.d\", program = \"/usr/local/bin/mon\", unit = \"mon.service\", release_dir = \"mon\", config = \"/etc/mon/mon.toml\", health = \"http://127.0.0.1:8787/healthz\", pass_metric = \"mon_last_pass_timestamp_seconds\", env_only = [] }}\n",
            k = crate::passkey::testkit::pinned(&crate::passkey::testkit::key(2)),
            o = crate::passkey::testkit::ORIGIN,
        ))
        .unwrap()
    }

    #[test]
    fn a_module_env_is_told_from_another() {
        let s = module_env_toml();
        let e = s.env("auth").unwrap();
        assert_eq!(module_of(e).unwrap().service, "auth");
        // The same env with the module table dropped is an ordinary env: the module verbs
        // must refuse it, not guess.
        let plain = Settings::parse(&format!(
            "host = \"web1\"\n[env.auth]\napp = \"auth\"\napp_dir = \"/services/auth\"\napp_user = \"auth\"\ngated = true\npasskeys = [\"{k}\"]\norigin = \"{o}\"\nunits = [ {{ name = \"auth.service\", action = \"restart\" }} ]\n",
            k = crate::passkey::testkit::pinned(&crate::passkey::testkit::key(2)),
            o = crate::passkey::testkit::ORIGIN,
        ))
        .unwrap();
        let pe = plain.env("auth").unwrap();
        assert_eq!(module_of(pe).unwrap_err().0, "not a module env");
    }

    #[test]
    fn the_caller_is_the_receiver_only_when_sudo_says_so() {
        struct Acc {
            recv: Option<u32>,
        }
        impl crate::privileged::Accounts for Acc {
            fn by_name(&self, name: &str) -> Result<Option<crate::privileged::Account>, Refused> {
                Ok(if name == "gshank-recv" { self.recv.map(|u| crate::privileged::Account { name: name.into(), uid: u, gid: 0 }) } else { None })
            }
            fn by_uid(&self, _uid: u32) -> Result<Option<crate::privileged::Account>, Refused> {
                Ok(None)
            }
            fn group_ids(&self, _a: &crate::privileged::Account) -> Result<Vec<u32>, Refused> {
                Ok(vec![])
            }
            fn group_by_name(&self, _name: &str) -> Result<Option<u32>, Refused> {
                Ok(None)
            }
            fn group_name(&self, _gid: u32) -> Result<Option<String>, Refused> {
                Ok(None)
            }
            fn has_sudo_rules(&self, _name: &str) -> Result<bool, Refused> {
                Ok(false)
            }
            fn polkit_names(&self, _names: &[String]) -> Result<Option<String>, Refused> {
                Ok(None)
            }
            fn sudoers_group(&self, _name: &str, _gid: u32) -> Result<Option<String>, Refused> {
                Ok(None)
            }
            fn root_controlled(&self, _path: &str) -> Result<bool, Refused> {
                Ok(true)
            }
        }
        let acc = Acc { recv: Some(4321) };
        let prev = std::env::var_os("SUDO_UID");
        let set = |v: Option<&str>| {
            if let Some(v) = v { unsafe { std::env::set_var("SUDO_UID", v) } } else { unsafe { std::env::remove_var("SUDO_UID") } }
        };
        // SUDO_UID is process-wide; no other test in this crate reads it, so the window is safe.
        set(None);
        assert!(!called_by_receiver(&acc), "root at a terminal has no SUDO_UID");
        set(Some("4321"));
        assert!(called_by_receiver(&acc), "sudo by the receiver keeps SUDO_UID at the receiver's uid");
        set(Some("9999"));
        assert!(!called_by_receiver(&acc), "another user's sudo");
        set(Some("junk"));
        assert!(called_by_receiver(&acc), "an unreadable caller counts as the receiver");
        set(Some("4321"));
        let other = Acc { recv: None };
        assert!(called_by_receiver(&other), "no receiver account on the machine: an unknown caller counts as the receiver");
        match &prev {
            Some(v) => unsafe { std::env::set_var("SUDO_UID", v) },
            None => unsafe { std::env::remove_var("SUDO_UID") },
        }
        assert_eq!(std::env::var_os("SUDO_UID"), prev, "the variable is left as found");
    }
}
