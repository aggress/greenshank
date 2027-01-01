//! `sudo gshank-apply-root [<env>] [--drop]`: the operator applies a root change that is waiting on
//! this machine (docs/apply-root.md §6). It checks the approver's passkey approval itself, shows each
//! root file's change worked out from the real bytes, and asks the operator to type the deploy's
//! number. Then it starts the deploy (`gshank-apply@<env>`) itself and follows it.
//!
//! `sudo gshank-apply-root run <n>`: the operator runs root step `n` that they approved on their phone
//! (docs/root-step.md): checked against this machine's `[root]` keys, shown with its
//! diff, run once they type the number. `gshank-apply-root root-keys [--from-env <env>]` only
//! reads: the `[root]` keys, or an env's keys as a `[root]` block to copy. `--version` prints the build.

use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use gshank_core::rootfile::escape_line;
use gshank_receive::Refused;
use gshank_receive::applyroot::{self, Record, Shown};
use gshank_receive::helper::{self, RootMachine};
use gshank_receive::privileged::System;
use gshank_receive::settings::Settings;

const ROOT: &str = "/services/greenshank-receive";
const BASE: &str = "/var/lib/gshank-apply-root";
const RUN: &str = "/run/gshank-apply";

fn main() -> ExitCode {
    if matches!(std::env::args().nth(1).as_deref(), Some("--help" | "-h" | "help")) {
        println!(
            "gshank-apply-root: apply a root change or a root step on this machine, after the approver's passkey\n\n\
             usage: sudo gshank-apply-root [<env>] [--drop]   show a waiting root change; type its number to apply it\n\
             \x20      sudo gshank-apply-root run <n>          run root step <n>, approved on the phone\n\
             \x20      gshank-apply-root root-keys [--from-env <env>]   print the [root] keys (read only)\n\
             \x20      gshank-apply-root --version | --help"
        );
        return ExitCode::SUCCESS;
    }
    if std::env::args().nth(1).as_deref() == Some("--version") {
        use gshank_receive::buildinfo::{COMMIT, RELEASE, VERSION};
        println!("gshank-apply-root {VERSION} ({RELEASE}, {COMMIT})");
        return ExitCode::SUCCESS;
    }
    // SAFETY: plain libc calls.
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("gshank-apply-root: run it with sudo");
        return ExitCode::FAILURE;
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(code) => code,
        Err(e) => {
            println!("REFUSED: {}", escape_line(e.0.as_bytes()));
            ExitCode::FAILURE
        }
    }
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn root_dir(p: &Path) -> Result<(), Refused> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    if !p.exists() {
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(p).map_err(|e| Refused(format!("{}: {e}", p.display())))?;
    }
    let md = std::fs::symlink_metadata(p).map_err(|e| Refused(format!("{}: {e}", p.display())))?;
    if !md.is_dir() || md.uid() != 0 || md.mode() & 0o077 != 0 {
        return Err(Refused(format!("{} must be a folder of root's alone (0700)", p.display())));
    }
    Ok(())
}

fn run(args: &[String]) -> Result<ExitCode, Refused> {
    match args {
        [v] if v == "run" => return run_step(None),
        [v, n] if v == "run" && !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) => {
            return run_step(Some(n.parse().map_err(|_| Refused("usage: gshank-apply-root run [<step number>]".into()))?));
        }
        [v, ..] if v == "run" => return Err(Refused("usage: gshank-apply-root run [<step number>]".into())),
        [v] if v == "root-keys" => return root_keys(None),
        [v, f, e] if v == "root-keys" && f == "--from-env" => return root_keys(Some(e)),
        [v, ..] if v == "root-keys" => return Err(Refused("usage: gshank-apply-root root-keys [--from-env <env>]".into())),
        _ => {}
    }
    let drop = args.iter().any(|a| a == "--drop");
    if args.iter().any(|a| a == "--adopt") {
        return match args {
            [e, a] if a == "--adopt" && !e.starts_with("--") => adopt(e),
            _ => Err(Refused("usage: gshank-apply-root <env> --adopt".into())),
        };
    }
    let named: Vec<&String> = args.iter().filter(|a| !a.starts_with("--")).collect();
    let settings = Settings::load(&Path::new(ROOT).join("envs.toml"))?;
    let state = Path::new(ROOT).join("state");
    let env_name = match named.as_slice() {
        [e] => e.to_string(),
        [] => {
            let waiting: Vec<&String> = settings.env.keys().filter(|e| applyroot::read_state(&state, e, "phase").ok().flatten().as_deref() == Some("waiting-root")).collect();
            match waiting.as_slice() {
                [e] => e.to_string(),
                [] => return Err(Refused("no root change is waiting on this machine".into())),
                many => return Err(Refused(format!("several are waiting ({}); name one", many.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")))),
            }
        }
        _ => return Err(Refused("usage: gshank-apply-root [<env>] [--drop | --adopt]".into())),
    };
    let e = settings.env(&env_name)?;
    if applyroot::apply_running(Some(&env_name))? {
        println!("{env_name} is already applying a deploy; following it.");
        return follow(&env_name, &state, None);
    }
    let base = PathBuf::from(BASE);
    root_dir(&base)?;
    root_dir(&base.join(&env_name))?;
    // One run at a time, from reading the record to saving it.
    let _run = run_lock(&base)?;
    let record_path = base.join("record.json");
    let mut record = Record::load(&record_path)?;
    record.prune(now());
    record.fold_accounts(&base)?;

    // 1. Copy first; 2. check the approval itself.
    let tmp = base.join(&env_name).join(format!(".incoming-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    root_dir(&tmp)?;
    let copied = applyroot::copy_waiting(&Path::new(ROOT).join("waiting"), &env_name, &tmp);
    let copied = match copied {
        Ok(c) => c,
        Err(err) => {
            let _ = std::fs::remove_dir_all(&tmp);
            return Err(err);
        }
    };
    let d = match applyroot::check_approval(&settings, &env_name, &copied, &record, now()) {
        Ok(d) => d,
        Err(err) => {
            let _ = std::fs::remove_dir_all(&tmp);
            return Err(err);
        }
    };
    let seq = d.target_seq;
    let dir = applyroot::copy_dir(&base, &env_name, seq);
    if dir.join("confirmed").exists() || dir.join("installed").exists() || dir.join("before.json").exists() {
        let _ = std::fs::remove_dir_all(&tmp);
        return Err(Refused(format!("this deploy of {env_name} was already confirmed once; look at the machine")));
    }
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::rename(&tmp, &dir).map_err(|err| Refused(format!("{env_name}'s copy folder: {err}")))?;
    // The release folder the deploy will switch to must be the approved one.
    release_matches(e, &d)?;

    if drop {
        let mut tty = Tty::open()?;
        if tty.ask(&format!("Drop the waiting {} {} on {env_name}? Nothing gets installed. [y/N] ", escape_line(e.app.as_bytes()), escape_line(d.release.as_bytes())))? != "y" {
            return Ok(ExitCode::FAILURE);
        }
        record.use_up(seq, now());
        record.save(&record_path)?;
        let out = as_receiver(&["cancel", &env_name, &seq.to_string()])?;
        println!("{}", escape_line(out.trim().as_bytes()));
        return Ok(ExitCode::SUCCESS);
    }

    // 3. What may have changed since Accept.
    recheck(e, &env_name, &state, &d)?;

    // 4. The root files, from the copy, checked again.
    let (roots, migrates) = applyroot::read_artifact(&dir.join("artifact"))?;
    if roots.is_empty() {
        return Err(Refused("this release has no root files".into()));
    }
    let m = RootMachine { acc: &System };
    let mut shown = vec![];
    let (mut new_accounts, mut accounts_ok) = (vec![], vec![]);
    let mut nginx_files = vec![];
    for r in &roots {
        let rp = gshank_receive::rootinstall::allowed(&m, e, &r.dest)?;
        if rp.kind == gshank_receive::settings::RootKind::Unit
            && let Some(u) = applyroot::wrong_user(&String::from_utf8_lossy(&r.bytes), &e.app_user)
        {
            return Err(Refused(format!("{} sets User={}: a unit installed this way runs as {}", r.dest, escape_line(u.as_bytes()), e.app_user)));
        }
        if rp.kind == gshank_receive::settings::RootKind::Tmpfiles {
            gshank_receive::roottmp::check(e, &r.dest, &r.bytes)?;
        }
        let (mut flagged, mut flagged_old, mut notes) = (vec![], vec![], vec![]);
        if rp.kind == gshank_receive::settings::RootKind::Nginx {
            let summary = gshank_receive::rootnginx::check(e, &r.dest, &r.bytes)?;
            flagged = summary.flagged.clone();
            nginx_files.push((r.dest.clone(), summary));
            // The live file's flagged lines too; a live file our check refuses has every line marked.
            if let Some(b) = read_live(&r.dest)? {
                flagged_old = match gshank_receive::rootnginx::check(e, &r.dest, &b) {
                    Ok(s) => s.flagged,
                    Err(_) => (1..=String::from_utf8_lossy(&b).lines().count()).collect(),
                };
            }
            let users: Vec<&str> = settings.env.iter().filter(|(_, o)| o.nginx_includes.iter().any(|i| i.to_string_lossy() == r.dest)).map(|(n, _)| n.as_str()).collect();
            if !users.is_empty() {
                notes.push(format!("included by env(s) {}; host-wide servers may include it too, and change with it", users.join(", ")));
            }
        }
        if rp.kind == gshank_receive::settings::RootKind::Accounts {
            use gshank_receive::rootinstall::Machine;
            let ids = |n: &str| Ok((m.user_id(n)?, m.group_id(n)?));
            let (new, ok) = applyroot::account_preview(e, &env_name, &record, &r.dest, &r.bytes, &ids)?;
            new_accounts.extend(new);
            accounts_ok.extend(ok);
        }
        let live = read_live(&r.dest)?;
        if let Some(why) = applyroot::newer_kind_refusal(rp.kind, &r.dest, live.as_deref().map(applyroot::sha256_hex).as_deref(), &record, &env_name) {
            return Err(Refused(why));
        }
        // What the operator was shown at the last confirm is no change by anyone else: a failed or
        // never-run install leaves it there (review round 2).
        let changed_since = match (record.wrote.get(&r.dest), &live) {
            (Some(w), Some(b)) => *w != applyroot::sha256_hex(b) && record.shown.get(&r.dest) != Some(&applyroot::sha256_hex(b)),
            (Some(_), None) => record.shown.contains_key(&r.dest),
            _ => false,
        };
        shown.push(Shown { dest: &r.dest, new: &r.bytes, sha256: &r.sha256, live, changed_since, kind: rp.kind, flagged, flagged_old, notes });
    }
    if !nginx_files.is_empty() {
        gshank_receive::rootnginx::check_set(e, &nginx_files, &|d: &str| read_live(d))?;
    }

    // 5. Show.
    let approver = settings
        .approvers(e, now())
        .iter()
        .find(|k| gshank_receive::passkey::verify(&copied.statement, &copied.approval, e.origin.as_deref().unwrap_or(""), std::slice::from_ref(k)).is_ok())
        .map(|k| gshank_receive::passkey::fingerprint(k))
        .unwrap_or_default();
    let mut tty = Tty::open()?;
    tty.say(&format!(
        "\n{} {} on {} ({env_name}), approved {} by passkey {}\n{} root file(s). The seq to type is on your phone, on the deployment's page.\n\n",
        escape_line(e.app.as_bytes()),
        escape_line(d.release.as_bytes()),
        escape_line(settings.host.as_bytes()),
        gshank_statement::format_time(d.not_before),
        escape_line(approver.as_bytes()),
        roots.len()
    ))?;
    for s in &shown {
        let screen = applyroot::file_screen(s, 60);
        tty.say(&screen)?;
        if s.live.is_none() && String::from_utf8_lossy(s.new).lines().count() > 60 && tty.ask("Show the rest of this new file? [y/N] ")? == "y" {
            tty.say(&applyroot::file_screen(s, usize::MAX))?;
        }
        tty.say("\n")?;
    }
    tty.say("In short:\n")?;
    for s in &shown {
        tty.say(&format!("  {}\n", applyroot::summary_line(s)))?;
    }
    {
        let mut all: Vec<&str> = new_accounts.iter().map(String::as_str).chain(accounts_ok.iter().map(|a| a.name.as_str())).collect();
        all.sort();
        if let Some(w) = all.windows(2).find(|w| w[0] == w[1]) {
            return Err(Refused(format!("{} is in two accounts files", w[0])));
        }
    }
    if !new_accounts.is_empty() {
        tty.say(&format!("  New accounts it makes (no login, no home made): {}\n", escape_line(new_accounts.join(", ").as_bytes())))?;
    }
    // 6. Ask.
    let answer = tty.ask("\nType the seq shown on the deployment's page (not the deployment's number): ")?;
    if answer != seq.to_string() {
        tty.say("Left waiting. Nothing changed.\n")?;
        return Ok(ExitCode::FAILURE);
    }

    // 7. Stage, then start the deploy itself.
    let root = dir.join("root");
    root_dir(&root)?;
    for (n, r) in roots.iter().enumerate() {
        write_once(&root.join(n.to_string()), &r.bytes)?;
    }
    let confirmed = gshank_receive::rootinstall::Confirmed {
        seq,
        files: roots
            .iter()
            .zip(&shown)
            .map(|(r, s)| gshank_receive::rootinstall::ConfirmedFile {
                dest: r.dest.clone(),
                sha256: r.sha256.clone(),
                was: if s.kind.is_newer() { s.live.as_ref().map(|b| applyroot::sha256_hex(b)) } else { None },
            })
            .collect(),
        accounts_ok,
    };
    write_once(&dir.join("confirmed"), serde_json::to_string(&confirmed).expect("plain").as_bytes())?;
    // From here, nothing stops it half way.
    helper::ignore_signals();
    let lock = helper::env_lock(&env_name, Path::new(RUN))?;
    // As the helper's `apply` does: no other env's deploy can start between this check and ours.
    let machine = helper::machine_lock(Path::new(RUN))?;
    if applyroot::apply_running(None)? {
        return Err(Refused("another deploy started on this machine meanwhile".into()));
    }
    // The question may have stayed open for hours: check again, under the lock.
    recheck(e, &env_name, &state, &d)?;
    if applyroot::read_state(&state, &env_name, "phase")?.as_deref() != Some("waiting-root") {
        return Err(Refused(format!("{env_name} is no longer waiting for this change (replaced, cancelled or expired)")));
    }
    // Used up before the start: a crash after this leaves it used, never open.
    record.use_up(seq, now());
    record.floor.insert(env_name.clone(), seq);
    for (r, s) in roots.iter().zip(&shown) {
        record.wrote.insert(r.dest.clone(), r.sha256.clone());
        if s.kind.is_newer() {
            record.owner.insert(r.dest.clone(), env_name.clone());
            match &s.live {
                Some(b) => record.shown.insert(r.dest.clone(), applyroot::sha256_hex(b)),
                None => record.shown.remove(&r.dest),
            };
        }
    }
    record.save(&record_path)?;
    let req = applyroot::request(&d, migrates).to_string();
    let req_path = Path::new(RUN).join(format!("{env_name}.json"));
    let req_tmp = Path::new(RUN).join(format!(".{env_name}.json.tmp"));
    let _ = std::fs::remove_file(&req_tmp);
    write_once(&req_tmp, req.as_bytes())?;
    std::fs::rename(&req_tmp, &req_path).map_err(|err| Refused(format!("{}: {err}", req_path.display())))?;
    let started = Command::new("/usr/bin/systemctl")
        .args(["start", "--", &helper::apply_unit(&env_name)])
        .env_clear()
        .env("LC_ALL", "C")
        .status()
        .map_err(|err| Refused(format!("systemctl: {err}")))?;
    if std::fs::read_to_string(&req_path).ok().as_deref() != Some(req.as_str()) {
        return Err(Refused("the apply request changed under it; look at the machine".into()));
    }
    drop_lock(machine);
    drop_lock(lock);
    if !started.success() {
        return Err(Refused(format!("{} didn't start; approve the release again on your phone", helper::apply_unit(&env_name))));
    }
    tty.say("Started. Following the deploy (Ctrl-C stops only the following, not the deploy):\n")?;
    follow(&env_name, &state, Some((&dir, seq)))
}

fn drop_lock(_f: std::fs::File) {}

/// `run [<n>]` (docs/root-step.md, docs/root-step-hosts.md §3): check, use the approval up,
/// show, ask, then run the step once. With no number: the step waiting, only if above the
/// mark, confirmed by typing the code from the phone (not shown here). With a number: that
/// step, mark skipped (after a database restore), confirmed by typing the number.
fn run_step(number: Option<u64>) -> Result<ExitCode, Refused> {
    use gshank_receive::rootstep;
    let settings = Settings::load(&Path::new(ROOT).join("envs.toml"))?;
    // Only sudo's own word for who ran it, checked; no sudo, no step.
    let sudo_user = std::env::var("SUDO_USER").map_err(|_| Refused("run it with sudo from your own account (SUDO_USER is not set)".into()))?;
    if !rootstep::user_ok(&sudo_user) {
        return Err(Refused("SUDO_USER isn't a plain user name".into()));
    }
    let base = PathBuf::from(BASE);
    root_dir(&base)?;
    // Beside the env folders, under a name no env can have (env names start with a letter or digit).
    let own = base.join(rootstep::BASE_DIR);
    root_dir(&own)?;
    root_dir(&own.join("steps"))?;
    root_dir(&own.join("git"))?;
    prune_steps(&own.join("steps"));
    let _run = run_lock(&base)?;
    let record_path = base.join("record.json");
    let mut record = Record::load(&record_path)?;
    record.prune(now());
    let waiting_dir = Path::new(ROOT).join("waiting");
    let n = match number {
        Some(n) => n,
        None => {
            // The number of the step waiting now; prepare checks the copy it takes is that one.
            let text = rootstep::waiting_statement(&waiting_dir).ok_or_else(|| Refused("no root step is waiting on this machine".into()))?;
            let n = gshank_statement::RootStep::parse(&text).map_err(|e| Refused(format!("the waiting statement isn't a root step: {e}")))?.step;
            if let Some(why) = rootstep::mark_refusal(n, rootstep::read_mark(&own)?) {
                return Err(Refused(why));
            }
            n
        }
    };
    let places = rootstep::Places { waiting: waiting_dir.clone(), base: own.clone() };
    let p = rootstep::prepare(&settings, &places, &record, n, now())?;
    let mut tty = Tty::open()?;
    // Used up before the operator sees it: whatever the answer, or none (Ctrl-C, a dropped session),
    // it never runs later. The mark rises too, and the waiting step goes; a newer step that
    // arrived meanwhile stays.
    rootstep::burn(&mut record, &p);
    record.save(&record_path)?;
    rootstep::raise_mark(&own, p.step.step)?;
    if rootstep::waiting_statement(&waiting_dir).as_deref() == Some(p.statement.as_str()) {
        let _ = std::fs::remove_dir_all(waiting_dir.join(rootstep::WAITING_DIR));
    }
    // How it ended, for the server: never stops the step.
    let mut warned = false;
    let mut ending = |outcome: &str, tty: &mut Tty| {
        if let Err(e) = rootstep::note_ending(Path::new(rootstep::DONE_FILE), p.step.step, outcome, now())
            && !std::mem::replace(&mut warned, true)
        {
            let _ = tty.say(&format!("(Greenshank won't see how this step ends by itself: {}. Close it on its page if it runs.)\n", e.0));
        }
    };
    ending("shown", &mut tty);
    let typed_code = number.is_none();
    tty.say(&rootstep::screen(&p, &settings.host, !typed_code))?;
    // The facts again, where the question is, so the diff can't scroll them away.
    tty.say(&rootstep::summary(&p, &settings.host, !typed_code))?;
    // Up to three answers: an Enter pressed before the paste doesn't end it. End of
    // input ends it at once; the window is checked before each new try.
    let fresh = || p.step.check_fresh(now()).map_err(|e| Refused(e.0));
    // Any way out of the question but a yes ends the step declined, and says nothing ran: a
    // window that closed between tries, or before the run, included.
    const USED_UP: &str = "Nothing ran. This approval is used up: to run the step, approve it again on your phone.\n";
    let asked = if typed_code {
        rootstep::ask_tries(
            &mut tty,
            "\nRead the step above; if it is what you meant to approve, type the code from your phone (3 tries; then nothing runs): ",
            "Type the code from your phone: ",
            "the code",
            fresh,
            |a| rootstep::code_matches(a, &p.statement),
        )
    } else {
        let want = p.step.step.to_string();
        rootstep::ask_tries(
            &mut tty,
            "\nCheck the short code against your phone. Type the step's number to run it as root (3 tries; then nothing runs): ",
            "Type the step's number: ",
            "the step's number",
            fresh,
            |a| a == want,
        )
    };
    // The question may have stayed open: the window again, by the clock now.
    match asked.and_then(|yes| if yes { p.step.check_fresh(now()).map(|_| true).map_err(|e| Refused(e.0)) } else { Ok(false) }) {
        Ok(true) => {}
        Ok(false) => {
            ending("declined", &mut tty);
            let _ = tty.say(USED_UP);
            return Ok(ExitCode::FAILURE);
        }
        Err(e) => {
            ending("declined", &mut tty);
            let _ = tty.say(&format!("{}\n{USED_UP}", e.0));
            return Err(e);
        }
    }
    // From here the terminal's Ctrl-C or hang-up ends the script in its own way, and this waits
    // for it and records how it ended: before, they ended this too, leaving the step `shown`.
    // Before the baseline moves, so that a Ctrl-C can't leave it moved and the step `shown`.
    helper::outlive_signals();
    // The diff's baseline moves only now, for a step that runs.
    rootstep::confirm(&mut record, &p);
    record.save(&record_path)?;
    // Its output is kept; a log that can't be opened is said and doesn't stop the step.
    let root = settings.root.as_ref();
    let group = match root.and_then(|r| r.log_group.as_deref()) {
        Some(g) => match gshank_receive::privileged::Accounts::group_by_name(&gshank_receive::privileged::System, g) {
            Ok(Some(gid)) => Some(gid),
            _ => {
                let _ = tty.say(&format!("(No group {g} here, so the output's copy is root's alone.)\n"));
                None
            }
        },
        None => None,
    };
    let log = match rootstep::open_log(root.and_then(|r| r.log_dir.as_deref()).unwrap_or(rootstep::LOG_DIR), p.step.step, group) {
        Ok(l) => Some(l),
        Err(e) => {
            let _ = tty.say(&format!("(Its output won't be kept: {}.)\n", e.0));
            None
        }
    };
    let kept = log.as_ref().map(|(_, path)| path.clone());
    // Past confirm, a terminal that has gone stops nothing: the step runs and its ending is recorded.
    let _ = tty.say(&format!("Running {} as root, from {}:\n\n", escape_line(p.step.script.as_bytes()), p.tree.display()));
    // How it ended is recorded before anything more goes to a terminal that may be gone.
    let (status, copied, summary) = match rootstep::execute(&p, &sudo_user, log.map(|(f, _)| f)) {
        Ok(s) => s,
        Err(e) => {
            ending("failed", &mut tty);
            return Err(e);
        }
    };
    // With how the script ended and its last SUMMARY line, so its page shows the result.
    let done = rootstep::Ending {
        step: p.step.step,
        outcome: if status.success() { "ran" } else { "failed" }.into(),
        at: now(),
        exit: Some(rootstep::exit_word(status)),
        summary,
        copied: Some(copied),
    };
    if let Err(e) = rootstep::note_ending_with(Path::new(rootstep::DONE_FILE), done)
        && !warned
    {
        let _ = tty.say(&format!("(Greenshank won't see how this step ends by itself: {}. Close it on its page if it runs.)\n", e.0));
    }
    if let Some(path) = kept.as_ref().filter(|_| copied) {
        tty.say(&format!("\nIts output is kept in {}.", path.display()))?;
    }
    if status.success() {
        tty.say(&format!("\nRoot step {} finished.\n", p.step.step))?;
        Ok(ExitCode::SUCCESS)
    } else {
        tty.say(&format!("\nRoot step {} failed ({status}). Running it again needs a new approval on your phone.\n", p.step.step))?;
        Ok(ExitCode::FAILURE)
    }
}

/// Steps' folders (the copies and the exported tree) are kept for a week, for a look after.
fn prune_steps(steps: &Path) {
    let Ok(rd) = std::fs::read_dir(steps) else { return };
    for e in rd.flatten() {
        let old = e.metadata().ok().and_then(|m| m.modified().ok()).and_then(|t| std::time::SystemTime::now().duration_since(t).ok());
        if old.is_some_and(|a| a.as_secs() > 7 * 24 * 3600) {
            let _ = std::fs::remove_dir_all(e.path());
        }
    }
}

/// `root-keys`: who may approve a root step here now. With `--from-env <env>`: that env's keys
/// and origin as a `[root]` block, for the install script to append (public keys only).
fn root_keys(from_env: Option<&str>) -> Result<ExitCode, Refused> {
    let settings = Settings::load(&Path::new(ROOT).join("envs.toml"))?;
    if let Some(name) = from_env {
        if settings.root.is_some() {
            return Err(Refused("envs.toml already has a [root]".into()));
        }
        let e = settings.env(name)?;
        let origin = e.origin.as_deref().ok_or_else(|| Refused(format!("{name} has no origin: it isn't a passkey env")))?;
        if e.passkeys.is_empty() {
            return Err(Refused(format!("{name} has no passkeys")));
        }
        // Who will count, by fingerprint, as comments the install script shows before it writes.
        println!("[root]");
        for k in &e.passkeys {
            println!("# {}  pinned for {name}", gshank_receive::passkey::fingerprint(k));
        }
        println!("passkeys = [{}]", e.passkeys.iter().map(|k| format!("\"{k}\"")).collect::<Vec<_>>().join(", "));
        println!("origin = \"{origin}\"");
        return Ok(ExitCode::SUCCESS);
    }
    let keys = settings.root_approvers(now());
    if keys.is_empty() {
        println!("no [root] keys: this machine takes no root steps");
        return Ok(ExitCode::FAILURE);
    }
    for k in &keys {
        println!("{}  {}", gshank_receive::passkey::fingerprint(&k.key), escape_line(k.name.as_bytes()));
    }
    Ok(ExitCode::SUCCESS)
}

/// apply-root's own lock: one run at a time on the machine.
fn run_lock(base: &Path) -> Result<std::fs::File, Refused> {
    use std::os::fd::AsRawFd;
    let f = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(base.join(".lock")).map_err(|e| Refused(format!("lock: {e}")))?;
    // SAFETY: a valid fd.
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(Refused("gshank-apply-root is already running on this machine".into()));
    }
    Ok(f)
}

/// Freeze, lock, quiet hours (with the time the deploy may take) and the approval's 24 h.
fn recheck(e: &gshank_receive::settings::EnvSettings, env_name: &str, state: &Path, d: &gshank_statement::Deploy) -> Result<(), Refused> {
    if gshank_receive::checks::frozen(&Path::new(ROOT).join("freeze"), env_name) {
        return Err(Refused(format!("{env_name} is frozen by hand; lift it by removing {ROOT}/freeze/{env_name}, or {ROOT}/freeze/all, whichever is there (both, if both are)")));
    }
    if let Some(why) = applyroot::lock_refusal(state, env_name, now(), d.hotfix)? {
        return Err(Refused(why));
    }
    if now() >= d.not_before + applyroot::APPROVAL_SECS {
        return Err(Refused("the approval is more than 24 hours old; approve it again on your phone".into()));
    }
    let secs = gshank_receive::serve::max_apply_secs(e, 0);
    if let Some(until) = gshank_receive::quiet::quiet_until(&e.quiet, now() as i64)? {
        return Err(Refused(format!(
            "{env_name} is in quiet hours until {}; the approval lasts until {}",
            gshank_statement::format_time(until as u64),
            gshank_statement::format_time(d.not_before + applyroot::APPROVAL_SECS)
        )));
    }
    if let Some(start) = gshank_receive::quiet::next_quiet_start(&e.quiet, now() as i64)
        && start < (now() + secs) as i64
    {
        return Err(Refused(format!("quiet hours start at {}, before the deploy could finish", gshank_statement::format_time(start as u64))));
    }
    if applyroot::apply_running(None)? {
        return Err(Refused("another deploy is applying on this machine; try again when it's done".into()));
    }
    // Still there and sealed after the wait for the operator.
    release_matches(e, d)
}

/// The release folder the deploy switches to is a real folder holding the approved release.
fn release_matches(e: &gshank_receive::settings::EnvSettings, d: &gshank_statement::Deploy) -> Result<(), Refused> {
    release_matches_as(e, d, gshank_receive::seal::ROOT)
}

fn release_matches_as(e: &gshank_receive::settings::EnvSettings, d: &gshank_statement::Deploy, o: gshank_receive::seal::Owner) -> Result<(), Refused> {
    let folder = e.app_dir.join("releases").join(format!("{}-{}", d.release, d.target_seq));
    let md = std::fs::symlink_metadata(&folder).map_err(|err| Refused(format!("the release folder: {err}")))?;
    if !md.is_dir() {
        return Err(Refused("the release folder isn't a folder".into()));
    }
    let m = gshank_receive::helper::read_manifest(&folder)?;
    if m.release != d.release || m.commit != d.commit {
        return Err(Refused("the release folder doesn't hold the approved release".into()));
    }
    // A sealed release (docs/sealed-releases.md): root's, writable by no one, so what was
    // approved is what runs.
    if e.module.is_none() {
        gshank_receive::seal::check_sealed(&folder, o)?;
    }
    Ok(())
}

/// Write a new file (0644, inside root's 0700 folders; the request must be readable by
/// gshank-recv), refusing to replace anything.
fn write_once(p: &Path, b: &[u8]) -> Result<(), Refused> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut f =
        std::fs::OpenOptions::new().write(true).create_new(true).mode(0o644).custom_flags(libc::O_NOFOLLOW).open(p).map_err(|e| Refused(format!("{}: {e}", p.display())))?;
    f.write_all(b).and_then(|()| f.sync_all()).map_err(|e| Refused(format!("{}: {e}", p.display())))
}

/// The live root file, read without following a link: `None` if absent.
fn read_live(dest: &str) -> Result<Option<Vec<u8>>, Refused> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    match std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(dest) {
        Ok(f) => {
            if !f.metadata().map(|m| m.is_file()).unwrap_or(false) {
                return Err(Refused(format!("{dest} is there but isn't a plain file")));
            }
            let mut b = vec![];
            f.take(gshank_receive::ROOT_FILE_KEEP_MAX).read_to_end(&mut b).map_err(|e| Refused(format!("{dest}: {e}")))?;
            Ok(Some(b))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(Refused(format!("{dest}: {e}"))),
    }
}

/// Run a receiver command as gshank-recv, away from this terminal: its own session, no
/// stdin, a clean environment, output captured.
fn as_receiver(args: &[&str]) -> Result<String, Refused> {
    let mut cmd = Command::new("/usr/sbin/runuser");
    cmd.args(["-u", "gshank-recv", "--", "/usr/bin/setsid", &format!("{ROOT}/bin/gshank-receive")])
        .args(args)
        .env_clear()
        .env("LC_ALL", "C")
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null());
    let (_, out, err) = gshank_receive::run_capped(&mut cmd, 64 * 1024).map_err(|e| Refused(format!("runuser: {e}")))?;
    Ok(format!("{out}{err}"))
}

/// Follow the apply unit's log, escaped, until it stops; then say how it ended.
fn follow(env: &str, state: &Path, this: Option<(&Path, u64)>) -> Result<ExitCode, Refused> {
    let unit = helper::apply_unit(env);
    let mut child = Command::new("/usr/bin/journalctl")
        .args(["--no-pager", "-o", "cat", "-f", "-n", "50", "-u", &unit])
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| Refused(format!("journalctl: {e}")))?;
    let out = child.stdout.take().expect("piped");
    let printer = std::thread::spawn(move || {
        for line in std::io::BufReader::new(out).split(b'\n').map_while(Result::ok) {
            println!("  | {}", escape_line(&line));
        }
    });
    while applyroot::apply_running(Some(env)).unwrap_or(false) {
        std::thread::sleep(std::time::Duration::from_secs(2));
    }
    std::thread::sleep(std::time::Duration::from_secs(1));
    let _ = child.kill();
    let _ = child.wait();
    let _ = printer.join();
    let finished = applyroot::read_state(state, env, "finished")?.unwrap_or_default();
    let v: serde_json::Value = serde_json::from_str(&finished).unwrap_or_default();
    let ours = this.is_none_or(|(_, seq)| v["seq"].as_u64() == Some(seq));
    let outcome = if ours { v["outcome"].as_str().unwrap_or("unknown") } else { "unknown" };
    let message = if ours { v["message"].as_str().unwrap_or("") } else { "the deploy ended without recording an outcome; look at the machine" };
    // Whether the root files are in place, from the live files themselves.
    let root_note = match this {
        // A put-back finished: the deploy's own files are its old ones again, whatever the
        // unchanged ones match (the rig, 17 Oct: "5 of 6" read as half-installed).
        Some((d, _)) if outcome != "deployed" && d.join("restored").exists() => "; its root files were put back (anything left as it was is named above)".to_string(),
        Some((d, seq)) => match gshank_receive::rootinstall::confirmed(d, seq) {
            Ok(c) => {
                let live = c.files.iter().filter(|f| read_live(&f.dest).ok().flatten().is_some_and(|b| applyroot::sha256_hex(&b) == f.sha256)).count();
                if live == c.files.len() {
                    "; its root files are in place".to_string()
                } else if live == 0 {
                    "; its root files are not in place".to_string()
                } else {
                    format!("; only {live} of {} root files are in place: look at the machine", c.files.len())
                }
            }
            Err(_) => String::new(),
        },
        None => String::new(),
    };
    let word = if outcome == "deployed" { "DONE" } else { "FAILED" };
    println!("\n{word} {}: {}{root_note}", escape_line(outcome.as_bytes()), escape_line(message.as_bytes()));
    Ok(if outcome == "deployed" { ExitCode::SUCCESS } else { ExitCode::FAILURE })
}

/// The terminal, opened directly (`/dev/tty`), so the answer comes from the operator's keyboard
/// and nothing typed before the question counts.
/// `gshank-apply-root <env> --adopt`: show each live file of the env's newer root kinds that
/// no env has in root's record, and record them as this env's once the operator types its name
/// (docs/root-kinds.md). Changes no file.
fn adopt(env_name: &str) -> Result<ExitCode, Refused> {
    let settings = Settings::load(&Path::new(ROOT).join("envs.toml"))?;
    let e = settings.env(env_name)?;
    let base = PathBuf::from(BASE);
    root_dir(&base)?;
    let _run = run_lock(&base)?;
    let state = Path::new(ROOT).join("state");
    if applyroot::apply_running(Some(env_name))? || applyroot::read_state(&state, env_name, "phase")?.as_deref() == Some("waiting-root") {
        return Err(Refused(format!("{env_name} has a deploy running or waiting; adopt when it has finished or been dropped")));
    }
    let record_path = base.join("record.json");
    let mut record = Record::load(&record_path)?;
    let m = RootMachine { acc: &System };
    for rp in e.root_paths.iter().filter(|rp| rp.kind.is_newer()) {
        let parent = Path::new(&rp.path).parent().map(|p| p.display().to_string()).unwrap_or_default();
        if !gshank_receive::rootinstall::Machine::root_controlled(&m, &parent)? {
            return Err(Refused(format!("{parent} isn't root-controlled all the way down")));
        }
    }
    let list = applyroot::adoptable(e, env_name, &record, &live_file, &packaged)?;
    use gshank_receive::rootinstall::Machine;
    let ids = |n: &str| Ok((m.user_id(n)?, m.group_id(n)?));
    let accounts = applyroot::adoptable_accounts(e, env_name, &record, &ids)?;
    // Each account must be exactly what the accounts kind would have made, and pass the same
    // checks as one the helper made.
    use gshank_receive::privileged::Accounts;
    let user = |n: &str| Ok(System.by_name(n)?.map(|a| (a.uid, a.gid)));
    let uid_name = |u: u32| Ok(System.by_uid(u)?.map(|a| a.name));
    let gid_name = |g: u32| System.group_name(g);
    let facts = applyroot::AccountFacts { user: &user, uid_name: &uid_name, gid_name: &gid_name };
    for (name, a) in &accounts {
        applyroot::adopt_identity(name, a, &facts, &record)?;
    }
    for (name, a) in &accounts {
        let line = if a.group_only {
            gshank_receive::rootkinds::AccountLine::Group { name: name.clone() }
        } else {
            gshank_receive::rootkinds::AccountLine::User { name: name.clone(), comment: String::new(), home: PathBuf::from("/nonexistent") }
        };
        m.account_check(e, &line).map_err(|r| Refused(format!("account {name}: {}", r.0)))?;
    }
    let mut tty = Tty::open()?;
    if list.is_empty() && accounts.is_empty() {
        tty.say(&format!("Nothing to adopt for {env_name}: none of its root files or accounts is there unrecorded.\n"))?;
        return Ok(ExitCode::SUCCESS);
    }
    for (name, a) in &accounts {
        let groups = if a.group_only {
            String::new()
        } else {
            let acct = System.by_name(name)?.ok_or_else(|| Refused(format!("account {name} is gone")))?;
            let names: Vec<String> = System.group_ids(&acct)?.into_iter().map(|g| System.group_name(g).ok().flatten().unwrap_or_else(|| g.to_string())).collect();
            format!(", groups {}", names.join(" "))
        };
        tty.say(&format!(
            "\n== account {} ({} {}{})\n",
            escape_line(name.as_bytes()),
            if a.group_only { "group, gid" } else { "user, uid" },
            a.id,
            escape_line(groups.as_bytes())
        ))?;
    }
    for a in &list {
        tty.say(&format!("\n== {} sha256 {}\n", escape_line(a.dest.as_bytes()), a.sha256))?;
        let lines: Vec<&[u8]> = a.bytes.split(|b| *b == b'\n').collect();
        for (i, line) in lines.iter().enumerate() {
            if i == 200 && tty.ask(&format!("{} more line(s). Show them? [y/N] ", lines.len() - 200))? != "y" {
                tty.say(&format!("   ({} line(s) not shown)\n", lines.len() - 200))?;
                break;
            }
            tty.say(&format!("   {}\n", escape_line(line)))?;
        }
    }
    let answer = tty.ask(&format!("\nType {env_name} to record these {} file(s) and {} account(s) as its own (anything else changes nothing): ", list.len(), accounts.len()))?;
    if answer != env_name {
        tty.say("Nothing recorded.\n")?;
        return Ok(ExitCode::FAILURE);
    }
    // The question may have stayed open: what is recorded must be what was shown.
    for a in &list {
        if live_file(&a.dest)?.map(|f| applyroot::sha256_hex(&f.bytes)).as_deref() != Some(a.sha256.as_str()) {
            return Err(Refused(format!("{} changed while you looked; nothing recorded", a.dest)));
        }
    }
    for (name, a) in &accounts {
        let now = if a.group_only { (None, m.group_id(name)?) } else { (m.user_id(name)?, m.group_id(name)?) };
        let same = if a.group_only { now == (None, Some(a.id)) } else { now.0 == Some(a.id) && now.1.is_some() };
        if !same {
            return Err(Refused(format!("account {name} changed while you looked; nothing recorded")));
        }
    }
    for (name, a) in accounts {
        record.accounts.insert(name, a);
    }
    for a in &list {
        record.owner.insert(a.dest.clone(), env_name.to_string());
        record.shown.remove(&a.dest);
        record.wrote.insert(a.dest.clone(), a.sha256.clone());
    }
    record.save(&record_path)?;
    tty.say("Recorded.\n")?;
    Ok(ExitCode::SUCCESS)
}

/// A live file with its owner and mode, read without following a link: `None` if absent.
fn live_file(dest: &str) -> Result<Option<applyroot::LiveFile>, Refused> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    match std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(dest) {
        Ok(f) => {
            let md = f.metadata().map_err(|e| Refused(format!("{dest}: {e}")))?;
            if !md.is_file() {
                return Err(Refused(format!("{dest} is there but isn't a plain file")));
            }
            let mut bytes = vec![];
            f.take(gshank_receive::ROOT_FILE_KEEP_MAX).read_to_end(&mut bytes).map_err(|e| Refused(format!("{dest}: {e}")))?;
            Ok(Some(applyroot::LiveFile { bytes, uid: md.uid(), mode: md.mode() }))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(Refused(format!("{dest}: {e}"))),
    }
}

/// Whether a package owns `dest` (`dpkg-query -S` finds it). dpkg-query also says "not
/// found" when it can't read its database, so that is checked first, and any answer but
/// found (0) or not found (1) refuses.
fn packaged(dest: &str) -> Result<bool, Refused> {
    use std::os::unix::fs::MetadataExt;
    let db = "/var/lib/dpkg/status";
    match std::fs::symlink_metadata(db) {
        Ok(md) if md.is_file() && md.uid() == 0 && md.len() > 0 => {}
        _ => return Err(Refused(format!("{db} isn't a plain non-empty file of root's, so packages can't be checked"))),
    }
    let st = Command::new("/usr/bin/dpkg-query")
        .args(["-S", "--", dest])
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|e| Refused(format!("dpkg-query: {e}")))?;
    match st.code() {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        _ => Err(Refused(format!("dpkg-query -S {dest}: {st}"))),
    }
}

struct Tty {
    r: std::io::BufReader<std::fs::File>,
    w: std::fs::File,
}

impl Tty {
    fn open() -> Result<Tty, Refused> {
        let f = std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty").map_err(|e| Refused(format!("/dev/tty: {e} (run it from a terminal)")))?;
        let w = f.try_clone().map_err(|e| Refused(format!("/dev/tty: {e}")))?;
        Ok(Tty { r: std::io::BufReader::new(f), w })
    }

    fn say(&mut self, s: &str) -> Result<(), Refused> {
        self.w.write_all(s.as_bytes()).and_then(|()| self.w.flush()).map_err(|e| Refused(format!("/dev/tty: {e}")))
    }

    /// End of input reads as an empty answer.
    fn ask(&mut self, q: &str) -> Result<String, Refused> {
        Ok(self.ask_or_end(q)?.unwrap_or_default())
    }

    /// `None` at end of input (Ctrl-D, a closed terminal), told apart from an empty line. A
    /// closed terminal also fails to write, so callers ignore what saying the end returns.
    fn ask_or_end(&mut self, q: &str) -> Result<Option<String>, Refused> {
        use std::os::fd::AsRawFd;
        self.say(q)?;
        // SAFETY: a valid fd; drops anything typed before the question.
        unsafe { libc::tcflush(self.r.get_ref().as_raw_fd(), libc::TCIFLUSH) };
        let mut line = String::new();
        let n = self.r.read_line(&mut line).map_err(|e| Refused(format!("/dev/tty: {e}")))?;
        Ok((n > 0).then(|| line.trim().to_string()))
    }
}

impl gshank_receive::rootstep::Asker for Tty {
    fn ask(&mut self, q: &str) -> Result<Option<String>, Refused> {
        self.ask_or_end(q)
    }
    fn say(&mut self, s: &str) -> Result<(), Refused> {
        Tty::say(self, s)
    }
}

// The functions that need no root and no real paths. `run`, `recheck`, `follow`, `adopt`,
// `read_live`, `live_file` and `packaged` are left out: they act on `/var`, `/run`, `/etc`,
// systemd or dpkg, which a sandbox test must not touch.
#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn deploy(release: &str, commit: &str) -> gshank_statement::Deploy {
        gshank_statement::Deploy {
            target_seq: 7,
            deployment: 1,
            project: "hello".into(),
            env: "e".into(),
            host: "build1".into(),
            app: "hello".into(),
            release: release.into(),
            commit: commit.into(),
            artifact: format!("blake3:{}", "0".repeat(64)),
            from: None,
            not_before: 0,
            not_after: 1,
            hotfix: false,
            nonce: "ab".into(),
        }
    }

    fn env_settings(d: &tempfile::TempDir) -> gshank_receive::settings::EnvSettings {
        // app_dir must be apps_root/<name>, so the test's tempdir is the apps_root.
        let s = gshank_receive::settings::Settings::parse(&format!(
            "host = \"build1\"\napps_root = \"{}\"\n[env.e]\napp = \"hello\"\napp_dir = \"{}\"\napp_user = \"hello\"\ngated = false\n",
            d.path().display(),
            d.path().join("hello").display()
        ))
        .unwrap();
        s.env("e").unwrap().clone()
    }

    #[test]
    fn write_once_makes_a_new_file_and_never_replaces_one() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("f");
        write_once(&p, b"one").unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"one");
        // The documented 0644 assumes root's umask; the sandbox's umask strips group/other, so
        // only the owner bits are checked here.
        assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o600, 0o600, "owner read-write");
        // An existing file is refused and left unchanged.
        let e = write_once(&p, b"two").unwrap_err();
        assert_eq!(std::fs::read(&p).unwrap(), b"one");
        assert!(e.0.contains(&p.display().to_string()), "the error names the file: {e:?}");
    }

    #[test]
    fn root_dir_refuses_a_non_root_folder_and_a_link() {
        // The test's own folder is not root's: uid and mode must both hold.
        let d = tempfile::tempdir().unwrap();
        let mine = d.path().join("mine");
        std::fs::create_dir_all(&mine).unwrap();
        let e = root_dir(&mine).unwrap_err();
        assert!(e.0.contains("0700"), "a folder of its own is refused: {e:?}");
        // And a link to a folder is refused even when the folder itself is right.
        let link = d.path().join("link");
        std::os::unix::fs::symlink(&mine, &link).unwrap();
        assert!(root_dir(&link).is_err(), "a link is never a root folder");
    }

    #[test]
    fn release_matches_accepts_only_the_approved_release_folder() {
        const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
        let d = tempfile::tempdir().unwrap();
        let e = env_settings(&d);
        let folder = |release: &str| e.app_dir.join("releases").join(format!("{release}-7"));
        let write_m = |f: &Path, release: &str, commit: &str| {
            std::fs::create_dir_all(f).unwrap();
            std::fs::write(f.join(gshank_receive::helper::MANIFEST), format!("{{\"release\":\"{release}\",\"commit\":\"{commit}\"}}")).unwrap();
        };
        use std::os::unix::fs::PermissionsExt;
        let me = gshank_receive::seal::Owner { uid: unsafe { libc::getuid() }, gid: unsafe { libc::getgid() } };
        let release_matches = |e: &gshank_receive::settings::EnvSettings, d: &gshank_statement::Deploy| release_matches_as(e, d, me);
        let mode = |p: &Path, m: u32| std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
        // The matching folder, with a matching manifest, is accepted once sealed.
        write_m(&folder("v39"), "v39", COMMIT);
        mode(&e.app_dir, 0o755);
        mode(&e.app_dir.join("releases"), 0o755);
        assert!(release_matches(&e, &deploy("v39", COMMIT)).is_err(), "not sealed yet");
        mode(&folder("v39").join(gshank_receive::helper::MANIFEST), 0o444);
        mode(&folder("v39"), 0o555);
        assert!(release_matches(&e, &deploy("v39", COMMIT)).is_ok());
        mode(&folder("v39"), 0o755);
        // A missing folder is refused.
        assert!(release_matches(&e, &deploy("v40", COMMIT)).is_err(), "a missing folder");
        // A link in the folder's place is refused.
        let real = d.path().join("elsewhere");
        write_m(&real, "v41", COMMIT);
        std::os::unix::fs::symlink(&real, folder("v41")).unwrap();
        assert!(release_matches(&e, &deploy("v41", COMMIT)).is_err(), "a link in the folder's place");
        // A manifest naming another release, or another commit, is refused.
        write_m(&folder("v42"), "v99", COMMIT);
        assert!(release_matches(&e, &deploy("v42", COMMIT)).is_err(), "a manifest naming another release");
        write_m(&folder("v43"), "v43", "ffffffffffffffffffffffffffffffffffffffff");
        assert!(release_matches(&e, &deploy("v43", COMMIT)).is_err(), "a manifest naming another commit");
    }
}
