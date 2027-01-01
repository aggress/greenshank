//! The receiver, run as the forced command of the build host's one ssh key on this machine:
//! `command="/services/greenshank-receive/bin/gshank-receive",restrict ssh-ed25519 …`.
//! The command (deploy, lock, unlock, status) comes from what the build host asked ssh to run.
//! Locally, `gshank-receive metrics` (from a timer) and `gshank-receive repair <env>`
//! (the operator, after fixing an env by hand) are also accepted.

use std::io::BufReader;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use gshank_receive::buildinfo;
use gshank_receive::serve::{Outcome, Paths, serve, write_report};

const ROOT: &str = "/services/greenshank-receive";

fn main() {
    let root = PathBuf::from(ROOT);
    let paths = Paths {
        waiting: root.join("waiting"),
        live_root: String::new(),
        settings: root.join("envs.toml"),
        state: root.join("state"),
        freeze: root.join("freeze"),
        incoming: root.join("incoming"),
        metrics: root.join("metrics/greenshank_receiver.prom"),
        helper: vec!["/usr/bin/sudo".into(), "-n".into(), format!("{ROOT}/bin/gshank-recv-helper")],
        run_dir: PathBuf::from("/run/gshank-apply"),
        root_requests: true,
        sealing: root.join("sealing"),
        root_steps_done: gshank_receive::rootstep::done_file(&root),
        seal_here: None,
    };
    // Over ssh, the command is what the build host asked for; locally (sudo -u, or the metrics
    // timer) it is the arguments. Anything that came over ssh can't run local-only commands.
    let remote = std::env::var_os("SSH_ORIGINAL_COMMAND").is_some() || std::env::var_os("SSH_CONNECTION").is_some();
    let command = match std::env::var("SSH_ORIGINAL_COMMAND") {
        Ok(c) => c,
        Err(_) => std::env::args().skip(1).collect::<Vec<_>>().join(" "),
    };
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let command = command.trim();
    if !remote && matches!(command, "--help" | "-h" | "help") {
        println!(
            "gshank-receive: Greenshank's receiver on a target machine\n\n\
             It runs as the forced command of the build host's ssh key in the receiver account's\n\
             authorized_keys, and answers the build host in JSON:\n\
             \x20 command=\"{ROOT}/bin/gshank-receive\",restrict ssh-ed25519 <the build host's key>\n\
             The build host asks it to deploy, lock, unlock, add-key, root-step or status.\n\n\
             Locally:\n\
             \x20 gshank-receive metrics         write its metrics file (run by a timer)\n\
             \x20 gshank-receive repair <env>    clear an env's repair mark after fixing it by hand\n\
             \x20 gshank-receive --version | --help"
        );
        return;
    }
    if command == "--version" {
        println!("gshank-receive {} (release {}, commit {})", buildinfo::VERSION, buildinfo::RELEASE, buildinfo::COMMIT);
        return;
    }
    let r = serve(&paths, command, &mut BufReader::new(std::io::stdin().lock()), now, remote);
    write_report(&mut std::io::stdout().lock(), &r);
    std::process::exit(match r.outcome {
        Outcome::Deployed
        | Outcome::Accepted
        | Outcome::Locked
        | Outcome::Unlocked
        | Outcome::Status
        | Outcome::Repaired
        | Outcome::Metrics
        | Outcome::Dropped
        | Outcome::KeyAdded
        | Outcome::RootStepWaiting => 0,
        Outcome::Refused => 1,
        Outcome::RolledBack | Outcome::LockedInPlace | Outcome::RollbackFailed => 2,
        Outcome::Stuck => 3,
    });
}
