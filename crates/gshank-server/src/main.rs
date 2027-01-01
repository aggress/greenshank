//! `gshank-server [config]`: run Greenshank's server (default config
//! `/services/greenshank/server.toml`).
//! `gshank-server job <dir>`: run one build job; this is what the template units
//! `gshank-fetch@` and `gshank-build@` execute, as the build user.
//! `gshank-server build-host [build-host.toml]`: serve one build-host connection on stdin
//! (`gshank-buildhost@.service`).
//! `gshank-server ping-build-host [config]`: ask the `[build_host]` whether it answers.
//! `gshank-server db-copy <from> <to>`: copy the database while it may be in use, into a new
//! file in a new folder, and check the copy.
//! `gshank-server backup --to <root> [--keep N] [--config <path>]`: add one generation in
//! backup format 1 (see backup.rs).
//! `gshank-server restore --from <generation> [--check | --replace] [--config <path>]`.
//! `gshank-server demo [--port N]`: the web UI on example data at http://127.0.0.1:N, in a
//! temp folder removed on exit (src/demo.rs).

use std::path::PathBuf;

use gshank_server::{api, config::Config, peer};

fn main() -> anyhow::Result<()> {
    // Backups and restores run before any runtime: a rehearsal under app2's drill has 64
    // tasks in all, and a runtime starts a thread for each CPU.
    if matches!(std::env::args().nth(1).as_deref(), Some("backup" | "restore")) {
        return backup_main(std::env::args().skip(1).collect());
    }
    tokio::runtime::Runtime::new()?.block_on(run())
}

const USAGE: &str = "\
gshank-server: Greenshank's server (builds, deploys, the web UI and its API)

usage: gshank-server [<server.toml>]          run the server (default /services/greenshank/server.toml)
       gshank-server demo [--port N]          the web UI on example data at 127.0.0.1:N (default 8090)
       gshank-server check-config <server.toml>
       gshank-server build-host [<build-host.toml>]
       gshank-server ping-build-host [<server.toml>]
       gshank-server backup --to <root> [--keep N] [--config <path>]
       gshank-server restore --from <generation> [--check | --replace | --rehearse] [--config <path>]
       gshank-server db-copy <from> <to>
       gshank-server job <dir>                (run by the build unit, not by hand)
       gshank-server --version | --help";

async fn run() -> anyhow::Result<()> {
    if matches!(std::env::args().nth(1).as_deref(), Some("--help" | "-h" | "help")) {
        println!("{USAGE}");
        return Ok(());
    }
    if std::env::args().nth(1).as_deref() == Some("--version") {
        println!("gshank-server {} (release {}, commit {})", gshank_server::metrics::VERSION, gshank_server::metrics::RELEASE, gshank_server::metrics::COMMIT);
        return Ok(());
    }
    if std::env::args().nth(1).as_deref() == Some("demo") {
        let args: Vec<String> = std::env::args().skip(2).collect();
        return gshank_server::demo::run(&args).await;
    }
    if std::env::args().nth(1).as_deref() == Some("seal") {
        // Root's seal on a job step, from the job unit's ExecStartPre=+ and ExecStopPost=+.
        let args: Vec<String> = std::env::args().skip(2).collect();
        return match gshank_server::seal::main(&args) {
            Ok(code) => {
                if code != std::process::ExitCode::SUCCESS {
                    std::process::exit(1);
                }
                Ok(())
            }
            Err(e) => {
                eprintln!("gshank seal: {e:#}");
                std::process::exit(1);
            }
        };
    }
    if std::env::args().nth(1).as_deref() == Some("job") {
        let dir = std::env::args().nth(2).map(PathBuf::from).ok_or_else(|| anyhow::anyhow!("usage: gshank-server job <dir>"))?;
        // Under a unit (as a job user, not root's tests): only root's job/ for this step.
        let r = gshank_server::seal::check_job_dir(&dir).and_then(|()| gshank_server::build::run_job(&dir));
        // gshank's own errors (a timeout, a log it couldn't open) never reach the job's log:
        // print them, so they are not silent.
        if let Err(e) = &r {
            eprintln!("gshank job: {e:#}");
        }
        std::process::exit(gshank_server::build::job_exit_code(&r));
    }
    if std::env::args().nth(1).as_deref() == Some("build-host") {
        let path = std::env::args().nth(2).map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/services/greenshank/build-host.toml"));
        std::process::exit(gshank_server::buildhost::main(&path));
    }
    if std::env::args().nth(1).as_deref() == Some("check-config") {
        // Load and check a server.toml (every rule the server applies at start, [mesh] included)
        // and nothing else: no database, socket or network. Install scripts use it.
        let path = std::env::args().nth(2).map(PathBuf::from).ok_or_else(|| anyhow::anyhow!("usage: gshank-server check-config <server.toml>"))?;
        Config::load(&path)?;
        println!("{} loads", path.display());
        return Ok(());
    }
    if std::env::args().nth(1).as_deref() == Some("ping-build-host") {
        let path = std::env::args().nth(2).map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/services/greenshank/server.toml"));
        let h = Config::load(&path)?.build_host.ok_or_else(|| anyhow::anyhow!("{} has no [build_host]", path.display()))?;
        let host = gshank_server::buildhost::Ssh { connect: Box::new(gshank_server::buildhost::SshConnect(h)), artifacts: PathBuf::new(), line_key: None };
        let (version, building) = host.ping()?;
        println!("build host answers: {version}{}", if building { ", building" } else { ", idle" });
        return Ok(());
    }
    if std::env::args().nth(1).as_deref() == Some("db-copy") {
        let (Some(from), Some(to)) = (std::env::args().nth(2), std::env::args().nth(3)) else {
            anyhow::bail!("usage: gshank-server db-copy <from> <to>");
        };
        gshank_server::db::copy(std::path::Path::new(&from), std::path::Path::new(&to))?;
        println!("copied {from} to {to}: integrity_check ok");
        return Ok(());
    }
    let path = std::env::args().nth(1).map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/services/greenshank/server.toml"));
    let config = Config::load(&path)?;
    eprintln!("gshank-server: listening on {}", config.socket.display());
    api::serve(&config, peer::user_names()).await
}

/// `backup` and `restore`: their flags, then the work in `gshank_server::backup`.
fn backup_main(args: Vec<String>) -> anyhow::Result<()> {
    use gshank_server::backup;
    const USAGE: &str = "usage: gshank-server backup --to <root> [--keep N] [--config <path>]\n       gshank-server restore --from <generation> [--check | --replace] [--config <path>]\n       gshank-server restore --from <generation> --rehearse   (in $TMPDIR only)";
    let (cmd, rest) = args.split_first().ok_or_else(|| anyhow::anyhow!(USAGE))?;
    let (mut dir, mut keep, mut config, mut check, mut replace, mut rehearse) =
        (None, backup::DEFAULT_KEEP, PathBuf::from("/services/greenshank/server.toml"), false, false, false);
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        let mut val = || it.next().cloned().ok_or_else(|| anyhow::anyhow!("{a} needs a value\n{USAGE}"));
        match (cmd.as_str(), a.as_str()) {
            ("backup", "--to") | ("restore", "--from") => dir = Some(PathBuf::from(val()?)),
            ("backup", "--keep") => keep = val()?.parse().map_err(|_| anyhow::anyhow!("--keep takes a number"))?,
            (_, "--config") => config = PathBuf::from(val()?),
            ("restore", "--check") => check = true,
            ("restore", "--replace") => replace = true,
            ("restore", "--rehearse") => rehearse = true,
            _ => anyhow::bail!("unknown argument {a}\n{USAGE}"),
        }
    }
    let dir = dir.ok_or_else(|| anyhow::anyhow!(USAGE))?;
    anyhow::ensure!(!(check && replace), "--check and --replace don't go together");
    anyhow::ensure!(!rehearse || !(check || replace), "--rehearse goes alone");
    if rehearse {
        // Reads only the generation and writes only in $TMPDIR: no config is loaded, no user looked up.
        let r = backup::rehearse(&dir, &std::env::temp_dir())?;
        let served: Vec<String> = r.served.iter().map(|(t, n)| format!("{n} {t}")).collect();
        println!("{}: rehearsed (schema {}, {} rows; a throwaway server served {})", dir.display(), r.checked.schema, r.checked.rows, served.join(", "));
        return Ok(());
    }
    if cmd == "restore" && check {
        let c = backup::check(&dir, None)?;
        let clean = |v: &str| v.chars().filter(|c| !c.is_control()).collect::<String>();
        println!("{}: restorable (schema {}, {} rows; {} {})", dir.display(), c.schema, c.rows, clean(&c.manifest["project"]), clean(&c.manifest["version"]));
        return Ok(());
    }
    let cfg = Config::load(&config)?;
    if cmd == "backup" {
        let m = backup::backup(&cfg.db, &config, &dir, keep)?;
        println!("{}: written and checked ({} rows); pruned {}", m.generation.display(), m.rows, if m.pruned.is_empty() { "none".to_string() } else { m.pruned.join(", ") });
    } else {
        let c = backup::restore(&dir, &cfg.db, &cfg.socket, replace)?;
        println!(
            "{} restored to {} (schema {}, {} rows). The saved config is {}/server.toml: compare it with {} by hand.",
            dir.display(),
            cfg.db.display(),
            c.schema,
            c.rows,
            dir.display(),
            config.display()
        );
    }
    Ok(())
}
