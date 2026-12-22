//! The world the browser tests run against: the real approval
//! page on a temp unix socket, with finished builds and a deployment waiting for approval, and
//! a test machine that reports its status and records any deploy it is sent. Nothing outside
//! its temp folder is touched. `tests/ui/run.sh` starts it; it prints one JSON line (the web
//! socket, the waiting deployment's id, a one-time passkey code, the deploy record file) and
//! runs until its stdin closes.
//!
//!   cargo run -p gshank-server --example ui_world -- routine|root [key] [rootstep|rootflow]
//!
//! `routine` ships app files only; `root` also changes a root-run unit and has a release
//! note. `key` registers a placeholder passkey, so the page shows Approve (it can sign
//! nothing); without it the one-time code registers the first passkey. `rootstep` adds a
//! root step waiting for approval with long real names, for a look; `rootflow` one
//! in the world's own repo, so approving it makes a real bundle (recorded, not run).

#[path = "../tests/common/ui_world.rs"]
mod ui_world;

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;

use ui_world::{Cfg, RootStepCfg, world};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let usage = || -> ! {
        eprintln!("usage: ui_world routine|root [key] [rootstep|rootflow]");
        std::process::exit(64);
    };
    let root = match args.first().map(String::as_str) {
        Some("routine") => false,
        Some("root") => true,
        _ => usage(),
    };
    let (mut key, mut root_step) = (false, None);
    for a in &args[1..] {
        match a.as_str() {
            "key" => key = true,
            "rootstep" => root_step = Some(RootStepCfg::Look),
            "rootflow" => root_step = Some(RootStepCfg::Flow),
            _ => usage(),
        }
    }
    let dir = tempfile::tempdir().expect("a temp folder");
    let record = dir.path().join("deploys.jsonl");
    let notes: &'static [&'static str] = if root { &["Restarts take about 10 s"] } else { &[] };
    // The look worlds (key) also have a build still running, for the live log.
    let w = world(Cfg { root, notes, key, running: key, record: Some(record.clone()), root_step, ..Default::default() });
    // The look worlds also have a second project with a long name, one build and one finished
    // deploy, so the project filter on Builds and Deploys has something to cut.
    if key {
        use gshank_server::db;
        let c = db::open(&w._d.path().join("g.db")).expect("the world's db");
        let now = ui_world::now_ms();
        db::add_project(&c, "notes-archive-indexer", "git@x:notes-archive-indexer.git", now, "alice").unwrap();
        db::add_env(&c, &ui_world::env("notes-archive-indexer", "notes-archive-prod", false)).unwrap();
        let b = db::new_build(&c, "notes-archive-indexer", &"ab".repeat(20), "v12.40.3-indexer-rebuild", "alice", now).unwrap();
        db::finish_build(&c, b, true, Some(&format!("blake3:{}", "cd".repeat(32))), None, "ok", now).unwrap();
        let build = db::builds(&c, Some(b), 1).unwrap().remove(0);
        db::new_deployment(&c, "notes-archive-prod", &build, false, "finished", "alice", now).unwrap();
    }

    // The one-time passkey code, as `gshank passkey-code` asks for it (the owner, over the
    // CLI socket).
    let mut s = UnixStream::connect(&w.cli).expect("the CLI socket");
    write!(s, "POST /v1/passkey-code HTTP/1.1\r\nHost: g\r\nConnection: close\r\nContent-Length: 0\r\n\r\n").unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    let body = out.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or_default();
    let code = serde_json::from_str::<serde_json::Value>(body).ok().and_then(|v| v["code"].as_str().map(String::from)).unwrap_or_else(|| panic!("no passkey code: {out}"));

    println!("{}", serde_json::json!({ "web": w.web, "wait": w.wait, "root": w.root, "code": code, "record": record }));
    std::io::stdout().flush().unwrap();
    // Until stdin closes (`run.sh` holds it open), then drop the world and its temp folders.
    // Not on SIGTERM: the server catches that for its own shutdown.
    let _ = std::io::copy(&mut std::io::stdin(), &mut std::io::sink());
    drop(w);
}
