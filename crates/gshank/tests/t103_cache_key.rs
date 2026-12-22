//! t103 (design §1, "The cache key"): `gshank --version` carries the build identity, and
//! the run record stores the cache key — `steps_hash` and `gshank_build` — which
//! `gshank show --json` includes.

use std::path::Path;
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_gshank");

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@t")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@t")
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}

fn run(repo: &Path, home: &Path, args: &[&str]) -> (i32, String) {
    let out = Command::new(BIN)
        .args(args)
        .current_dir(repo)
        .env("GSHANK_HOME", home)
        .env("GSHANK_CONFIG_DIR", std::path::Path::new(home).join("no-config"))
        .env_remove("SSH_AUTH_SOCK")
        .output()
        .unwrap();
    (out.status.code().unwrap(), String::from_utf8_lossy(&out.stdout).to_string())
}

/// `run`, with `RUSTUP_TOOLCHAIN` set to `toolchain`, or removed when `None` — so the
/// result never depends on the caller's environment.
fn run_t(repo: &Path, home: &Path, toolchain: Option<&str>, args: &[&str]) -> (i32, String) {
    let mut c = Command::new(BIN);
    c.args(args).current_dir(repo).env("GSHANK_HOME", home).env("GSHANK_CONFIG_DIR", std::path::Path::new(home).join("no-config")).env_remove("SSH_AUTH_SOCK");
    match toolchain {
        Some(v) => c.env("RUSTUP_TOOLCHAIN", v),
        None => c.env_remove("RUSTUP_TOOLCHAIN"),
    };
    let out = c.output().unwrap();
    (out.status.code().unwrap(), String::from_utf8_lossy(&out.stdout).to_string())
}

#[test]
fn the_version_line_carries_the_build() {
    let (code, out) = run(Path::new("."), Path::new("."), &["--version"]);
    assert_eq!(code, 0);
    let line = out.trim();
    assert!(line.starts_with("gshank "), "{line}");
    assert!(line.contains("(release ") && line.contains(", commit ") && line.ends_with(')'), "{line}");
    // A build given its commit (a release build, or a sandboxed check, which sets
    // GSHANK_RELEASE and GSHANK_COMMIT for build scripts) names it; this test is compiled with
    // the same environment as the binary.
    if let (Some(release), Some(commit)) = (option_env!("GSHANK_RELEASE"), option_env!("GSHANK_COMMIT")) {
        assert_eq!(line, format!("gshank {} (release {release}, commit {commit})", env!("CARGO_PKG_VERSION")));
        return;
    }
    // Local builds (no GSHANK_RELEASE / GSHANK_COMMIT at compile time) are named by the
    // binary's own hash.
    let prefix = format!("gshank {} (release dev, commit unknown, build exe-", env!("CARGO_PKG_VERSION"));
    let hex = line.strip_prefix(&prefix).and_then(|r| r.strip_suffix(')')).unwrap_or_else(|| panic!("{line}"));
    assert!(hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)), "{line}");
}

#[test]
fn the_record_stores_the_cache_key() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    git(&repo, &["init", "-q", "-b", "main"]);
    let toml = "[project]\nname = \"t103\"\n\n[build]\nsteps = [\n  { run = \"true\", env = { B = \"2\", A = \"1\" }, timeout = 60 },\n]\n";
    std::fs::write(repo.join("gshank.toml"), toml).unwrap();
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-q", "-m", "init"]);

    let (code, out) = run_t(&repo, &home, None, &["check", "--wait", "--timeout", "120", "--json"]);
    assert_eq!(code, 0, "{out}");
    let id = serde_json::from_str::<serde_json::Value>(&out).unwrap()["id"].as_str().unwrap().to_string();

    // The run's record (what `gshank show --json` prints while the run is not yet final)
    // stores the cache key; a final `show --json` is exactly the saved summary.
    let rec: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(home.join("runs").join(&id).join("run.json")).unwrap()).unwrap();
    // The key is the hash of the resolved steps, worked out here with gshank-core itself.
    let config = gshank_core::Config::parse(toml).unwrap();
    let want = gshank_core::steps_hash(&config.steps);
    assert_eq!(rec["steps_hash"], want, "{rec}");
    assert_eq!(want.len(), 64);
    assert!(want.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
    // A local build has no commit, so the binary's hash names it: a pass from another build
    // of gshank never counts as this one's. A build given its commit is named by it.
    match option_env!("GSHANK_COMMIT") {
        Some(commit) => assert_eq!(rec["gshank_build"], commit, "{rec}"),
        None => assert!(rec["gshank_build"].as_str().is_some_and(|b| b.starts_with("exe-") && b.len() == 68), "{rec}"),
    }
}

/// A step sees `RUSTUP_TOOLCHAIN` when it is set (runner.rs's allowlist), and it overrides
/// the committed `rust-toolchain.toml`: a pass made with another toolchain must not count
/// as a cache hit, so the toolchain is part of the key the record stores.
#[test]
fn the_toolchain_is_part_of_the_cache_key() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    git(&repo, &["init", "-q", "-b", "main"]);
    let toml = "[project]\nname = \"t103\"\n\n[build]\nsteps = [{ run = \"true\" }]\n";
    std::fs::write(repo.join("gshank.toml"), toml).unwrap();
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-q", "-m", "init"]);

    let run_hash = |toolchain: Option<&str>| -> String {
        let (code, out) = run_t(&repo, &home, toolchain, &["check", "--wait", "--timeout", "120", "--json"]);
        assert_eq!(code, 0, "{out}");
        let id = serde_json::from_str::<serde_json::Value>(&out).unwrap()["id"].as_str().unwrap().to_string();
        let rec: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(home.join("runs").join(&id).join("run.json")).unwrap()).unwrap();
        rec["steps_hash"].as_str().unwrap().to_string()
    };

    let with_toolchain = run_hash(Some("stable"));
    let without = run_hash(None);
    let config = gshank_core::Config::parse(toml).unwrap();
    let plain = gshank_core::steps_hash(&config.steps);
    assert_eq!(without, plain, "with no RUSTUP_TOOLCHAIN the key is the plain steps_hash");
    assert_ne!(with_toolchain, without, "the same check under another toolchain gets a different key");
    assert_eq!(with_toolchain, gshank_core::cache_hash(&config.steps, Some("stable")));
}
