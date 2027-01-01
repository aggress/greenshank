//! Tests for task t28: signature checks on downloaded files (deploy-model §2
//! "Fetched"). `[[release.fetch]]` may name upstream's GPG-signed checksums file and the
//! key (by name) in the server's own settings that signed it.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use gshank_server::build::{Action, Direct, Dirs, Job, JobResult, Runner, TestSettings, release_build};
use gshank_server::signed::{checksum_hash, verify_signature};

/// The fake downloaded file and its name in upstream's checksums file (last part of the url).
const FILE: &[u8] = b"FAKE";
const SHA: &str = "a152d9568d84788386ed06560799f7b0f2220051af3399d2aa78862c556eabcb";
const NAME: &str = "authelia";
const URL: &str = "https://files.example/authelia";

// --- gshank.toml and server.toml parsing ---------------------------------------------------

fn signed_toml(extra: &str) -> String {
    format!("[release]\nbinaries = [\"hello\"]\n\n[[release.fetch]]\nurl = \"{URL}\"\nsha256 = \"{SHA}\"\nto = \"etc/authelia\"\n{extra}")
}

#[test]
fn the_three_signature_fields_are_all_or_none() {
    let c = gshank_core::config::Config::parse(&signed_toml(
        "checksums_url = \"https://files.example/checksums\"\nchecksums_sig_url = \"https://files.example/checksums.sig\"\nsigned_by = \"authelia\"\n",
    ))
    .expect("all three");
    let e = &c.release.fetch[0];
    assert_eq!(e.signed_by.as_deref(), Some("authelia"));
    assert_eq!(e.checksums_url.as_deref(), Some("https://files.example/checksums"));
    assert_eq!(e.checksums_sig_url.as_deref(), Some("https://files.example/checksums.sig"));
    // Any one or two of the three is refused, with the field names named.
    for extra in [
        "checksums_url = \"https://files.example/checksums\"\n",
        "checksums_sig_url = \"https://files.example/checksums.sig\"\n",
        "signed_by = \"authelia\"\n",
        "checksums_url = \"https://files.example/checksums\"\nchecksums_sig_url = \"https://files.example/checksums.sig\"\n",
        "checksums_url = \"https://files.example/checksums\"\nsigned_by = \"authelia\"\n",
        "checksums_sig_url = \"https://files.example/checksums.sig\"\nsigned_by = \"authelia\"\n",
    ] {
        let e = gshank_core::config::Config::parse(&signed_toml(extra)).unwrap_err();
        assert!(format!("{e:#}").contains("all three"), "{extra} {e:#}");
    }
    // The checksums URLs go through the same shape checks as url: https only, no IPs.
    let e = gshank_core::config::Config::parse(&signed_toml(
        "checksums_url = \"http://files.example/checksums\"\nchecksums_sig_url = \"https://files.example/checksums.sig\"\nsigned_by = \"authelia\"\n",
    ))
    .err()
    .unwrap();
    assert!(format!("{e:#}").contains("https"), "{e:#}");
    let e = gshank_core::config::Config::parse(&signed_toml(
        "checksums_url = \"https://127.0.0.1/checksums\"\nchecksums_sig_url = \"https://files.example/checksums.sig\"\nsigned_by = \"authelia\"\n",
    ))
    .err()
    .unwrap();
    assert!(format!("{e:#}").contains("IP address"), "{e:#}");
    // The key name is a plain name, not a path (the server owns the path).
    let e = gshank_core::config::Config::parse(&signed_toml(
        "checksums_url = \"https://files.example/checksums\"\nchecksums_sig_url = \"https://files.example/checksums.sig\"\nsigned_by = \"/etc/keys/gpg\"\n",
    ))
    .err()
    .unwrap();
    assert!(format!("{e:#}").contains("signed_by"), "{e:#}");
}

#[test]
fn the_server_refuses_a_fetch_key_that_is_not_an_absolute_path() {
    let base = "socket = \"/s.sock\"\ndb = \"/s.db\"\nartifacts = \"/a\"\nusers = { alice = \"owner\" }\n";
    let b = "[build]\nmirrors = \"/m\"\nbuilds = \"/b\"\nsteps = \"/s\"\ncargo_home = \"/c\"\ntoolchain = \"/t\"\nresults = \"/r\"\n";
    assert!(gshank_server::config::Config::parse(&format!("{base}{b}fetch_keys = {{ authelia = \"/etc/greenshank/keys/authelia.gpg\" }}\n")).is_ok());
    let e = gshank_server::config::Config::parse(&format!("{base}{b}fetch_keys = {{ authelia = \"keys/authelia.gpg\" }}\n")).err().unwrap();
    assert!(format!("{e:#}").contains("absolute") && format!("{e:#}").contains("authelia"), "{e:#}");
    let e = gshank_server::config::Config::parse(&format!("{base}{b}fetch_keys = {{ \"bad name!\" = \"/etc/k\" }}\n")).err().unwrap();
    assert!(format!("{e:#}").contains("fetch key name"), "{e:#}");
}

// --- The checksums file itself --------------------------------------------------------------

#[test]
fn the_checksums_entry_is_found_in_every_sha256sum_form_and_refused_when_ambiguous() {
    let two_space = format!("{SHA}  {NAME}\n");
    assert_eq!(checksum_hash(&two_space, NAME).unwrap(), SHA);
    let starred = format!("{SHA} *{NAME}\n");
    assert_eq!(checksum_hash(&starred, NAME).unwrap(), SHA);
    let upper = SHA.to_uppercase();
    assert_eq!(checksum_hash(&format!("{upper}  {NAME}\n"), NAME).unwrap(), SHA, "the answer is lowercase");
    let other = format!("{}  other-file\n{SHA}  {NAME}\n", "b".repeat(64));
    assert_eq!(checksum_hash(&other, NAME).unwrap(), SHA);
    let missing = checksum_hash(&two_space, "nope").err().unwrap();
    assert!(format!("{missing:#}").contains("no entry for nope"), "{missing:#}");
    let twice = format!("{SHA}  {NAME}\n{}  {NAME}\n", "b".repeat(64));
    let twice = checksum_hash(&twice, NAME).err().unwrap();
    assert!(format!("{twice:#}").contains("more than once"), "{twice:#}");
}

// --- gpgv against an explicit keyring --------------------------------------------------------

/// A throwaway key, its exported keyring, and a keyring holding a *different* key, all in
/// `dir`. None when gpg is missing.
struct Keys {
    home: PathBuf,
    keyring: PathBuf,
    other: PathBuf,
    homes: tempfile::TempDir,
}

/// gpg-agent's sockets live in the gpg home when there is no /run/user (a release build), and
/// `S.gpg-agent.browser` under a build's long TMPDIR passed the 107-byte socket path limit
/// (v0.3.x builds 44-46). So the homes are in a short folder under /tmp, and their agents are
/// stopped before it goes.
impl Drop for Keys {
    fn drop(&mut self) {
        for h in ["home1", "home2"] {
            let _ = Command::new("gpgconf").arg("--homedir").arg(self.homes.path().join(h)).args(["--kill", "gpg-agent"]).output();
        }
    }
}

fn gpg_available() -> bool {
    matches!(Command::new("gpg").arg("--version").output(), Ok(o) if o.status.success())
}

fn gpg(args: &[&str], home: &Path) {
    // `--homedir` is only accepted as gpg's first argument.
    let o = Command::new("gpg").arg("--homedir").arg(home).args(args).output().expect("gpg");
    assert!(o.status.success(), "gpg {args:?}: {}", String::from_utf8_lossy(&o.stderr));
}

fn make_keys(dir: &Path) -> Option<Keys> {
    if !gpg_available() {
        eprintln!("gpg is not available; skipping the signature tests");
        return None;
    }
    let mut k = None;
    let t = tempfile::tempdir_in(dir).unwrap();
    let t = t.keep();
    let homes = tempfile::Builder::new().prefix("g").tempdir_in("/tmp").unwrap();
    let mut homes = Some(homes);
    for i in [1, 2] {
        let home = homes.as_ref().unwrap().path().join(format!("home{i}"));
        std::fs::create_dir_all(&home).unwrap();
        let mut p = std::fs::metadata(&home).unwrap().permissions();
        p.set_mode(0o700);
        std::fs::set_permissions(&home, p).unwrap();
        std::fs::write(t.join(format!("kp{i}")), format!("Key-Type: RSA\nKey-Length: 2048\nName-Real: T28\nName-Email: k{i}@t28.test\nExpire-Date: 0\n%no-protection\n%commit\n"))
            .unwrap();
        gpg(&["--batch", "--gen-key", &t.join(format!("kp{i}")).display().to_string()], &home);
        let keyring = t.join(format!("key{i}.gpg"));
        let o = Command::new("gpg").arg("--homedir").arg(&home).args(["--export"]).output().unwrap();
        assert!(o.status.success());
        std::fs::write(&keyring, &o.stdout).unwrap();
        if i == 1 {
            k = Some((home.clone(), keyring));
        }
    }
    k.map(|(home, keyring)| Keys { home, keyring, other: t.join("key2.gpg"), homes: homes.take().unwrap() })
}

fn sign(dir: &Path, home: &Path, text: &str) -> (PathBuf, PathBuf) {
    let c = dir.join("checksums");
    std::fs::write(&c, text).unwrap();
    gpg(&["--batch", "--yes", "--detach-sign", &c.display().to_string()], home);
    (c, dir.join("checksums.sig"))
}

#[test]
fn gpgv_verifies_a_signature_only_with_the_right_keyring() {
    let t = tempfile::tempdir().unwrap();
    let Some(k) = make_keys(t.path()) else {
        return;
    };
    // The checksums file, signed by the throwaway key.
    let text = format!("{SHA}  {NAME}\n");
    let (chk, sig) = sign(t.path(), &k.home, &text);
    // Good: exit 0 and a VALIDSIG line.
    verify_signature(&k.keyring, &sig, &chk).expect("a good signature verifies");
    // Wrong key: the keyring does not hold the signing key.
    let e = verify_signature(&k.other, &sig, &chk).unwrap_err();
    assert!(format!("{e:#}").contains("gpgv"), "{e:#}");
    // Tampered: one byte changed after signing.
    let bad = t.path().join("checksums-bad");
    std::fs::write(&bad, format!("{}  {NAME}\n", "b".repeat(64))).unwrap();
    let e = verify_signature(&k.keyring, &sig, &bad).unwrap_err();
    assert!(format!("{e:#}").contains("gpgv"), "{e:#}");
}

// --- The whole fetch step through release_build ----------------------------------------------

fn git(dir: &Path, args: &[&str]) -> String {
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
    assert!(out.status.success(), "git {args:?}");
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

fn repo(root: &Path, toml: &str) -> (PathBuf, String) {
    let r = root.join("hello");
    std::fs::create_dir_all(r.join("src")).unwrap();
    std::fs::write(r.join("Cargo.toml"), "[workspace]\n[package]\nname = \"hello\"\nversion = \"0.1.0\"\nedition = \"2024\"\n").unwrap();
    std::fs::write(r.join("src/main.rs"), "fn main() {}\n").unwrap();
    std::fs::write(r.join("gshank.toml"), toml).unwrap();
    std::fs::write(r.join(".gitignore"), "target\n").unwrap();
    assert!(Command::new("cargo").arg("generate-lockfile").current_dir(&r).status().unwrap().success());
    git(&r, &["init", "-q", "-b", "main"]);
    git(&r, &["add", "-A"]);
    git(&r, &["commit", "-q", "-m", "v1"]);
    let c = git(&r, &["rev-parse", "HEAD"]);
    (r, c)
}

fn dirs(root: &Path, key: Option<&Path>) -> Dirs {
    let mut keys = std::collections::BTreeMap::new();
    if let Some(k) = key {
        keys.insert("authelia".to_string(), k.to_path_buf());
    }
    let d = Dirs {
        mirrors: root.join("mirrors"),
        builds: root.join("builds"),
        steps: root.join("steps"),
        results: root.join("results"),
        cargo_home: root.join("cargo"),
        toolchain: { PathBuf::from(env!("CARGO")).parent().unwrap().to_path_buf() },
        artifacts: root.join("artifacts"),
        deny: None,
        nextest: None,
        fetch_hosts: vec!["files.example".into()],
        fetch_max_mb: 200,
        fetch_keys: keys,
        repo_keys: None,
        zigbuild: None,
        zig: None,
        xwin: None,
        xwin_cache: None,
        win_zig: None,
    };
    for p in [&d.mirrors, &d.builds, &d.steps, &d.cargo_home, &d.artifacts] {
        std::fs::create_dir_all(p).unwrap();
    }
    d
}

/// The fake fetch job: writes `FILE` where the server asked, and — for a signed entry —
/// the prepared (text of the) checksums file and its signature beside it.
struct FakeFetch {
    checksums: String,
    sig: PathBuf,
}
impl Runner for FakeFetch {
    fn run(&self, d: &Dirs, tag: &str, job: &Job) -> anyhow::Result<JobResult> {
        let dir = &d.job(tag);
        if let Action::Fetch { dest, signed, .. } = &job.action {
            std::fs::create_dir_all(dir)?;
            std::fs::create_dir_all(dest.parent().unwrap())?;
            if let Some(s) = signed {
                std::fs::write(&s.checksums_dest, &self.checksums)?;
                std::fs::copy(&self.sig, &s.sig_dest)?;
            }
            std::fs::write(dest, FILE)?;
            return Ok(JobResult { ok: true, timed_out: false, records: vec![] });
        }
        Direct.run(d, tag, job)
    }
}

fn signed_toml_full() -> String {
    format!(
        "[release]\nbinaries = [\"hello\"]\n\n[[release.fetch]]\nurl = \"{URL}\"\nsha256 = \"{SHA}\"\nto = \"etc/authelia\"\nchecksums_url = \"https://files.example/checksums\"\nchecksums_sig_url = \"https://files.example/checksums.sig\"\nsigned_by = \"authelia\"\n"
    )
}

#[test]
fn a_release_that_asks_for_a_key_the_server_does_not_have_is_refused() {
    let t = tempfile::tempdir().unwrap();
    let (repo, commit) = repo(t.path(), &signed_toml_full());
    let d = dirs(t.path(), None);
    let e =
        release_build(&FakeFetch { checksums: String::new(), sig: PathBuf::new() }, &d, 1, "hello", &repo.display().to_string(), &commit, "v1", &TestSettings::default(), |_| {})
            .err()
            .expect("refused");
    let m = format!("{e:#}");
    assert!(m.contains("asks for key authelia") && m.contains("no key by that name"), "{m}");
}

#[test]
fn a_signed_fetch_is_verified_by_the_server_and_recorded() {
    let t = tempfile::tempdir().unwrap();
    let Some(k) = make_keys(t.path()) else {
        return;
    };
    let (repo, commit) = repo(t.path(), &signed_toml_full());
    let (chk, sig) = sign(t.path(), &k.home, &format!("{SHA}  {NAME}\n"));
    let d = dirs(t.path(), Some(&k.keyring));
    let b = release_build(
        &FakeFetch { checksums: std::fs::read_to_string(&chk).unwrap(), sig: sig.clone() },
        &d,
        1,
        "hello",
        &repo.display().to_string(),
        &commit,
        "v1",
        &TestSettings::default(),
        |_| {},
    )
    .expect("a good signature passes");
    assert_eq!(b.fetch.len(), 1);
    assert_eq!(b.fetch[0].signed_by.as_deref(), Some("authelia"), "the record names the key");
    // Wrong key: the server's keyring holds a different key.
    let mut d = dirs(t.path(), None);
    d.fetch_keys.insert("authelia".to_string(), k.other.clone());
    let e = release_build(
        &FakeFetch { checksums: std::fs::read_to_string(&chk).unwrap(), sig: sig.clone() },
        &d,
        1,
        "hello",
        &repo.display().to_string(),
        &commit,
        "v1",
        &TestSettings::default(),
        |_| {},
    )
    .err()
    .expect("refused");
    let m = format!("{e:#}");
    assert!(m.contains("signature is not valid") && m.contains("authelia") && m.contains("etc/authelia"), "{m}");
    // Tampered: the checksums file signs fine but gives the file a hash the release does
    // not pin — a repo pin that upstream does not sign is refused.
    let (chk, sig) = sign(t.path(), &k.home, &format!("{}  {NAME}\n", "b".repeat(64)));
    let d = dirs(t.path(), Some(&k.keyring));
    let e = release_build(
        &FakeFetch { checksums: std::fs::read_to_string(&chk).unwrap(), sig: sig.clone() },
        &d,
        1,
        "hello",
        &repo.display().to_string(),
        &commit,
        "v1",
        &TestSettings::default(),
        |_| {},
    )
    .err()
    .expect("refused");
    let m = format!("{e:#}");
    assert!(m.contains("the release pins") && m.contains("etc/authelia"), "{m}");
}
