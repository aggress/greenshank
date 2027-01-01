//! Task t27: aarch64 releases for mon1 — the release's `target`, the server's
//! cross tools, the zigbuild command line, the wrong-architecture refusal, and the refusal
//! of an aarch64 release a server without the cross tools.

use std::path::{Path, PathBuf};
use std::process::Command;

use gshank_core::config::{Config as RepoConfig, TARGET_AARCH64, TARGET_X86_64};
use gshank_server::build::{Direct, Dirs, TestSettings, build_argv, release_build};
use gshank_server::config::Config as ServerConfig;
use gshank_server::package::{Contents, MACHINE_AARCH64, MACHINE_X86_64, elf_machine, package};

/// A fake 64-byte 64-bit ELF header with `e_machine` = `machine` (offset 18, LE u16).
fn fake_elf(machine: u16) -> Vec<u8> {
    let mut h = vec![0u8; 64];
    h[0..4].copy_from_slice(b"\x7fELF");
    h[4] = 2; // 64-bit
    h[18..20].copy_from_slice(&machine.to_le_bytes());
    h
}

#[test]
fn a_release_may_name_its_build_target() {
    for t in [TARGET_X86_64, TARGET_AARCH64] {
        let c = RepoConfig::parse(&format!("[release]\nbinaries = [\"hello\"]\ntarget = \"{t}\"\n")).unwrap();
        assert_eq!(c.release.target.as_deref(), Some(t), "{t}");
    }
    // No target means the server's own architecture.
    assert_eq!(RepoConfig::parse("[release]\nbinaries = [\"hello\"]\n").unwrap().release.target, None);
}

#[test]
fn an_unlisted_release_target_is_refused_at_parse() {
    for bad in ["x86_64-unknown-linux-musl", "aarch64-unknown-linux-gnu", "aarch64-unknown-linux-gnu.2.35", "AARCH64-UNKNOWN-LINUX-GNU.2.36"] {
        let e = RepoConfig::parse(&format!("[release]\ntarget = \"{bad}\"\n")).unwrap_err().to_string();
        assert!(e.contains(&format!("target = {bad:?}")) && e.contains(TARGET_X86_64) && e.contains(TARGET_AARCH64), "{bad}: {e}");
    }
}

fn server_toml(build: &str) -> String {
    format!(
        "socket = \"/s.sock\"\ndb = \"/s.db\"\nartifacts = \"/a\"\nusers = {{ alice = \"owner\" }}\n[build]\nmirrors = \"/m\"\nbuilds = \"/b\"\nsteps = \"/s\"\ncargo_home = \"/c\"\ntoolchain = \"/t\"\nresults = \"/r\"\n{build}"
    )
}

#[test]
fn the_server_config_holds_the_cross_tools() {
    let c = ServerConfig::parse(&server_toml("zigbuild = \"/opt/zig/cargo-zigbuild\"\nzig = \"/opt/zig/zig\"\n")).unwrap();
    let b = c.build.unwrap();
    assert_eq!(b.zigbuild.as_deref(), Some(Path::new("/opt/zig/cargo-zigbuild")));
    assert_eq!(b.zig.as_deref(), Some(Path::new("/opt/zig/zig")));
    // Each tool on its own is refused (one without the other is a half-setup)...
    for one in ["zigbuild = \"/opt/zig/cargo-zigbuild\"\n", "zig = \"/opt/zig/zig\"\n"] {
        let e = ServerConfig::parse(&server_toml(one)).unwrap_err().to_string();
        assert!(e.contains("both zigbuild and zig"), "{one}: {e}");
    }
    // ... and so is a relative path, which would be found inside the repo being built.
    let e = ServerConfig::parse(&server_toml("zigbuild = \"zig/cargo-zigbuild\"\nzig = \"/opt/zig/zig\"\n")).unwrap_err().to_string();
    assert!(e.contains("absolute"), "{e}");
    // No cross keys at all: still valid, just no cross builds.
    assert!(ServerConfig::parse(&server_toml("")).unwrap().build.as_ref().unwrap().zig.is_none());
}

#[test]
fn elf_machine_reads_the_header() {
    assert_eq!(elf_machine(&fake_elf(MACHINE_AARCH64)), Some(MACHINE_AARCH64));
    assert_eq!(elf_machine(&fake_elf(MACHINE_X86_64)), Some(MACHINE_X86_64));
    assert_eq!(elf_machine(b"#!/bin/sh\necho hi\n"), None, "a script has no machine");
    assert_eq!(elf_machine(&fake_elf(MACHINE_AARCH64)[..10]), None, "too short");
    let mut h32 = fake_elf(MACHINE_X86_64);
    h32[4] = 1; // 32-bit
    assert_eq!(elf_machine(&h32), None);
}

#[test]
fn a_release_of_the_wrong_architecture_is_refused() {
    let d = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(d.path().join("src")).unwrap();
    let t = d.path().join("target");
    std::fs::create_dir_all(t.join("release")).unwrap();
    let src = d.path().join("src");
    // A real x86-64 binary passes for the native target...
    std::fs::copy("/usr/bin/true", t.join("release/ok")).unwrap();
    let ok = vec!["ok".to_string()];
    package(&src, &t, &Contents { binaries: &ok, include: &[], declared: None, fetched: &[], root: &[], machine: MACHINE_X86_64, max_glibc: None }).unwrap();
    // ...is refused for an aarch64 release...
    let e = package(&src, &t, &Contents { binaries: &ok, include: &[], declared: None, fetched: &[], root: &[], machine: MACHINE_AARCH64, max_glibc: Some((2, 36)) })
        .err()
        .unwrap()
        .to_string();
    assert!(e.contains("wrong architecture") && e.contains("ok") && e.contains("183"), "{e}");
    // ...just as a fake aarch64 header is refused for the native one.
    std::fs::write(t.join("release/wrong"), fake_elf(MACHINE_AARCH64)).unwrap();
    let wrong = vec!["wrong".to_string()];
    let e = package(&src, &t, &Contents { binaries: &wrong, include: &[], declared: None, fetched: &[], root: &[], machine: MACHINE_X86_64, max_glibc: None })
        .err()
        .unwrap()
        .to_string();
    assert!(e.contains("wrong architecture") && e.contains("wrong") && e.contains("62"), "{e}");
    // A non-ELF file (a script) has no machine and passes either.
    std::fs::write(t.join("release/script"), "#!/bin/sh\necho hi\n").unwrap();
    let script = vec!["script".to_string()];
    for m in [MACHINE_X86_64, MACHINE_AARCH64] {
        package(&src, &t, &Contents { binaries: &script, include: &[], declared: None, fetched: &[], root: &[], machine: m, max_glibc: None }).unwrap();
    }
}

#[test]
fn the_build_command_line_depends_on_the_target() {
    let vendor = Path::new("/build/vendor");
    let tdir = Path::new("/build/target");
    // aarch64: cargo-zigbuild, with the glibc version on the triple.
    let aarch = build_argv(TARGET_AARCH64, "/opt/rust/bin/cargo", Some(Path::new("/opt/zig/cargo-zigbuild")), vendor, tdir);
    assert_eq!(aarch[..7], ["/opt/zig/cargo-zigbuild", "zigbuild", "--release", "--locked", "--offline", "--target", TARGET_AARCH64]);
    // Native: the toolchain's plain cargo build, with no --target at all.
    let native = build_argv(TARGET_X86_64, "/opt/rust/bin/cargo", None, vendor, tdir);
    assert_eq!(native[..5], ["/opt/rust/bin/cargo", "build", "--release", "--locked", "--offline"]);
    assert!(!native.iter().any(|a| a == "zigbuild" || a == "--target"));
    // Both pin the vendored crates and build into the given target dir.
    for v in [&aarch, &native] {
        assert!(v.iter().any(|a| a == r#"source.gshank-vendored.directory="/build/vendor""#), "{v:?}");
        assert!(v.iter().any(|a| a == r#"build.target-dir="/build/target""#), "{v:?}");
    }
}

/// The pieces of a release build, as t13's acceptance test lays them out.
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

/// A one-binary crate whose gshank.toml names `target` in its [release] section.
fn repo(root: &Path, target: Option<&str>) -> (PathBuf, String) {
    let r = root.join("hello");
    std::fs::create_dir_all(r.join("src")).unwrap();
    std::fs::create_dir_all(r.join("deploy")).unwrap();
    std::fs::write(r.join("Cargo.toml"), "[workspace]\n[package]\nname = \"hello\"\nversion = \"0.1.0\"\nedition = \"2024\"\n").unwrap();
    std::fs::write(r.join("src/main.rs"), "fn main() {}\n").unwrap();
    std::fs::write(r.join("deploy/health.sh"), "echo ok\n").unwrap();
    let gshank = match target {
        Some(t) => format!("[release]\nbinaries = [\"hello\"]\ntarget = \"{t}\"\n"),
        None => "[release]\nbinaries = [\"hello\"]\n".into(),
    };
    std::fs::write(r.join("gshank.toml"), gshank).unwrap();
    std::fs::write(r.join(".gitignore"), "target\n").unwrap();
    assert!(Command::new("cargo").arg("generate-lockfile").current_dir(&r).status().unwrap().success());
    git(&r, &["init", "-q", "-b", "main"]);
    git(&r, &["add", "-A"]);
    git(&r, &["commit", "-q", "-m", "v1"]);
    let commit = git(&r, &["rev-parse", "HEAD"]);
    (r, commit)
}

fn toolchain() -> PathBuf {
    PathBuf::from(env!("CARGO")).parent().unwrap().to_path_buf()
}

fn dirs(root: &Path, zigbuild: Option<PathBuf>, zig: Option<PathBuf>) -> Dirs {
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
        zigbuild,
        zig,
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
fn an_aarch64_release_without_the_cross_tools_is_refused() {
    let t = tempfile::tempdir().unwrap();
    let (repo, commit) = repo(t.path(), Some(TARGET_AARCH64));
    let d = dirs(t.path(), None, None);
    let e = release_build(&Direct, &d, 1, "hello", &repo.display().to_string(), &commit, "v1", &TestSettings::default(), |_| {}).err().unwrap();
    let msg = format!("{e:#}");
    assert!(msg.contains("this release builds for aarch64; set [build] zigbuild and zig in server.toml"), "{msg}");
}

/// A cross build end to end, with a fake `cargo-zigbuild`: it writes the binary where an
/// aarch64 build puts it, and the pipeline must take it from there, skip the tests, and
/// publish the artifact.
#[test]
fn an_aarch64_release_builds_with_zigbuild_and_skips_the_tests() {
    use std::os::unix::fs::PermissionsExt;
    let t = tempfile::tempdir().unwrap();
    // The fake cargo-zigbuild: reads its build.target-dir and writes the "binary" (a
    // script, so no architecture and no glibc to match) under the aarch64 triple.
    let zig_dir = t.path().join("zig");
    std::fs::create_dir_all(&zig_dir).unwrap();
    let zigbuild = zig_dir.join("cargo-zigbuild");
    let zig = zig_dir.join("zig");
    std::fs::write(
        &zigbuild,
        "#!/bin/sh\nfor a in \"$@\"; do case \"$a\" in \"build.target-dir=\"*) d=${a#*=};; esac; done\n\nd=${d%\\\"}\nd=${d#\\\"}\nmkdir -p \"$d/aarch64-unknown-linux-gnu/release\"\nprintf '#!/bin/sh\\necho cross-hello\\n' > \"$d/aarch64-unknown-linux-gnu/release/hello\"\n",
    )
    .unwrap();
    std::fs::write(&zig, "#!/bin/sh\nexit 0\n").unwrap();
    for p in [&zigbuild, &zig] {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let (repo, commit) = repo(t.path(), Some(TARGET_AARCH64));
    let d = dirs(t.path(), Some(zigbuild), Some(zig));
    let mut lines = vec![];
    let b = release_build(&Direct, &d, 1, "hello", &repo.display().to_string(), &commit, "v1", &TestSettings::default(), |l| lines.push(l.to_string()))
        .unwrap_or_else(|e| panic!("{e:#}\n{lines:?}"));
    // The artifact is stored, and the build log says the tests were skipped, why, and
    // where they belong.
    assert!(d.artifacts.join(format!("{}.tar.zst", b.artifact.trim_start_matches("blake3:"))).exists());
    assert!(lines.iter().any(|l| l == "tests skipped: built for aarch64; run them on the machine or in a VM"), "{lines:?}");
    // The tests step itself never ran.
    assert!(!lines.iter().any(|l| l == "test (gshank-build, no network): passed"), "{lines:?}");
    assert!(std::fs::read_dir(&d.builds).unwrap().count() == 0, "build folders cleaned up");
}
