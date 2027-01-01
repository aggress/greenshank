//! A Windows release runs its own test and build commands in
//! a writable copy of the tree, with the build's environment, and ships what they made.

use std::path::{Path, PathBuf};
use std::process::Command;

use gshank_core::config::{Config as RepoConfig, TARGET_WINDOWS};
use gshank_server::build::{Direct, Dirs, TestSettings, release_build};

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

const WIN: &str = "[release]\ntarget = \"x86_64-pc-windows-msvc\"\nbinaries = [\"hello.exe\"]\nbuild = [\"scripts/build\"]\n";

#[test]
fn a_windows_release_needs_a_build_command_and_only_it_may_have_one() {
    let c = RepoConfig::parse(&format!("{WIN}test = [\"scripts/test\", \"-q\"]\n")).unwrap();
    assert_eq!(c.release.target.as_deref(), Some(TARGET_WINDOWS));
    assert_eq!(c.release.build, ["scripts/build"]);
    assert_eq!(c.release.test, ["scripts/test", "-q"]);
    let bad = [
        ("[release]\ntarget = \"x86_64-pc-windows-msvc\"\nbinaries = [\"a.exe\"]\n", "[release] build is empty"),
        ("[release]\nbinaries = [\"a\"]\nbuild = [\"make\"]\n", "only for target"),
        ("[release]\nbinaries = [\"a\"]\ntest = [\"make\"]\n", "only for target"),
        ("[release]\ntarget = \"x86_64-pc-windows-msvc\"\nbuild = [\"/bin/sh\"]\n", "bare name or a relative path"),
        ("[release]\ntarget = \"x86_64-pc-windows-msvc\"\nbuild = [\"../x\"]\n", "bare name or a relative path"),
        ("[release]\ntarget = \"x86_64-pc-windows-msvc\"\nbuild = [\"./x\"]\n", "bare name or a relative path"),
        ("[release]\ntarget = \"x86_64-pc-windows-msvc\"\nbuild = [\"x\", \"\"]\n", "printable ASCII"),
    ];
    for (toml, want) in bad {
        let e = format!("{:#}", RepoConfig::parse(toml).unwrap_err());
        assert!(e.contains(want), "{toml}: {e}");
    }
}

#[test]
fn a_build_time_download_is_windows_only_and_a_bare_file_name() {
    let f = |extra: &str| format!("[[release.fetch]]\nurl = \"https://github.com/a/b.zip\"\nsha256 = \"{}\"\n{extra}", "a".repeat(64));
    let ok = RepoConfig::parse(&format!("{WIN}{}", f("to = \"b.zip\"\nwhen = \"build\"\n"))).unwrap();
    assert!(ok.release.fetch[0].at_build());
    // The same file may also ship, under the same name, as an ordinary fetch.
    RepoConfig::parse(&format!("{WIN}{}{}", f("to = \"b.zip\"\nwhen = \"build\"\n"), f("to = \"b.zip\"\n"))).unwrap();
    let bad = [
        (format!("[release]\nbinaries = [\"a\"]\n{}", f("to = \"b.zip\"\nwhen = \"build\"\n")), "only for target"),
        (format!("{WIN}{}", f("to = \"x/b.zip\"\nwhen = \"build\"\n")), "bare file name"),
        (format!("{WIN}{}", f("to = \"b.zip\"\nwhen = \"later\"\n")), "the only value is \"build\""),
        (format!("{WIN}{}", f(&format!("to = \"b.zip\"\nwhen = \"build\"\ngunzip_sha256 = \"{}\"\n", "b".repeat(64)))), "no signature or gunzip"),
        (format!("{WIN}{}{}", f("to = \"b.zip\"\nwhen = \"build\"\n"), f("to = \"b.zip\"\nwhen = \"build\"\n")), "two entries write to"),
    ];
    for (toml, want) in bad {
        let e = format!("{:#}", RepoConfig::parse(&toml).unwrap_err());
        assert!(e.contains(want), "{toml}: {e}");
    }
}

/// A crate whose own scripts stand in for app4's and app6's: `scripts/test` records
/// the environment it saw; `scripts/build` writes the "exe" and a generated model file.
fn repo(root: &Path) -> (PathBuf, String) {
    use std::os::unix::fs::PermissionsExt;
    let r = root.join("hello");
    std::fs::create_dir_all(r.join("src")).unwrap();
    std::fs::create_dir_all(r.join("scripts")).unwrap();
    std::fs::write(r.join("Cargo.toml"), "[workspace]\n[package]\nname = \"hello\"\nversion = \"0.1.0\"\nedition = \"2024\"\n").unwrap();
    std::fs::write(r.join("src/main.rs"), "fn main() {}\n").unwrap();
    std::fs::write(r.join("NOTICES.txt"), "notices\n").unwrap();
    std::fs::write(
        r.join("gshank.toml"),
        "[release]\ntarget = \"x86_64-pc-windows-msvc\"\nbinaries = [\"hello.exe\", \"fonts/a.ttf\"]\ninclude = [\"NOTICES.txt\", \"models/m.onnx\"]\nbuild = [\"scripts/build\", \"--release\"]\ntest = [\"scripts/test\"]\n",
    )
    .unwrap();
    // Each line: the variable, and whether it is set (never its value: the paths differ).
    std::fs::write(
        r.join("scripts/test"),
        "#!/bin/sh\nset -e\nfor v in DOWNLOADS CARGO_TARGET_DIR XWIN_CACHE_DIR CARGO_NET_OFFLINE GSHANK_RELEASE; do eval \"x=\\${$v-}\"; [ -n \"$x\" ] || { echo \"$v unset\"; exit 1; }; done\n[ \"$CARGO_NET_OFFLINE\" = true ]\ntouch tested\n",
    )
    .unwrap();
    std::fs::write(
        r.join("scripts/build"),
        "#!/bin/sh\nset -e\n[ \"$1\" = --release ]\n[ -e tested ]\nd=\"$CARGO_TARGET_DIR/x86_64-pc-windows-msvc/release\"\nmkdir -p \"$d\" models\nprintf 'MZ fake exe' > \"$d/hello.exe\"\nmkdir -p \"$d/fonts\"\nprintf 'font' > \"$d/fonts/a.ttf\"\n[ -f \"$XWIN_CACHE_DIR/xwin/DONE\" ] && [ -L \"$XWIN_CACHE_DIR/xwin/sdk\" ]\nprintf 'model' > models/m.onnx\n",
    )
    .unwrap();
    for s in ["scripts/test", "scripts/build"] {
        std::fs::set_permissions(r.join(s), std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    assert!(Command::new("cargo").arg("generate-lockfile").current_dir(&r).status().unwrap().success());
    git(&r, &["init", "-q", "-b", "main"]);
    git(&r, &["add", "-A"]);
    git(&r, &["commit", "-q", "-m", "v1"]);
    let commit = git(&r, &["rev-parse", "HEAD"]);
    (r, commit)
}

fn dirs(root: &Path, xwin: bool) -> Dirs {
    let d = Dirs {
        mirrors: root.join("mirrors"),
        builds: root.join("builds"),
        steps: root.join("steps"),
        results: root.join("results"),
        cargo_home: root.join("cargo"),
        toolchain: PathBuf::from(env!("CARGO")).parent().unwrap().to_path_buf(),
        artifacts: root.join("artifacts"),
        deny: None,
        nextest: None,
        fetch_hosts: vec![],
        fetch_max_mb: 200,
        fetch_keys: std::collections::BTreeMap::new(),
        repo_keys: None,
        zigbuild: None,
        zig: None,
        // A folder with cargo-xwin's DONE marker stands in for Microsoft's libraries (the
        // build host checks at start that the real one is root's).
        xwin: xwin.then(|| PathBuf::from("/usr/bin/cargo-xwin")),
        xwin_cache: xwin.then(|| {
            let c = root.join("xwin-root");
            for d in ["xwin/crt", "xwin/sdk"] {
                std::fs::create_dir_all(c.join(d)).unwrap();
            }
            std::fs::write(c.join("xwin/DONE"), "x86_64").unwrap();
            c
        }),
        win_zig: None,
    };
    for p in [&d.mirrors, &d.builds, &d.steps, &d.cargo_home, &d.artifacts] {
        std::fs::create_dir_all(p).unwrap();
    }
    d
}

#[test]
fn a_windows_release_without_the_windows_tools_is_refused() {
    let t = tempfile::tempdir().unwrap();
    let (repo, commit) = repo(t.path());
    let e = release_build(&Direct, &dirs(t.path(), false), 1, "hello", &repo.display().to_string(), &commit, "v1", &TestSettings::default(), |_| {}).err().unwrap();
    assert!(format!("{e:#}").contains("set [build] xwin and xwin_cache"), "{e:#}");
}

#[test]
fn a_windows_release_runs_its_own_commands_and_ships_what_they_made() {
    let t = tempfile::tempdir().unwrap();
    let (repo, commit) = repo(t.path());
    let d = dirs(t.path(), true);
    let mut lines = vec![];
    let b = release_build(&Direct, &d, 1, "hello", &repo.display().to_string(), &commit, "v1", &TestSettings::default(), |l| lines.push(l.to_string()))
        .unwrap_or_else(|e| panic!("{e:#}\n{lines:?}"));
    assert!(lines.iter().any(|l| l == "tests ran before the build (the release's own test command)"), "{lines:?}");
    let art = d.artifacts.join(format!("{}.tar.zst", b.artifact.trim_start_matches("blake3:")));
    let out = Command::new("tar").arg("--zstd").arg("-tf").arg(&art).output().unwrap();
    assert!(out.status.success());
    let list = String::from_utf8(out.stdout).unwrap();
    for f in ["bin/hello.exe", "bin/fonts/a.ttf", "NOTICES.txt", "models/m.onnx"] {
        assert!(list.lines().any(|l| l.trim_start_matches("./") == f), "{f} not in:\n{list}");
    }
    // The artifact's sha256 and each file's, read back from the stored copy.
    let bytes = std::fs::read(&art).unwrap();
    use sha2::Digest;
    let hex = |d: &[u8]| d.iter().map(|b| format!("{b:02x}")).collect::<String>();
    assert_eq!(b.sha256.as_deref(), Some(hex(&sha2::Sha256::digest(&bytes)).as_str()));
    let exe = b.files.iter().find(|f| f.path == "bin/hello.exe").unwrap_or_else(|| panic!("{:?}", b.files));
    assert_eq!((exe.sha256.as_str(), exe.size), (hex(&sha2::Sha256::digest(b"MZ fake exe")).as_str(), 11));
    assert_eq!(gshank_server::package::file_in(&bytes, "models/m.onnx").unwrap().as_deref(), Some(&b"model"[..]));
    assert_eq!(gshank_server::package::file_in(&bytes, "models/none").unwrap(), None);
    assert!(std::fs::read_dir(&d.builds).unwrap().count() == 0, "build folders cleaned up");

    // The whole release as one .zip, laid out as built under one folder, which a
    // standard reader (Python's zipfile, as Windows' own would) opens and checks.
    let max = gshank_server::package::FILE_MAX;
    let zip = gshank_server::package::zip_from(&bytes[..], &b.files, "hello-v1", max).unwrap();
    assert_eq!(zip, gshank_server::package::zip_from(&bytes[..], &b.files, "hello-v1", max).unwrap(), "the same build gives the same bytes");
    assert_eq!(zip.capacity(), zip.len(), "reserved exactly: one copy of the files in memory");
    assert_eq!(gshank_server::package::zip_top("hello", "v1.0."), "hello-v1.0");
    assert!(gshank_server::package::zip_refusal(&b.files, "hello-v1", max).is_none());
    let zp = t.path().join("hello.zip");
    std::fs::write(&zp, &zip).unwrap();
    let out = Command::new("python3")
        .args([
            "-I",
            "-c",
            "import sys, zipfile\nz = zipfile.ZipFile(sys.argv[1])\nassert z.testzip() is None\nfor i in z.infolist(): print(i.filename, i.file_size, z.read(i)[:2])",
        ])
        .arg(&zp)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let listed = String::from_utf8(out.stdout).unwrap();
    for want in ["hello-v1/bin/hello.exe 11 b'MZ'", "hello-v1/bin/fonts/a.ttf 4 ", "hello-v1/NOTICES.txt 8 ", "hello-v1/models/m.onnx 5 "] {
        assert!(listed.lines().any(|l| l.starts_with(want)), "{want} not in:\n{listed}");
    }
    assert!(!listed.contains(".gshank/"), "Greenshank's own files stay out: {listed}");
    // A file that doesn't match its listed sha256, or is missing, refuses the whole .zip.
    let mut bad = b.files.clone();
    bad.iter_mut().find(|f| f.path == "bin/hello.exe").unwrap().sha256 = "0".repeat(64);
    assert!(format!("{:#}", gshank_server::package::zip_from(&bytes[..], &bad, "x", max).unwrap_err()).contains("doesn't match"));
    let mut gone = b.files.clone();
    gone.push(gshank_core::FileHash { path: "bin/none.exe".into(), sha256: "0".repeat(64), size: 1 });
    assert!(format!("{:#}", gshank_server::package::zip_from(&bytes[..], &gone, "x", max).unwrap_err()).contains("not in the stored artifact"));
    assert!(format!("{:#}", gshank_server::package::zip_from(&bytes[..], &b.files, "x", 10).unwrap_err()).contains("too big"));
    // A listed path that wouldn't unpack as itself on Windows, or two that differ only in
    // case, refuse the .zip before anything is read.
    for p in ["..\\..\\x.exe", "bin/x.exe:Zone.Identifier", "bin/CON", "BIN/HELLO.EXE"] {
        let mut odd = b.files.clone();
        odd.push(gshank_core::FileHash { path: p.into(), sha256: "0".repeat(64), size: 1 });
        let e = format!("{:#}", gshank_server::package::zip_from(&bytes[..], &odd, "x", max).unwrap_err());
        assert!(e.contains("can't be unpacked safely on Windows"), "{p}: {e}");
    }
}
