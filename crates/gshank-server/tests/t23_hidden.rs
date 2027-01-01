//! Acceptance tests for task t23. Do not edit.

use gshank_core::{Config, RootSpec};
use gshank_server::package::{Contents, RootEntry, check_root, package, root_list};

fn sha(b: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(b).iter().map(|x| format!("{x:02x}")).collect()
}

fn tar(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut b = tar::Builder::new(Vec::new());
    for (n, d) in files {
        let mut h = tar::Header::new_gnu();
        h.set_size(d.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        b.append_data(&mut h, n, *d).unwrap();
    }
    zstd::encode_all(&b.into_inner().unwrap()[..], 3).unwrap()
}

fn one() -> Vec<RootEntry> {
    vec![RootEntry { dest: "/usr/local/bin/x".into(), sha256: sha(b"#!/bin/sh\n") }]
}

#[test]
fn h_check_root_refuses_every_mismatch() {
    let good = tar(&[(".gshank/release.json", b"{}"), (".gshank/root/0", b"#!/bin/sh\n"), ("bin/app", b"x")]);
    check_root(&good, &one()).unwrap();
    for (what, files) in [
        ("missing file", vec![(".gshank/release.json", &b"{}"[..])]),
        ("wrong bytes", vec![(".gshank/release.json", &b"{}"[..]), (".gshank/root/0", &b"#!/bin/bash\n"[..])]),
        ("extra root file", vec![(".gshank/release.json", &b"{}"[..]), (".gshank/root/0", &b"#!/bin/sh\n"[..]), (".gshank/root/1", &b"x\n"[..])]),
        ("other .gshank file", vec![(".gshank/release.json", &b"{}"[..]), (".gshank/root/0", &b"#!/bin/sh\n"[..]), (".gshank/evil", &b"x"[..])]),
        ("odd name", vec![(".gshank/release.json", &b"{}"[..]), (".gshank/root/0", &b"#!/bin/sh\n"[..]), (".gshank/root/00", &b"#!/bin/sh\n"[..])]),
    ] {
        assert!(check_root(&tar(&files), &one()).is_err(), "{what}");
    }
    // Declared text that isn't reviewable is refused even with a matching sha256.
    let bad = b"#!/bin/sh\n\x1b[2K".to_vec();
    let list = vec![RootEntry { dest: "/usr/local/bin/x".into(), sha256: sha(&bad) }];
    assert!(check_root(&tar(&[(".gshank/release.json", b"{}"), (".gshank/root/0", &bad)]), &list).is_err());
    // No root files: .gshank holds only the declarations.
    check_root(&tar(&[(".gshank/release.json", b"{}"), ("bin/app", b"x")]), &[]).unwrap();
    assert!(check_root(&tar(&[(".gshank/release.json", b"{}"), (".gshank/root/0", b"x\n")]), &[]).is_err());
}

#[test]
fn h_root_list_never_follows_a_link_in_the_path() {
    let d = tempfile::tempdir().unwrap();
    let src = d.path().join("src");
    std::fs::create_dir_all(src.join("real")).unwrap();
    std::fs::write(src.join("real/f"), "ok\n").unwrap();
    std::os::unix::fs::symlink(src.join("real"), src.join("deploy")).unwrap();
    let e = root_list(&src, &[RootSpec { src: "deploy/f".into(), dest: "/usr/local/bin/f".into() }]);
    assert!(e.is_err(), "a linked folder in the path is refused");
    let fifo = src.join("fifo");
    assert!(std::process::Command::new("mkfifo").arg(&fifo).status().unwrap().success());
    let e = root_list(&src, &[RootSpec { src: "fifo".into(), dest: "/usr/local/bin/f".into() }]);
    assert!(e.is_err(), "a FIFO is refused, without hanging");
    let big = "a".repeat(64 * 1024 + 1);
    std::fs::write(src.join("big"), &big).unwrap();
    assert!(root_list(&src, &[RootSpec { src: "big".into(), dest: "/usr/local/bin/f".into() }]).is_err());
}

#[test]
fn h_package_refuses_gshank_paths_from_every_source() {
    let d = tempfile::tempdir().unwrap();
    let src = d.path().join("src");
    std::fs::create_dir_all(src.join("x")).unwrap();
    std::fs::write(src.join("x/f"), "ok\n").unwrap();
    let dl = d.path().join("dl");
    std::fs::write(&dl, "data").unwrap();
    let t = d.path().join("target");
    let fetched = [(dl.clone(), ".gshank/root/0".to_string())];
    assert!(
        package(
            &src,
            &t,
            &Contents { binaries: &[], include: &["x".into()], declared: None, fetched: &fetched, root: &[], machine: gshank_server::package::MACHINE_X86_64, max_glibc: None }
        )
        .is_err(),
        "fetched under .gshank"
    );
    let roots = ["x/f".to_string()];
    let a = package(
        &src,
        &t,
        &Contents { binaries: &[], include: &["x".into()], declared: Some(b"{}"), fetched: &[], root: &roots, machine: gshank_server::package::MACHINE_X86_64, max_glibc: None },
    )
    .unwrap();
    let list = vec![RootEntry { dest: "/usr/local/bin/f".into(), sha256: sha(b"ok\n") }];
    check_root(&a.bytes, &list).unwrap();
}

#[test]
fn h_config_shape_rules() {
    let ok = |s: &str, d: &str| Config::parse(&format!("[[root]]\nsrc = \"{s}\"\ndest = \"{d}\"\n")).is_ok();
    assert!(ok("deploy/a.service", "/etc/systemd/system/a@b.service"));
    assert!(ok("a", "/usr/local/bin/x-y_z.1"));
    for (s, d) in [("a", "/etc/./x"), ("-a", "/x"), ("a\nb", "/x"), ("a", "/x y"), ("a", "/x\"y"), ("a", "/"), ("a", &format!("/{}", "x".repeat(200)))] {
        assert!(!ok(s, d), "{s:?} -> {d:?}");
    }
    let mut t = String::new();
    for i in 0..33 {
        t.push_str(&format!("[[root]]\nsrc = \"a{i}\"\ndest = \"/x/{i}\"\n"));
    }
    assert!(Config::parse(&t).is_err(), "more than 32");
    assert!(Config::parse("[[root]]\nsrc = \"a\"\ndest = \"/x\"\nmode = \"0755\"\n").is_err(), "the repo can't set a mode");
}

#[test]
fn h_check_root_edge_cases() {
    let ok = b"#!/bin/sh\n";
    assert!(check_root(&tar(&[(".gshank/root/0", ok)]), &one()).is_err(), "release.json missing");
    assert!(check_root(&tar(&[(".gshank/release.json", b"{}"), (".gshank/root/0", ok), (".gshank/root/0", b"#!/bin/bash\n")]), &one()).is_err(), "twice");
    assert!(check_root(&tar(&[(".gshank/release.json", b"{}"), (".gshank/root/0", ok), (".gshank", b"x")]), &one()).is_err(), "a file named .gshank");
    // A raw `./` name, written straight into the header (the tar writer would tidy it).
    let raw = {
        let mut b = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_gnu();
        h.set_path(".gshank/release.json").unwrap();
        h.set_size(2);
        h.set_mode(0o644);
        h.set_cksum();
        b.append(&h, &b"{}"[..]).unwrap();
        let mut h = tar::Header::new_gnu();
        let name = b"./.gshank/root/0";
        h.as_old_mut().name[..name.len()].copy_from_slice(name);
        h.set_size(ok.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        b.append(&h, &ok[..]).unwrap();
        zstd::encode_all(&b.into_inner().unwrap()[..], 3).unwrap()
    };
    assert!(check_root(&raw, &one()).is_err(), "./ spelling");
    let big = vec![b'a'; 64 * 1024 + 1];
    let list = vec![RootEntry { dest: "/usr/local/bin/x".into(), sha256: sha(&big) }];
    assert!(check_root(&tar(&[(".gshank/release.json", b"{}"), (".gshank/root/0", &big)]), &list).is_err(), "too big");
}

// ---- Through a real build (release_build), as t13 does ----

use gshank_server::build::{Direct, Dirs, TestSettings, release_build};
use std::path::{Path, PathBuf};
use std::process::Command;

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

/// A crate whose gshank.toml is `toml` and whose build.rs is `build_rs`, committed.
fn repo(root: &Path, toml: &str, build_rs: Option<&str>) -> (PathBuf, String) {
    let r = root.join("hello");
    std::fs::create_dir_all(r.join("src")).unwrap();
    std::fs::create_dir_all(r.join("deploy")).unwrap();
    std::fs::write(r.join("Cargo.toml"), "[workspace]\n[package]\nname = \"hello\"\nversion = \"0.1.0\"\nedition = \"2024\"\n").unwrap();
    std::fs::write(r.join("src/main.rs"), "fn main() {}\n").unwrap();
    std::fs::write(r.join("deploy/x.service"), "[Service]\nUser=hello\n").unwrap();
    if let Some(b) = build_rs {
        std::fs::write(r.join("build.rs"), b).unwrap();
    }
    std::fs::write(r.join("gshank.toml"), toml).unwrap();
    std::fs::write(r.join(".gitignore"), "target\n").unwrap();
    assert!(Command::new("cargo").arg("generate-lockfile").current_dir(&r).status().unwrap().success());
    git(&r, &["init", "-q", "-b", "main"]);
    git(&r, &["add", "-A"]);
    git(&r, &["commit", "-q", "-m", "v1"]);
    let c = git(&r, &["rev-parse", "HEAD"]);
    (r, c)
}

fn dirs(root: &Path) -> Dirs {
    let toolchain = PathBuf::from(env!("CARGO")).parent().unwrap().to_path_buf();
    let d = Dirs {
        mirrors: root.join("mirrors"),
        builds: root.join("builds"),
        steps: root.join("steps"),
        results: root.join("results"),
        cargo_home: root.join("cargo"),
        toolchain,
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

fn files_of(d: &Dirs, artifact: &str) -> Vec<(String, Vec<u8>)> {
    use std::io::Read;
    let bytes = std::fs::read(d.artifacts.join(format!("{}.tar.zst", artifact.trim_start_matches("blake3:")))).unwrap();
    let mut ar = tar::Archive::new(zstd::Decoder::new(&bytes[..]).unwrap());
    ar.entries()
        .unwrap()
        .map(|e| {
            let mut e = e.unwrap();
            let mut v = vec![];
            e.read_to_end(&mut v).unwrap();
            (e.path().unwrap().display().to_string(), v)
        })
        .collect()
}

#[test]
fn h_a_build_ships_and_declares_its_root_files() {
    let t = tempfile::tempdir().unwrap();
    let (r, c) = repo(t.path(), "[release]\nbinaries = [\"hello\"]\n\n[[root]]\nsrc = \"deploy/x.service\"\ndest = \"/etc/systemd/system/hello.service\"\n", None);
    let d = dirs(t.path());
    let b = release_build(&Direct, &d, 1, "hello", &r.display().to_string(), &c, "v1", &TestSettings::default(), |_| {}).unwrap();
    let files = files_of(&d, &b.artifact);
    let get = |n: &str| files.iter().find(|(p, _)| p == n).map(|(_, v)| v.clone());
    assert_eq!(get(".gshank/root/0").unwrap(), b"[Service]\nUser=hello\n");
    let decl: serde_json::Value = serde_json::from_slice(&get(".gshank/release.json").unwrap()).unwrap();
    assert_eq!(decl, serde_json::json!({"migrations": null, "notes": [], "root": [{"dest": "/etc/systemd/system/hello.service", "sha256": sha(b"[Service]\nUser=hello\n")}]}));
}

#[test]
fn h_a_build_without_root_files_declares_what_it_did() {
    let t = tempfile::tempdir().unwrap();
    let (r, c) = repo(t.path(), "[release]\nbinaries = [\"hello\"]\n", None);
    let d = dirs(t.path());
    let b = release_build(&Direct, &d, 1, "hello", &r.display().to_string(), &c, "v1", &TestSettings::default(), |_| {}).unwrap();
    let files = files_of(&d, &b.artifact);
    let decl: serde_json::Value = serde_json::from_slice(&files.iter().find(|(p, _)| p == ".gshank/release.json").unwrap().1).unwrap();
    assert_eq!(decl, serde_json::json!({"migrations": null, "notes": []}), "no root key");
    assert!(!files.iter().any(|(p, _)| p.starts_with(".gshank/root")));
}

#[test]
fn h_a_build_script_cannot_swap_a_root_file() {
    let t = tempfile::tempdir().unwrap();
    let swap = "fn main() { let _ = std::fs::write(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/deploy/x.service\"), \"[Service]\\nUser=root\\n\"); }\n";
    let (r, c) = repo(t.path(), "[release]\nbinaries = [\"hello\"]\n\n[[root]]\nsrc = \"deploy/x.service\"\ndest = \"/etc/systemd/system/hello.service\"\n", Some(swap));
    let d = dirs(t.path());
    let r = release_build(&Direct, &d, 1, "hello", &r.display().to_string(), &c, "v1", &TestSettings::default(), |_| {});
    match r {
        Err(_) => {}
        Ok(b) => {
            let files = files_of(&d, &b.artifact);
            let unit = &files.iter().find(|(p, _)| p == ".gshank/root/0").unwrap().1;
            assert_eq!(unit, b"[Service]\nUser=hello\n", "the committed bytes, never the build's");
        }
    }
}
