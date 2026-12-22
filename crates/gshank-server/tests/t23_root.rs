//! Acceptance tests for task t23. Do not edit.
//! Root files ride in the artifact (docs/apply-root.md §3).

use std::path::Path;

use gshank_core::{Config, RootSpec};
use gshank_server::package::{Contents, RootEntry, check_root, package, root_list, root_path};

fn sha(b: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(b).iter().map(|x| format!("{x:02x}")).collect()
}

fn spec(src: &str, dest: &str) -> RootSpec {
    RootSpec { src: src.into(), dest: dest.into() }
}

#[test]
fn gshank_toml_root_entries_parse_and_are_checked() {
    let c = Config::parse("[release]\ninclude = [\"x\"]\n\n[[root]]\nsrc = \"deploy/x.service\"\ndest = \"/etc/systemd/system/x.service\"\n").unwrap();
    assert_eq!(c.release.root, [spec("deploy/x.service", "/etc/systemd/system/x.service")]);
    for (src, dest) in [("../x", "/etc/x"), ("x", "etc/x"), ("x", "/etc/../x"), ("x", "/etc/x/"), ("x", "/etc//x"), ("", "/etc/x")] {
        let t = format!("[[root]]\nsrc = \"{src}\"\ndest = \"{dest}\"\n");
        assert!(Config::parse(&t).is_err(), "{src} -> {dest}");
    }
    let twice = "[[root]]\nsrc = \"a\"\ndest = \"/etc/x\"\n[[root]]\nsrc = \"b\"\ndest = \"/etc/x\"\n";
    assert!(Config::parse(twice).unwrap_err().to_string().contains("2"), "names the entry");
}

fn tree() -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(d.path().join("src/deploy")).unwrap();
    std::fs::create_dir_all(d.path().join("target/release")).unwrap();
    std::fs::write(d.path().join("src/deploy/x.service"), "[Service]\nUser=x\n").unwrap();
    std::fs::write(d.path().join("src/deploy/check"), "#!/bin/sh\necho ok\n").unwrap();
    d
}

#[test]
fn root_files_are_listed_packed_and_checked() {
    let d = tree();
    let src = d.path().join("src");
    let specs = [spec("deploy/x.service", "/etc/systemd/system/x.service"), spec("deploy/check", "/usr/local/bin/x-check")];
    let list = root_list(&src, &specs).unwrap();
    assert_eq!(
        list,
        [
            RootEntry { dest: "/etc/systemd/system/x.service".into(), sha256: sha(b"[Service]\nUser=x\n") },
            RootEntry { dest: "/usr/local/bin/x-check".into(), sha256: sha(b"#!/bin/sh\necho ok\n") }
        ]
    );
    let roots = ["deploy/x.service".to_string(), "deploy/check".to_string()];
    let declared = serde_json::json!({ "root": list }).to_string();
    let a = package(
        &src,
        &d.path().join("target"),
        &Contents {
            binaries: &[],
            include: &[],
            declared: Some(declared.as_bytes()),
            fetched: &[],
            root: &roots,
            machine: gshank_server::package::MACHINE_X86_64,
            max_glibc: None,
        },
    )
    .unwrap();
    check_root(&a.bytes, &list).unwrap();
    assert_eq!(root_path(1), ".gshank/root/1");
}

#[test]
fn bad_root_sources_are_refused() {
    let d = tree();
    let src = d.path().join("src");
    std::fs::write(src.join("deploy/bin"), b"\x7fELF\x00").unwrap();
    std::os::unix::fs::symlink("/etc/passwd", src.join("deploy/link")).unwrap();
    for (s, why) in [("deploy/bin", "deploy/bin"), ("deploy/link", "deploy/link"), ("deploy/missing", "deploy/missing")] {
        let e = root_list(&src, &[spec(s, "/usr/local/bin/x")]).unwrap_err().to_string();
        assert!(e.contains(why), "{s}: {e}");
    }
}

#[test]
fn a_repo_cannot_ship_its_own_gshank_files() {
    let d = tree();
    let src = d.path().join("src");
    std::fs::create_dir_all(src.join(".gshank/root")).unwrap();
    std::fs::write(src.join(".gshank/root/0"), "[Service]\nUser=root\n").unwrap();
    let r = package(
        &src,
        &d.path().join("target"),
        &Contents { binaries: &[], include: &[".gshank".to_string()], declared: None, fetched: &[], root: &[], machine: gshank_server::package::MACHINE_X86_64, max_glibc: None },
    );
    assert!(r.is_err(), "an include under .gshank/ is refused");
    let _ = Path::new("");
}
