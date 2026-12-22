//! Extra self-tests for task t23 (the acceptance tests are in t23_root.rs).

use gshank_core::RootSpec;
use gshank_server::package::{RootEntry, check_root, package, root_list, root_path};

fn sha(b: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(b).iter().map(|x| format!("{x:02x}")).collect()
}

fn entry(dest: &str, bytes: &[u8]) -> RootEntry {
    RootEntry { dest: dest.into(), sha256: sha(bytes) }
}

fn artifact_with_root(root: &str, extra: Option<&str>) -> (Vec<u8>, Vec<RootEntry>) {
    let mut tar = tar::Builder::new(Vec::new());
    let put = |tar: &mut tar::Builder<Vec<u8>>, path: &str, data: &[u8]| {
        let mut h = tar::Header::new_gnu();
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        h.set_mtime(0);
        h.set_uid(0);
        h.set_gid(0);
        h.set_entry_type(tar::EntryType::Regular);
        tar.append_data(&mut h, path, data).unwrap();
    };
    put(&mut tar, gshank_server::package::DECLARED, b"{}");
    put(&mut tar, &root_path(0), root.as_bytes());
    if let Some(e) = extra {
        put(&mut tar, e, b"x");
    }
    (zstd::encode_all(tar.into_inner().unwrap().as_slice(), 3).unwrap(), vec![entry("/etc/x.service", root.as_bytes())])
}

#[test]
fn check_root_refuses_extra_gshank_entries_and_bad_hashes() {
    let (a, list) = artifact_with_root("[Service]\nUser=x\n", Some(".gshank/root/7"));
    assert!(check_root(&a, &list).is_err(), "a root file beyond the list is refused");
    let (a, list) = artifact_with_root("[Service]\nUser=x\n", Some(".gshank/other"));
    assert!(check_root(&a, &list).is_err(), "anything else under .gshank/ is refused");
    let (a, list) = artifact_with_root("[Service]\nUser=x\n", None);
    check_root(&a, &list).unwrap();
    // A wrong hash is refused.
    let bad = vec![entry("/etc/x.service", b"[Service]\nUser=ROOT\n")];
    assert!(check_root(&a, &bad).is_err(), "a different hash is refused");
    // Non-text is refused.
    let (a, list) = artifact_with_root("\x1b[2K", None);
    assert!(check_root(&a, &list).is_err(), "non-text is refused");
}

#[test]
fn check_root_refuses_a_dot_slaw_spelling_and_doubles() {
    let mut tar = tar::Builder::new(Vec::new());
    let mut h = tar::Header::new_gnu();
    h.set_size(2);
    h.set_mode(0o644);
    h.set_mtime(0);
    h.set_uid(0);
    h.set_gid(0);
    h.set_entry_type(tar::EntryType::Regular);
    tar.append_data(&mut h, "./.gshank/release.json", b"{}".as_slice()).unwrap();
    tar.append_data(&mut h, gshank_server::package::DECLARED, b"{}".as_slice()).unwrap();
    let bytes = zstd::encode_all(tar.into_inner().unwrap().as_slice(), 3).unwrap();
    assert!(check_root(&bytes, &[]).is_err(), "a ./ spelling is refused outright");
    // A declared path listed twice is refused.
    let mut tar = tar::Builder::new(Vec::new());
    for _ in 0..2 {
        tar.append_data(&mut h, gshank_server::package::DECLARED, b"{}".as_slice()).unwrap();
    }
    let bytes = zstd::encode_all(tar.into_inner().unwrap().as_slice(), 3).unwrap();
    assert!(check_root(&bytes, &[]).is_err(), "a double entry is refused");
}

#[test]
fn root_list_never_follows_a_link_in_a_folder() {
    let d = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(d.path().join("real/x")).unwrap();
    std::fs::write(d.path().join("real/x/unit.service"), "[Service]\nUser=x\n").unwrap();
    std::os::unix::fs::symlink("real", d.path().join("link")).unwrap();
    let e = root_list(d.path(), &[RootSpec { src: "link/x/unit.service".into(), dest: "/etc/x.service".into() }]).unwrap_err().to_string();
    assert!(e.contains("link/x/unit.service"), "{e}");
    // The direct path works.
    let list = root_list(d.path(), &[RootSpec { src: "real/x/unit.service".into(), dest: "/etc/x.service".into() }]).unwrap();
    assert_eq!(list, [entry("/etc/x.service", b"[Service]\nUser=x\n")]);
}

#[test]
fn a_root_file_bigger_than_the_limit_is_refused() {
    let d = tempfile::tempdir().unwrap();
    std::fs::write(d.path().join("big"), vec![b'a'; gshank_core::rootfile::MAX_ROOT_FILE + 1]).unwrap();
    let e = root_list(d.path(), &[RootSpec { src: "big".into(), dest: "/etc/x.service".into() }]).unwrap_err().to_string();
    assert!(e.contains("big"), "{e}");
}

#[test]
fn fetched_files_cannot_land_under_gshank_either() {
    let d = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(d.path().join("src/deploy")).unwrap();
    std::fs::create_dir_all(d.path().join("target/release")).unwrap();
    std::fs::write(d.path().join("src/deploy/x"), "x\n").unwrap();
    let dl = d.path().join("dl");
    std::fs::write(&dl, b"LEGO").unwrap();
    let none: [String; 0] = [];
    let e = package(
        &d.path().join("src"),
        &d.path().join("target"),
        &gshank_server::package::Contents {
            binaries: &none,
            include: &[],
            declared: None,
            fetched: &[(dl, ".gshank/root/0".to_string())],
            root: &[],
            machine: gshank_server::package::MACHINE_X86_64,
            max_glibc: None,
        },
    )
    .err()
    .unwrap()
    .to_string();
    assert!(e.contains(".gshank"), "{e}");
}

#[test]
fn package_root_entries_are_refused_when_the_src_is_not_plain() {
    let d = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(d.path().join("src/deploy")).unwrap();
    std::fs::create_dir_all(d.path().join("target/release")).unwrap();
    let none: [String; 0] = [];
    let roots = ["../x".to_string()];
    let e = package(
        &d.path().join("src"),
        &d.path().join("target"),
        &gshank_server::package::Contents {
            binaries: &none,
            include: &[],
            declared: None,
            fetched: &[],
            root: &roots,
            machine: gshank_server::package::MACHINE_X86_64,
            max_glibc: None,
        },
    )
    .err()
    .unwrap()
    .to_string();
    assert!(e.contains("plain"), "{e}");
}
