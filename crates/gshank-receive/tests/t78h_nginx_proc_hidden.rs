//! Held-out tests for t78 kept from whoever writes the code.

use std::collections::BTreeSet;

use gshank_receive::nginxproc::{Proc, Seen, master_pid, parse_stat, read_procs, reload_took, snapshot};

fn stat(pid: &str, comm: &str, ppid: &str, start: &str) -> Vec<u8> {
    format!("{pid} ({comm}) S {ppid} 2279 2279 34816 2304 4194560 1180 0 0 0 0 0 0 0 20 0 1 0 {start} 9646080 1024 18446744073709551615 1 1 0 0 0 0 0 0 0 0 0 0 17 3 0 0 0 0 0 0 0 0 0 0 0 0 0\n").into_bytes()
}

fn s(pid: u32, ppid: u32, start: u64, title: &str) -> Seen {
    Seen { proc: Proc { pid, ppid, start }, title: title.into() }
}

#[test]
fn hostile_and_odd_stat_files() {
    assert_eq!(parse_stat(&stat("5", "a\nb", "1", "2"), 5).unwrap(), Proc { pid: 5, ppid: 1, start: 2 });
    assert_eq!(parse_stat(&stat("5", "nginx ✓", "1", "2"), 5).unwrap(), Proc { pid: 5, ppid: 1, start: 2 });
    for bad in [
        stat("5", "x", "4294967296", "2"),
        stat("5", "x", "1", "18446744073709551616"),
        stat("5", "x", "-1", "2"),
        stat("5", "x", "1", "2x"),
        stat("05x", "x", "1", "2"),
        stat("5", "x", "1", "+2"),
        stat("+5", "x", "1", "2"),
    ] {
        assert!(parse_stat(&bad, 5).is_err(), "{:?}", String::from_utf8_lossy(&bad));
    }
    assert!(parse_stat(b"5 x S 1 2", 5).is_err(), "no parens at all");
    assert!(parse_stat(format!("5 ({}) S 1", "a".repeat(100_000)).as_bytes(), 5).is_err());
    let mut ff = b"6 (\xff) S 1".to_vec();
    ff.extend_from_slice(&[b' '; 3]);
    assert!(parse_stat(&ff, 6).is_err(), "too few fields after an odd name");
}

#[test]
fn pid_file_edge_cases() {
    assert!(master_pid("812\r\n").is_err());
    assert!(master_pid("８１２\n").is_err(), "full-width digits");
    assert!(master_pid("4294967295\n").is_ok());
    assert!(master_pid("4294967296\n").is_err());
}

#[test]
fn a_stat_that_lies_about_its_pid_or_is_unreadable_refuses() {
    let d = tempfile::tempdir().unwrap();
    std::fs::create_dir(d.path().join("812")).unwrap();
    std::fs::write(d.path().join("812/stat"), stat("813", "nginx", "1", "4500")).unwrap();
    std::fs::write(d.path().join("812/cmdline"), "nginx\0").unwrap();
    assert!(read_procs(d.path(), &[812]).is_err(), "a stat naming another pid");
    let d = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(d.path().join("812/stat")).unwrap();
    assert!(read_procs(d.path(), &[812]).is_err(), "a stat that is a folder");
    // A title that isn't UTF-8 is read lossily, never refused.
    let d = tempfile::tempdir().unwrap();
    std::fs::create_dir(d.path().join("812")).unwrap();
    std::fs::write(d.path().join("812/stat"), stat("812", "nginx", "1", "4500")).unwrap();
    std::fs::write(d.path().join("812/cmdline"), b"nginx:\xff worker\0").unwrap();
    assert_eq!(read_procs(d.path(), &[812]).unwrap().len(), 1);
}

#[test]
fn the_master_must_be_one_same_process() {
    let m = Proc { pid: 812, ppid: 1, start: 4500 };
    let old = BTreeSet::from([Proc { pid: 813, ppid: 812, start: 4501 }]);
    // ppid may change if its parent dies; only pid and start decide.
    assert!(reload_took(m, &old, &[s(812, 2, 4500, "m"), s(900, 812, 9, "nginx: worker process")]).unwrap());
    assert!(reload_took(m, &old, &[s(812, 1, 4500, "m"), s(812, 1, 4501, "m"), s(900, 812, 9, "w")]).is_err(), "two entries for the master's pid");
    assert!(snapshot(&[s(812, 1, 4500, "m"), s(812, 1, 4500, "m")], 812).is_err(), "twice in a snapshot");
    // An old worker with a reused pid but a new start time is a new child, not the old one.
    assert!(reload_took(m, &old, &[s(812, 1, 4500, "m"), s(813, 812, 9100, "nginx: worker process")]).unwrap());
    // "shutting down" must end the title, not merely appear in it.
    assert!(!reload_took(m, &old, &[s(812, 1, 4500, "m"), s(813, 812, 4501, "nginx: is shutting down worker"), s(900, 812, 9, "w")]).unwrap());
}
