//! t78: telling that an nginx reload took, from nginx's cgroup and /proc (docs/root-kinds.md).

use std::collections::BTreeSet;

use gshank_receive::nginxproc::{Proc, Seen, cgroup_pids, master_pid, parse_stat, read_procs, reload_took, snapshot};

/// A real line from the build host (`cat /proc/self/stat`), with the pid, ppid and start time as given.
fn stat(pid: &str, comm: &str, ppid: &str, start: &str) -> Vec<u8> {
    format!("{pid} ({comm}) S {ppid} 2279 2279 34816 2304 4194560 1180 0 0 0 0 0 0 0 20 0 1 0 {start} 9646080 1024 18446744073709551615 1 1 0 0 0 0 0 0 0 0 0 0 17 3 0 0 0 0 0 0 0 0 0 0 0 0 0\n").into_bytes()
}

fn p(pid: u32, ppid: u32, start: u64) -> Proc {
    Proc { pid, ppid, start }
}

fn s(pid: u32, ppid: u32, start: u64, title: &str) -> Seen {
    Seen { proc: p(pid, ppid, start), title: title.into() }
}

#[test]
fn stat_files_are_read_with_the_command_name_ending_at_the_last_paren() {
    assert_eq!(parse_stat(&stat("812", "nginx", "1", "4500"), 812).unwrap(), p(812, 1, 4500));
    assert_eq!(parse_stat(&stat("813", "nginx: worker process", "812", "4501"), 813).unwrap(), p(813, 812, 4501));
    assert_eq!(parse_stat(&stat("900", "x) S 812 1 1", "1", "7"), 900).unwrap(), p(900, 1, 7), "a name made to look like fields");
    assert_eq!(parse_stat(&stat("901", ")(", "5", "8"), 901).unwrap(), p(901, 5, 8));
    let mut odd = b"902 (\xff\xfe) S 1 (".to_vec();
    odd.extend_from_slice(&stat("902", "", "3", "9")[5..]);
    assert_eq!(parse_stat(&odd, 902).unwrap(), p(902, 3, 9), "a name that isn't UTF-8");
}

#[test]
fn bad_stat_files_are_refused() {
    assert!(parse_stat(&stat("812", "nginx", "1", "4500"), 813).is_err(), "another pid");
    for bad in ["", "812", "812 (nginx", "812 (nginx) S", "812 (nginx) S x 1 1", "x (nginx) S 1 2 3"] {
        assert!(parse_stat(bad.as_bytes(), 812).is_err(), "{bad:?}");
    }
    assert!(parse_stat(&stat("5", "x", "+1", "2"), 5).is_err(), "a sign");
    let short: Vec<u8> = String::from_utf8(stat("812", "nginx", "1", "4500")).unwrap().split(' ').take(21).collect::<Vec<_>>().join(" ").into_bytes();
    assert!(parse_stat(&short, 812).is_err(), "no starttime field");
}

#[test]
fn pid_files_and_cgroup_lists() {
    assert_eq!(master_pid("812\n").unwrap(), 812);
    assert_eq!(master_pid("812").unwrap(), 812);
    for bad in ["", "\n", "0\n", "812 \n", " 812\n", "812\n813\n", "-1\n", "+812\n", "0x10\n", "99999999999\n"] {
        assert!(master_pid(bad).is_err(), "{bad:?}");
    }
    assert_eq!(cgroup_pids("812\n813\n814\n").unwrap(), vec![812, 813, 814]);
    assert_eq!(cgroup_pids("").unwrap(), Vec::<u32>::new());
    for bad in ["812", "812\n\n", "x\n", "0\n", "812 \n", "+5\n"] {
        assert!(cgroup_pids(bad).is_err(), "{bad:?}");
    }
}

fn proc_dir(procs: &[(u32, &str, u32, u64, &str)]) -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    for (pid, comm, ppid, start, title) in procs {
        let f = d.path().join(pid.to_string());
        std::fs::create_dir(&f).unwrap();
        std::fs::write(f.join("stat"), stat(&pid.to_string(), comm, &ppid.to_string(), &start.to_string())).unwrap();
        std::fs::write(f.join("cmdline"), format!("{title}\0")).unwrap();
    }
    d
}

#[test]
fn only_the_listed_pids_are_read_and_an_ended_one_left_out() {
    let d = proc_dir(&[
        (812, "nginx", 1, 4500, "nginx: master process /usr/sbin/nginx"),
        (813, "nginx", 812, 4501, "nginx: worker process"),
        (900, "evil", 812, 1, "nginx: worker process"),
    ]);
    let got = read_procs(d.path(), &[812, 813, 999]).unwrap();
    assert_eq!(got, vec![s(812, 1, 4500, "nginx: master process /usr/sbin/nginx"), s(813, 812, 4501, "nginx: worker process")], "900 isn't listed; 999 ended");
    // A link in place of a pid's folder is never followed.
    std::os::unix::fs::symlink(d.path().join("812"), d.path().join("777")).unwrap();
    assert!(read_procs(d.path(), &[777]).map(|v| v.is_empty()).unwrap_or(true));
}

#[test]
fn a_reload_took_only_when_old_workers_are_shutting_down_and_a_new_one_runs() {
    let before = [s(812, 1, 4500, "nginx: master process"), s(813, 812, 4501, "nginx: worker process"), s(814, 812, 4501, "nginx: worker process")];
    let (master, children) = snapshot(&before, 812).unwrap();
    assert_eq!(master, p(812, 1, 4500));
    assert_eq!(children, BTreeSet::from([p(813, 812, 4501), p(814, 812, 4501)]));
    assert!(snapshot(&before, 999).is_err(), "no such master");
    assert!(!reload_took(master, &children, &before).unwrap(), "nothing new yet");
    // Took: old ones shutting down or gone, a new one running.
    let after = [s(812, 1, 4500, "nginx: master process"), s(813, 812, 4501, "nginx: worker process is shutting down"), s(815, 812, 9000, "nginx: worker process")];
    assert!(reload_took(master, &children, &after).unwrap());
    // Not a reload: a crashed worker restarted, the other old worker still serving.
    let crash = [s(812, 1, 4500, "nginx: master process"), s(814, 812, 4501, "nginx: worker process"), s(816, 812, 9000, "nginx: worker process")];
    assert!(!reload_took(master, &children, &crash).unwrap());
    // Never: the master restarted (new start time) or is gone.
    assert!(reload_took(master, &children, &[s(812, 1, 9000, "nginx: master process"), s(815, 812, 9001, "nginx: worker process")]).is_err());
    assert!(reload_took(master, &children, &[s(815, 1, 9001, "nginx: worker process")]).is_err());
    // The master isn't its own child.
    assert!(!reload_took(master, &BTreeSet::new(), &[s(812, 812, 4500, "nginx: master process")]).is_ok_and(|t| t));
}
