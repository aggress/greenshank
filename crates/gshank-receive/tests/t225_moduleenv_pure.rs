//! t225 (open): `gshank_receive::moduleenv`'s pure helpers, from outside the crate.
//! The inline tests cover each helper's main shapes; this file adds the edges they leave:
//! a cgroup line with trailing spaces, an `ExecStart` line with no `argv[]`, an empty
//! `EnvironmentFiles=`, ports past `u16`, `last_pass` on non-finite and fractional values,
//! and malformed `/proc/net/tcp` lines.

use gshank_receive::moduleenv::{environment_files, exec_start_refusal, health_port, in_unit_cgroup, is_work_dir_of, last_pass, listeners, work_dir};
use std::path::Path;

#[test]
fn a_cgroup_line_with_trailing_spaces_still_matches_exactly() {
    let unit = "/system.slice/system-gshank\\x2dapply.slice/gshank-apply@auth.service";
    assert!(in_unit_cgroup(&format!("0::{unit}   \n1:name=systemd:/x\n"), unit), "trailing spaces are trimmed");
    assert!(!in_unit_cgroup(&format!("x0::{unit}\n"), unit), "the line must start 0::");
    assert!(!in_unit_cgroup(&format!("0:: {unit}\n"), unit), "no leading space either");
}

#[test]
fn the_work_dir_name_and_its_recognition_agree() {
    let p = work_dir(Path::new("/var/lib/desktop1"), "mon1-auth", 0);
    assert_eq!(p.file_name().unwrap().to_str().unwrap(), "module-mon1-auth-0");
    assert!(is_work_dir_of("module-mon1-auth-0", "mon1-auth"), "a zero seq is a work dir of the env");
}

#[test]
fn an_exec_start_line_without_argv_or_with_two_is_refused() {
    use gshank_receive::settings::ModuleSettings;
    use std::path::PathBuf;
    let m = ModuleSettings {
        service: "auth".into(),
        modules_dir: PathBuf::from("/etc/mon/modules.d"),
        program: PathBuf::from("/usr/local/bin/mon"),
        program_env: None,
        unit: "mon.service".into(),
        release_dir: "mon".into(),
        config: PathBuf::from("/etc/mon/mon.toml"),
        check_net: vec![],
        health: "http://127.0.0.1:8787/healthz".into(),
        pass_metric: "mon_last_pass_timestamp_seconds".into(),
        env_only: vec![],
    };
    // Without any `argv[]=` at all the line reads as zero commands: refused.
    let no_argv = "ExecStart={ path=/usr/local/bin/mon ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }\n";
    let e = exec_start_refusal(no_argv, &m).unwrap();
    assert!(e.contains("0 commands"), "{e}");
    // A ` ; ` inside the command text ends the argument list there: what remains is not the
    // wanted command, so it is refused, not guessed at.
    let split = "ExecStart={ path=/bin/sh ; argv[]=/bin/sh -c x ; y ; ignore_errors=no }\n";
    let e = exec_start_refusal(split, &m).unwrap();
    assert!(e.contains("/bin/sh -c x") && e.contains("not"), "{e}");
}

#[test]
fn an_empty_environment_files_line_gives_no_files() {
    assert!(environment_files("EnvironmentFiles=\n").is_empty());
    assert!(environment_files("Id=x\nEnvironmentFiles=\n").is_empty());
}

#[test]
fn a_health_port_must_fit_u16_and_the_shape_is_exact() {
    assert!(health_port("http://127.0.0.1:65535/healthz").unwrap() == 65535);
    for bad in [
        "http://127.0.0.1:99999/healthz",
        "https://127.0.0.1:80/healthz",
        "http://127.0.0.2:80/healthz",
        "http://127.0.0.1:80/health",
        "http://127.0.0.1:80//healthz",
        "http://127.0.0.1: 80/healthz",
    ] {
        assert!(health_port(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn last_pass_refuses_non_finite_and_reads_the_seconds_whole() {
    assert_eq!(last_pass("mon_last_pass_timestamp_seconds inf\n", "mon_last_pass_timestamp_seconds"), None);
    assert_eq!(last_pass("mon_last_pass_timestamp_seconds 5x\n", "mon_last_pass_timestamp_seconds"), None);
    assert_eq!(last_pass("mon_last_pass_timestamp_seconds  1792137680\n", "mon_last_pass_timestamp_seconds"), Some(1792137680), "extra spaces");
    assert_eq!(last_pass("mon_last_pass_timestamp_seconds 1.9\n", "mon_last_pass_timestamp_seconds"), Some(1), "a fractional timestamp reads in whole seconds");
    // The _total counter line must not be read as the timestamp.
    assert_eq!(last_pass("mon_last_pass_timestamp_seconds_total 7\n", "mon_last_pass_timestamp_seconds"), None);
}

#[test]
fn malformed_listener_lines_are_skipped_not_fatal() {
    let tcp = "  sl  local_address rem_address   st\n   0: 0100007F:2253\n   1: 0100007F:2253 00000000:0000 0A 00000000:00000000 00:00000000 00000000   999        0 7777 1 0000000000000000 100 0 0 10 0\n   2: 0100007F:2253 00000000:0000 0A 00000000:00000000 00:00000000 00000000   999        0 8888 1 0000000000000000 100 0 0 10 0\n   3: 0100007F:2253 00000000:0000 0A 00000000:00000000 00:00000000 00000000   999        0 junk 1 0000000000000000 100 0 0 10 0\n";
    assert_eq!(listeners(&[tcp], 8787), [7777, 8888], "the short line and the unparseable inode are skipped");
    assert!(listeners(&[""], 8787).is_empty(), "a headerless table has no lines");
}
