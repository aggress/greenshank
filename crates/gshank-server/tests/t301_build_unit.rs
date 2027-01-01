//! The release build's unit (examples/deploy/build-host/gshank-build@.service) without `RestrictSUIDSGID=`
//!: NoNewPrivileges stays, the fetch and build-host units keep
//! the setting, and the unit's own cleanup leaves no setuid or setgid file or folder bit behind,
//! never following a link out of the job's folders.

use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::process::Command;

fn unit(name: &str) -> String {
    std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/deploy/build-host").join(name)).unwrap()
}

#[test]
fn the_build_unit_drops_only_restrictsuidsgid() {
    let build = unit("gshank-build@.service");
    assert!(!build.lines().any(|l| l.starts_with("RestrictSUIDSGID=")), "the build unit still has RestrictSUIDSGID=");
    // No host sockets, other jobs' processes, IPC or capabilities, besides no network.
    for line in [
        "NoNewPrivileges=yes",
        "RestrictNamespaces=yes",
        "PrivateNetwork=yes",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        "TemporaryFileSystem=/run",
        "InaccessiblePaths=-/var/snap",
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK",
        "PrivatePIDs=yes",
        "ProtectProc=invisible",
        "PrivateIPC=yes",
        "CapabilityBoundingSet=",
        "RestrictRealtime=yes",
        "SystemCallFilter=@system-service",
        "SystemCallErrorNumber=EPERM",
    ] {
        assert!(build.lines().any(|l| l == line), "the build unit lost {line}");
    }
    // The cleanup runs before the result is written, as gshank-build (no "+"), with time to finish;
    // and a job sees only its own build's folder: nothing else of /services/greenshank but the
    // programs and the owner's policy (docs/build-disk.md §3.1).
    let lines: Vec<&str> = build.lines().collect();
    let clean = lines.iter().position(|l| l.starts_with("ExecStopPost=-/bin/sh -c '/usr/bin/find ")).expect("the cleanup line");
    let result = lines.iter().position(|l| *l == "ExecStopPost=+/services/greenshank/bin/gshank-server seal stop build %i").expect("the result line");
    assert!(clean < result, "the cleanup must run before the result is written");
    assert!(lines.contains(&"TimeoutStopSec=5min"));
    for line in [
        "TemporaryFileSystem=/services/greenshank:ro",
        "BindReadOnlyPaths=/services/greenshank/bin /services/greenshank/deny.toml -/services/greenshank/advisories",
        "BindPaths=/services/greenshank/disk/builds/%i /services/greenshank/results /services/greenshank/disk/sealed",
        "StartLimitIntervalSec=0",
        "RequiresMountsFor=/services/greenshank/disk",
    ] {
        assert!(lines.contains(&line), "the build unit lacks {line}");
    }
    assert!(!lines.iter().any(|l| l.starts_with("ReadWritePaths=") || l.starts_with("InaccessiblePaths=/services")), "an old path list is back");
    // In both templates root's seal comes first and last: `seal start` the first ExecStartPre (no
    // "-"), and `seal stop`, which appends the verdict line, the last stop-post (no "-"). The
    // server counts lines (docs/build-disk.md §3.2). No stop-post opens job/ to the job's group
    // any more: root gives job/ back to gshank.
    for name in ["gshank-build@.service", "gshank-fetch@.service"] {
        let u = unit(name);
        let who = if name.contains("build") { "build" } else { "fetch" };
        assert!(u.lines().any(|l| l == "ExecStart=/services/greenshank/bin/gshank-server job /services/greenshank/disk/builds/%i/job"), "{name}");
        let lines: Vec<&str> = u.lines().collect();
        for line in ["TemporaryFileSystem=/dev/shm:mode=1777", "RemoveIPC=yes", "PrivateDevices=yes"] {
            assert!(lines.contains(&line), "{name} lacks {line}");
        }
        let pres: Vec<&&str> = lines.iter().filter(|l| l.starts_with("ExecStartPre=")).collect();
        assert_eq!(pres.first().map(|l| **l), Some(format!("ExecStartPre=+/services/greenshank/bin/gshank-server seal start {who} %i").as_str()), "{name}");
        let posts: Vec<&&str> = lines.iter().filter(|l| l.starts_with("ExecStopPost=")).collect();
        assert_eq!(posts.last().map(|l| **l), Some(format!("ExecStopPost=+/services/greenshank/bin/gshank-server seal stop {who} %i").as_str()), "{name}");
        assert!(!lines.iter().any(|l| !l.starts_with('#') && (l.contains("EXIT_STATUS") || l.contains("builds/%i/job -xdev"))), "{name}: an old stop-post is back");
    }
    let fetch = unit("gshank-fetch@.service");
    for line in [
        "PrivatePIDs=yes",
        "ProtectProc=invisible",
        "StartLimitIntervalSec=0",
        "TemporaryFileSystem=/services/greenshank:ro",
        "BindPaths=/services/greenshank/disk/builds/%i /services/greenshank/disk/cargo /services/greenshank/disk/mirrors /services/greenshank/results /services/greenshank/disk/sealed",
    ] {
        assert!(fetch.lines().any(|l| l == line), "the fetch unit lacks {line}");
    }
    // A finished step moves from builds/ to steps/ by rename, which fails across two mounts
    // (EXDEV, build 38): the build host binds the disk once.
    let bh = unit("gshank-buildhost@.service");
    assert!(bh.lines().any(|l| l == "BindPaths=/services/greenshank/disk /services/greenshank/artifacts"), "the build host must bind the disk as one mount");
    assert!(
        !bh.lines().any(|l| l.starts_with("BindPaths=") && (l.contains("/disk/builds") || l.contains("/disk/steps"))),
        "builds/ and steps/ must not be separate mounts in the build host"
    );
    for other in ["gshank-fetch@.service", "gshank-buildhost@.service"] {
        assert!(unit(other).lines().any(|l| l == "RestrictSUIDSGID=yes"), "{other} must keep RestrictSUIDSGID=yes");
    }
}

/// Whether this sandbox refuses setting a setuid bit (the old unit, or a check run under it):
/// then the cleanup can't be shown here. Outside `gshank check` that skips, saying so; inside a
/// check step it fails: a test the sandbox forbids must not pass silently there.
fn setuid_refused(p: &Path) -> bool {
    match std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o4755)) {
        Ok(()) => false,
        Err(e) if e.raw_os_error() == Some(EPERM) => {
            let in_check = std::env::var_os("GSHANK_STEP").is_some() || std::env::var("GSHANK_RELEASE").as_deref() == Ok("check");
            assert!(!in_check, "setuid refused (EPERM) inside a gshank check step");
            eprintln!("SKIPPED: setuid refused by the sandbox (EPERM)");
            true
        }
        Err(e) => panic!("chmod 4755: {e}"),
    }
}

const EPERM: i32 = 1;

#[test]
fn the_cleanup_removes_setuid_and_setgid_and_follows_no_link() {
    let line = unit("gshank-build@.service")
        .lines()
        .find_map(|l| l.strip_prefix("ExecStopPost=-/bin/sh -c '").and_then(|r| r.strip_suffix('\'')).map(str::to_string))
        .expect("the unit's cleanup line");
    // Nothing systemd would expand or unescape, so running the text through sh is faithful.
    assert!(!line.contains(['\\', '$']) && line.replace("%i", "").find('%').is_none(), "{line}");
    let d = tempfile::tempdir().unwrap();
    let (work, outside) = (d.path().join("work"), d.path().join("outside"));
    let job = work.join("j");
    for p in [&work, &job, &outside, &work.join("t")] {
        std::fs::create_dir_all(p).unwrap();
    }
    let file = |p: &Path, mode: u32| {
        std::fs::write(p, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    file(&work.join("plain"), 0o755);
    std::fs::write(work.join("suid"), b"x").unwrap();
    if setuid_refused(&work.join("suid")) {
        return;
    }
    file(&work.join("t/sgid"), 0o2755);
    file(&job.join("both"), 0o6755);
    std::fs::create_dir(job.join("locked")).unwrap();
    file(&job.join("locked/s"), 0o4755);
    std::fs::set_permissions(job.join("locked"), std::fs::Permissions::from_mode(0o500)).unwrap();
    // A folder the job made unreadable, holding another it made read-only.
    std::fs::create_dir_all(job.join("hid/inner")).unwrap();
    file(&job.join("hid/inner/s"), 0o4755);
    std::fs::set_permissions(job.join("hid/inner"), std::fs::Permissions::from_mode(0o500)).unwrap();
    std::fs::set_permissions(job.join("hid"), std::fs::Permissions::from_mode(0o000)).unwrap();
    file(&outside.join("victim"), 0o4755);
    symlink(outside.join("victim"), work.join("link")).unwrap();
    std::fs::set_permissions(work.join("t"), std::fs::Permissions::from_mode(0o2775)).unwrap();
    // The unit's own command, run as this test's user in place of gshank-build.
    let me = String::from_utf8(Command::new("id").arg("-un").output().unwrap().stdout).unwrap().trim().to_string();
    let cmd = line.replace("/services/greenshank/disk/builds/%i/work", &work.display().to_string()).replace("-user gshank-build", &format!("-user {me}"));
    let st = Command::new("/bin/sh").args(["-c", &cmd]).status().unwrap();
    assert!(st.success(), "{cmd}");
    let mode = |p: &Path| std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o7777;
    assert!(!work.join("suid").exists() && !work.join("t/sgid").exists() && !job.join("both").exists(), "a setuid or setgid file survived");
    assert!(!job.join("locked/s").exists(), "a 0500 folder kept its setuid file");
    assert!(!job.join("hid/inner/s").exists(), "a 0500 folder inside a 0000 one kept its setuid file");
    assert_eq!(mode(&work.join("plain")), 0o755, "a plain file was touched");
    assert_eq!(mode(&work.join("t")) & 0o6000, 0, "the folder kept its setgid bit");
    assert_eq!(mode(&outside.join("victim")), 0o4755, "the cleanup followed a link out of the job's folders");
    assert!(std::fs::symlink_metadata(work.join("link")).is_ok(), "the link itself is not a setuid file");
}
