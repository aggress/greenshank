use std::collections::BTreeMap;
use std::io::{Seek, Write};
use std::os::unix::fs::PermissionsExt;

use super::*;
use crate::build::{Action, Job, Who, run_job, unit_verdict};

/// A unit's $INVOCATION_ID, and another unit's.
const INV: &str = "0123456789abcdef0123456789abcdef";
const INV2: &str = "fedcba9876543210fedcba9876543210";

struct Rig {
    _t: tempfile::TempDir,
    l: Layout,
    ids: Ids,
}

fn rig() -> Rig {
    let t = tempfile::tempdir().unwrap();
    let l = Layout { builds: t.path().join("builds"), sealed: t.path().join("sealed"), results: t.path().join("results") };
    std::fs::create_dir_all(&l.builds).unwrap();
    std::fs::create_dir_all(&l.results).unwrap();
    Rig { _t: t, l, ids: Ids::test() }
}

fn job(who: Who, say: &str) -> Job {
    Job {
        who,
        action: Action::Run { argv: vec!["/bin/sh".into(), "-c".into(), format!("echo {say}")], cwd: "/".into() },
        env: BTreeMap::from([("PATH".to_string(), "/usr/bin:/bin".to_string())]),
        timeout_s: 30,
    }
}

impl Rig {
    fn tag(&self) -> PathBuf {
        self.l.builds.join("7-t")
    }
    /// The server's part of a step: builds/<tag> and a fresh job/ with its job.json.
    fn server_step(&self, j: &Job) {
        std::fs::create_dir_all(self.tag()).unwrap();
        let job = self.tag().join("job");
        std::fs::create_dir(&job).unwrap();
        std::fs::write(job.join("job.json"), serde_json::to_vec(j).unwrap()).unwrap();
    }
    /// The server moving job/ out after the verdict.
    fn server_after(&self, n: usize) {
        std::fs::rename(self.tag().join("job"), self.tag().join(format!("done-{n}"))).unwrap();
    }
    fn results(&self) -> String {
        std::fs::read_to_string(self.l.results.join("7-t")).unwrap_or_default()
    }
    fn step(&self, who: Who, say: &str) -> Result<String> {
        self.server_step(&job(who, say));
        start(&self.l, &self.ids, "7-t", who, INV)?;
        let code = run_job(&self.tag().join("job")).unwrap();
        let line = stop(&self.l, &self.ids, "7-t", who, INV, &code.to_string(), if code == 0 { "success" } else { "exit-code" });
        let n = self.results().lines().count() - 1;
        self.server_after(n);
        line
    }
}

#[test]
fn a_step_is_copied_and_its_folder_given_back() {
    let r = rig();
    r.server_step(&job(Who::Build, "hello"));
    start(&r.l, &r.ids, "7-t", Who::Build, INV).unwrap();
    let job = r.tag().join("job");
    assert_eq!(std::fs::metadata(&job).unwrap().permissions().mode() & 0o7777, 0o1770, "root's job/ while it runs");
    assert!(std::fs::metadata(r.tag().join("work")).unwrap().is_dir(), "root made work/");
    assert_eq!(run_job(&job).unwrap(), 0);
    std::fs::write(job.join("artifact.tar.zst"), b"the artifact").unwrap();
    assert_eq!(stop(&r.l, &r.ids, "7-t", Who::Build, INV, "0", "success").unwrap(), "0 success");
    assert_eq!(r.results(), "0 success\n");
    let kept = r.l.step("7-t", 0);
    assert_eq!(std::fs::read(kept.join("artifact.tar.zst")).unwrap(), b"the artifact");
    assert!(std::fs::read_to_string(kept.join("log")).unwrap().contains("hello"));
    assert_eq!(serde_json::from_slice::<Job>(&std::fs::read(kept.join("job.json")).unwrap()).unwrap().who, Who::Build);
    assert_eq!(std::fs::metadata(&job).unwrap().permissions().mode() & 0o7777, 0o700, "back to the server");
    r.server_after(0);
    // The next step goes on from what root saw.
    assert_eq!(r.step(Who::Fetch, "again").unwrap(), "0 success");
    assert!(r.l.step("7-t", 1).join("job.json").exists());
}

#[test]
fn job_json_changed_after_copy_has_no_effect() {
    let r = rig();
    r.server_step(&job(Who::Build, "as-copied"));
    // The server keeps a handle on its own job.json, to change it once root has read it.
    let mut kept = std::fs::OpenOptions::new().write(true).open(r.tag().join("job").join("job.json")).unwrap();
    start(&r.l, &r.ids, "7-t", Who::Build, INV).unwrap();
    let changed = serde_json::to_vec(&job(Who::Build, "rewritten")).unwrap();
    kept.set_len(0).unwrap();
    kept.rewind().unwrap();
    kept.write_all(&changed).unwrap();
    drop(kept);
    let job_dir = r.tag().join("job");
    assert_eq!(run_job(&job_dir).unwrap(), 0);
    let log = std::fs::read_to_string(job_dir.join("log")).unwrap();
    assert!(log.contains("as-copied") && !log.contains("rewritten"), "{log}");
    let line = stop(&r.l, &r.ids, "7-t", Who::Build, INV, "0", "success").unwrap();
    assert_eq!(line, "0 success");
    let copy: Job = serde_json::from_slice(&std::fs::read(r.l.step("7-t", 0).join("job.json")).unwrap()).unwrap();
    let Action::Run { argv, .. } = copy.action else { panic!("not a run") };
    assert_eq!(argv[2], "echo as-copied", "root's copy is what ran");
}

#[test]
fn swapped_build_folder_fails_the_next_step() {
    let r = rig();
    r.step(Who::Fetch, "one").unwrap();
    // The server puts a folder of its own in the operation's place.
    std::fs::rename(r.tag(), r.l.builds.join("aside")).unwrap();
    r.server_step(&job(Who::Build, "two"));
    std::fs::create_dir(r.tag().join("work")).unwrap();
    let e = start(&r.l, &r.ids, "7-t", Who::Build, INV).unwrap_err();
    assert!(format!("{e:#}").contains("not the folder root saw"), "{e:#}");
    // Its stop touches nothing there and fails the step.
    assert!(stop(&r.l, &r.ids, "7-t", Who::Build, INV, "", "exit-code").is_err());
    assert_eq!(r.results().lines().last(), Some("seal failed"));
    assert_eq!(unit_verdict("seal failed"), (false, false));
}

#[test]
fn swapped_out_fails_the_next_step() {
    let r = rig();
    r.server_step(&job(Who::Build, "one"));
    start(&r.l, &r.ids, "7-t", Who::Build, INV).unwrap();
    std::fs::create_dir(r.tag().join("work/out")).unwrap();
    stop(&r.l, &r.ids, "7-t", Who::Build, INV, "0", "success").unwrap();
    r.server_after(0);
    let out = r.tag().join("work/out");
    std::fs::rename(&out, r.tag().join("work/old-out")).unwrap();
    std::fs::create_dir(&out).unwrap();
    r.server_step(&job(Who::Build, "two"));
    let e = start(&r.l, &r.ids, "7-t", Who::Build, INV).unwrap_err();
    assert!(format!("{e:#}").contains("work/out"), "{e:#}");
}

#[test]
fn changed_file_inside_out_cannot_be_written_by_others() {
    // What root does to out/ and export/ at each stop: no group or other write, no set-id bit.
    let r = rig();
    r.server_step(&job(Who::Build, "one"));
    start(&r.l, &r.ids, "7-t", Who::Build, INV).unwrap();
    let out = r.tag().join("work/out");
    std::fs::create_dir_all(out.join("target/release")).unwrap();
    std::fs::write(out.join("target/release/app"), b"bin").unwrap();
    std::fs::set_permissions(out.join("target/release/app"), std::fs::Permissions::from_mode(0o6777)).unwrap();
    std::fs::set_permissions(out.join("target"), std::fs::Permissions::from_mode(0o777)).unwrap();
    std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o775)).unwrap();
    stop(&r.l, &r.ids, "7-t", Who::Build, INV, "0", "success").unwrap();
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode(&out.join("target/release/app")), 0o755);
    assert_eq!(mode(&out.join("target")), 0o755);
    assert_eq!(mode(&out), 0o755);
}

#[test]
fn link_in_job_fails_the_copy() {
    let r = rig();
    r.server_step(&job(Who::Build, "one"));
    start(&r.l, &r.ids, "7-t", Who::Build, INV).unwrap();
    std::os::unix::fs::symlink("/etc/passwd", r.tag().join("job/artifact.tar.zst")).unwrap();
    assert!(stop(&r.l, &r.ids, "7-t", Who::Build, INV, "0", "success").is_err());
    assert_eq!(r.results(), "seal failed\n");
    assert!(!r.l.step("7-t", 0).join("artifact.tar.zst").exists());
    // job/ still goes back to the server.
    assert_eq!(std::fs::metadata(r.tag().join("job")).unwrap().permissions().mode() & 0o7777, 0o700);
}

#[test]
fn a_file_planted_in_job_is_refused_at_the_start() {
    let r = rig();
    r.server_step(&job(Who::Build, "one"));
    std::fs::write(r.tag().join("job/artifact.tar.zst"), b"not built").unwrap();
    let e = start(&r.l, &r.ids, "7-t", Who::Build, INV).unwrap_err();
    assert!(format!("{e:#}").contains("not only job.json"), "{e:#}");
    assert!(stop(&r.l, &r.ids, "7-t", Who::Build, INV, "", "exit-code").is_err());
    assert_eq!(r.results(), "seal failed\n");
}

#[test]
fn a_build_job_in_the_fetch_unit_is_refused() {
    let r = rig();
    r.server_step(&job(Who::Build, "one"));
    let e = start(&r.l, &r.ids, "7-t", Who::Fetch, INV).unwrap_err();
    assert!(format!("{e:#}").contains("runs Fetch jobs"), "{e:#}");
}

#[test]
fn work_made_before_the_first_step_is_refused() {
    let r = rig();
    r.server_step(&job(Who::Fetch, "one"));
    std::fs::create_dir(r.tag().join("work")).unwrap();
    let e = start(&r.l, &r.ids, "7-t", Who::Fetch, INV).unwrap_err();
    assert!(format!("{e:#}").contains("before root made it"), "{e:#}");
}

#[test]
fn a_tag_that_is_not_plain_is_refused() {
    let r = rig();
    assert!(start(&r.l, &r.ids, "../x", Who::Fetch, INV).is_err());
    assert!(stop(&r.l, &r.ids, "a/b", Who::Fetch, INV, "0", "success").is_err());
}

#[test]
fn another_root_folder_in_jobs_place_is_never_given_back() {
    let r = rig();
    r.server_step(&job(Who::Build, "one"));
    start(&r.l, &r.ids, "7-t", Who::Build, INV).unwrap();
    // The server renames root's job/ aside and root's work/ into its place.
    std::fs::rename(r.tag().join("job"), r.tag().join("job.x")).unwrap();
    std::fs::rename(r.tag().join("work"), r.tag().join("job")).unwrap();
    let e = stop(&r.l, &r.ids, "7-t", Who::Build, INV, "0", "success").unwrap_err();
    assert!(format!("{e:#}").contains("isn't the folder root took"), "{e:#}");
    assert_eq!(r.results(), "seal failed\n");
    let mode = std::fs::metadata(r.tag().join("job")).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode, 0o1770, "root's work/ was given back as job/");
}

#[test]
fn a_hardlink_in_job_is_neither_copied_nor_given_back() {
    let r = rig();
    r.server_step(&job(Who::Build, "one"));
    start(&r.l, &r.ids, "7-t", Who::Build, INV).unwrap();
    // The job gives a file of out/ a second name in job/, for the server to get it back.
    let out = r.tag().join("work/out");
    std::fs::create_dir(&out).unwrap();
    std::fs::write(out.join("app"), b"bin").unwrap();
    std::fs::hard_link(out.join("app"), r.tag().join("job/app")).unwrap();
    let e = stop(&r.l, &r.ids, "7-t", Who::Build, INV, "0", "success").unwrap_err();
    assert!(format!("{e:#}").contains("another name"), "{e:#}");
    assert_eq!(r.results(), "seal failed\n");
    assert!(!r.tag().join("job/app").exists(), "the second name is removed, not given back");
    assert_eq!(std::fs::read(out.join("app")).unwrap(), b"bin");
}

#[test]
fn a_second_unit_of_the_tag_ends_no_step_but_its_own() {
    let r = rig();
    r.server_step(&job(Who::Build, "one"));
    start(&r.l, &r.ids, "7-t", Who::Build, INV).unwrap();
    // A second unit of the same tag starts while the first runs: refused, and its stop leaves
    // the first's job/ as it is.
    assert!(start(&r.l, &r.ids, "7-t", Who::Fetch, INV2).is_err());
    let e = stop(&r.l, &r.ids, "7-t", Who::Fetch, INV2, "", "exit-code").unwrap_err();
    assert!(format!("{e:#}").contains("another run's"), "{e:#}");
    assert_eq!(std::fs::metadata(r.tag().join("job")).unwrap().permissions().mode() & 0o7777, 0o1770, "still root's");
    // The first ends no step either, and no later step starts.
    assert!(stop(&r.l, &r.ids, "7-t", Who::Build, INV, "0", "success").is_err());
    assert_eq!(r.results(), "seal failed\nseal failed\n");
    let e = start(&r.l, &r.ids, "7-t", Who::Build, INV).unwrap_err();
    assert!(format!("{e:#}").contains("closed"), "{e:#}");
}

#[test]
fn a_done_operation_leaves_root_an_empty_folder_for_the_server() {
    let r = rig();
    assert_eq!(r.step(Who::Fetch, "poll").unwrap(), "0 success");
    // Root's builds/<tag>, and no work/: the step left it empty.
    assert_eq!(std::fs::metadata(r.tag()).unwrap().permissions().mode() & 0o7777, 0o1775);
    assert!(!r.tag().join("work").exists());
    // A later step gets a new work/ from root.
    assert_eq!(r.step(Who::Build, "more").unwrap(), "0 success");
    // The server moves its finished steps out, and then removes the empty folder.
    for d in ["done-0", "done-1"] {
        std::fs::rename(r.tag().join(d), r.l.builds.join(d)).unwrap();
    }
    std::fs::remove_dir(r.tag()).unwrap();
}

#[test]
fn an_acl_the_server_set_on_job_is_gone_at_the_take() {
    let r = rig();
    r.server_step(&job(Who::Build, "one"));
    // The server's ACL on its own job/ (a named user), for when the job's 1770 brings it alive.
    let j = r.tag().join("job");
    std::fs::set_permissions(&j, std::fs::Permissions::from_mode(0o1770)).unwrap();
    let fd = open_path(&j, libc::O_RDONLY | libc::O_DIRECTORY).unwrap();
    if read_only_for(fd.as_raw_fd(), 65534).is_err() {
        return; // no ACLs on this file system: nothing to strip
    }
    start(&r.l, &r.ids, "7-t", Who::Build, INV).unwrap();
    // SAFETY: fd is open; the name is NUL-terminated; a zero-size query.
    let n = unsafe { libc::fgetxattr(fd.as_raw_fd(), c"system.posix_acl_access".as_ptr(), std::ptr::null_mut(), 0) };
    assert!(n < 0, "the ACL is still there");
}

#[test]
fn a_step_after_one_root_didnt_end_is_refused() {
    let r = rig();
    assert_eq!(r.step(Who::Fetch, "one").unwrap(), "0 success");
    std::fs::remove_file(r.l.step("7-t", 0).join(ENDED)).unwrap();
    r.server_step(&job(Who::Build, "two"));
    let e = start(&r.l, &r.ids, "7-t", Who::Build, INV).unwrap_err();
    assert!(format!("{e:#}").contains("didn't end cleanly"), "{e:#}");
}

#[test]
fn the_runner_refuses_a_job_folder_root_didnt_take() {
    let r = rig();
    r.server_step(&job(Who::Build, "one"));
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        assert!(check_job_dir(&r.tag().join("job")).is_err());
    }
}
