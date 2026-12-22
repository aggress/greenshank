//! Telling that an nginx reload took (docs/root-kinds.md, "The reload is confirmed"). Only
//! nginx's own processes are read: the pids in its unit's cgroup
//! (`/sys/fs/cgroup/system.slice/nginx.service/cgroup.procs`), which no other user's process
//! can join. A reload took when, after `systemctl reload nginx` succeeded:
//! - the master is the same process (same pid and start time), the unit's main pid;
//! - every worker it had before is gone or says it is shutting down (its title ends in
//!   `is shutting down`); a crashed worker that nginx simply restarted doesn't do that;
//! - and it has at least one child it didn't have before.
//!
//! Read from `/proc` (or a test folder laid out the same way). (t78).

use std::collections::BTreeSet;
use std::path::Path;

use crate::Refused;

/// One process, from `/proc/<pid>/stat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Proc {
    pub pid: u32,
    /// Field 4 of stat.
    pub ppid: u32,
    /// Field 22 of stat (`starttime`, clock ticks since boot): with the pid, which process it is.
    pub start: u64,
}

/// A process and its title (`/proc/<pid>/cmdline`, its NUL bytes read as spaces, trimmed).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Seen {
    pub proc: Proc,
    pub title: String,
}

/// Read `bytes` as a plain ASCII decimal (no sign) that fits in a `u64` at most `max`.
fn decimal(bytes: &[u8], max: u64) -> Result<u64, Refused> {
    if bytes.is_empty() || !bytes.iter().all(|b| b.is_ascii_digit()) {
        return Err(Refused("not plain ASCII decimal".into()));
    }
    let mut v: u64 = 0;
    for &b in bytes {
        v = v.checked_mul(10).and_then(|v| v.checked_add(u64::from(b - b'0'))).ok_or_else(|| Refused("number out of range".into()))?;
        if v > max {
            return Err(Refused("number out of range".into()));
        }
    }
    Ok(v)
}

/// Parse one `/proc/<pid>/stat` file's bytes. The second field, the command name, is in
/// parentheses and may hold any bytes but NUL, including spaces, `(`, `)`, a newline or
/// bytes that aren't UTF-8: it ends at the **last** `)`. Only the fields after it are used.
/// Every number must be plain ASCII decimal (no sign) that fits its type. Refused if anything
/// is missing, or the pid isn't `expected_pid`.
pub fn parse_stat(bytes: &[u8], expected_pid: u32) -> Result<Proc, Refused> {
    let open = bytes.iter().position(|b| *b == b'(').ok_or_else(|| Refused("no ( in stat".into()))?;
    let close = bytes.iter().rposition(|b| *b == b')').filter(|&c| c > open).ok_or_else(|| Refused("no ) after ( in stat".into()))?;
    // The pid is field 1, separated from `(` by a space; drop the trailing whitespace.
    let mut pid_end = open;
    while pid_end > 0 && matches!(bytes[pid_end - 1], b' ' | b'\t') {
        pid_end -= 1;
    }
    let pid = decimal(&bytes[..pid_end], u32::MAX as u64)? as u32;
    if pid != expected_pid {
        return Err(Refused("stat's pid isn't its folder's".into()));
    }
    // Fields after the name, space separated: state is field 3 (index 0 here), ppid is
    // field 4 (index 1), and starttime is field 22 (index 19).
    let fields: Vec<&[u8]> = bytes[close + 1..].split(|b| *b == b' ').filter(|f| !f.is_empty()).collect();
    const STARTTIME: usize = 19;
    if fields.len() <= STARTTIME {
        return Err(Refused("stat is missing fields".into()));
    }
    let ppid = decimal(fields[1], u32::MAX as u64)? as u32;
    let start = decimal(fields[STARTTIME], u64::MAX)?;
    Ok(Proc { pid, ppid, start })
}

/// The pids in a cgroup's `cgroup.procs`: one plain ASCII decimal pid (not 0) per line, each
/// line ending in `\n`. An empty file is an empty list. Anything else refuses.
pub fn cgroup_pids(text: &str) -> Result<Vec<u32>, Refused> {
    if text.is_empty() {
        return Ok(Vec::new());
    }
    if !text.ends_with('\n') {
        return Err(Refused("cgroup.procs must end with a newline".into()));
    }
    let mut out = Vec::new();
    for line in text.lines() {
        let pid = decimal(line.as_bytes(), u32::MAX as u64)? as u32;
        if pid == 0 {
            return Err(Refused("pid 0 in cgroup.procs".into()));
        }
        out.push(pid);
    }
    Ok(out)
}

/// Read each of `pids` under `proc_root` (`<pid>/stat` and `<pid>/cmdline`, as bytes). A
/// process that ended meanwhile (its folder or file is gone, or a read fails with `ESRCH`) is
/// left out; any other error refuses. `<pid>` must be a real folder, never followed through a
/// link.
pub fn read_procs(proc_root: &Path, pids: &[u32]) -> Result<Vec<Seen>, Refused> {
    let ended = |e: &std::io::Error| e.kind() == std::io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ESRCH);
    let mut out = Vec::new();
    for &pid in pids {
        let dir = proc_root.join(pid.to_string());
        let meta = match std::fs::symlink_metadata(&dir) {
            Ok(m) => m,
            Err(e) if ended(&e) => continue,
            Err(_) => return Err(Refused("can't stat pid folder".into())),
        };
        // A link (or anything but a folder) in place of a pid is left out, never followed.
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        let stat = match std::fs::read(dir.join("stat")) {
            Ok(b) => b,
            Err(e) if ended(&e) => continue,
            Err(_) => return Err(Refused("can't read stat".into())),
        };
        let cmdline = match std::fs::read(dir.join("cmdline")) {
            Ok(b) => b,
            Err(e) if ended(&e) => continue,
            Err(_) => return Err(Refused("can't read cmdline".into())),
        };
        let proc = parse_stat(&stat, pid)?;
        // NUL bytes read as spaces, then trimmed.
        let title: Vec<u8> = cmdline.iter().map(|b| if *b == 0 { b' ' } else { *b }).collect();
        let title = String::from_utf8_lossy(&title).trim().to_string();
        out.push(Seen { proc, title });
    }
    Ok(out)
}

/// nginx's pid file, or systemd's `MainPID`: one decimal number (not 0), optionally followed by
/// one `\n`, nothing else.
pub fn master_pid(text: &str) -> Result<u32, Refused> {
    let body = text.strip_suffix('\n').unwrap_or(text);
    let pid = decimal(body.as_bytes(), u32::MAX as u64)? as u32;
    if pid == 0 {
        return Err(Refused("pid 0".into()));
    }
    Ok(pid)
}

/// The master (`pid`) as it is now, and its children, from `seen`. Refused if the master isn't
/// there, or is there twice.
pub fn snapshot(seen: &[Seen], pid: u32) -> Result<(Proc, BTreeSet<Proc>), Refused> {
    let mut master = None;
    let mut children = BTreeSet::new();
    for s in seen {
        if s.proc.pid == pid {
            if master.is_some() {
                return Err(Refused("master appears twice".into()));
            }
            master = Some(s.proc);
        } else if s.proc.ppid == pid && s.proc.pid != pid {
            children.insert(s.proc);
        }
    }
    let master = master.ok_or_else(|| Refused("no such master".into()))?;
    Ok((master, children))
}

/// Whether the reload took (the rules at the top), judged from the state before (`master`,
/// `children`) and what is seen now. `Ok(false)` means not yet; `Err` means it can never be
/// confirmed: the master is gone, there twice, or another process has its pid. A process
/// counts as a child only if its ppid is the master's pid and it isn't the master itself.
pub fn reload_took(master: Proc, children: &BTreeSet<Proc>, now: &[Seen]) -> Result<bool, Refused> {
    let masters: Vec<&Seen> = now.iter().filter(|s| s.proc.pid == master.pid).collect();
    if masters.len() != 1 {
        return Err(Refused("master is gone or appears twice".into()));
    }
    if masters[0].proc.start != master.start {
        return Err(Refused("another process has the master's pid".into()));
    }
    // Every old worker must be gone or shutting down; one still serving means not a reload.
    for c in children {
        let still_serving = now.iter().find(|s| s.proc.pid == c.pid && s.proc.start == c.start).is_some_and(|w| !w.title.ends_with("is shutting down"));
        if still_serving {
            return Ok(false);
        }
    }
    // And it must have at least one child it didn't have before.
    let new_child = now.iter().any(|s| s.proc.ppid == master.pid && s.proc.pid != master.pid && !children.contains(&s.proc));
    Ok(new_child)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(pid: u32, ppid: u32, start: u64, title: &str) -> Seen {
        Seen { proc: Proc { pid, ppid, start }, title: title.into() }
    }

    #[test]
    fn a_snapshot_sees_only_direct_children_of_the_master() {
        let seen = [s(812, 1, 4500, "m"), s(813, 812, 4501, "w"), s(814, 813, 4502, "grandchild")];
        let (master, children) = snapshot(&seen, 812).unwrap();
        assert_eq!(master, Proc { pid: 812, ppid: 1, start: 4500 });
        assert_eq!(children, BTreeSet::from([Proc { pid: 813, ppid: 812, start: 4501 }]));
    }

    #[test]
    fn cgroup_pids_take_plain_pids_up_to_u32() {
        assert_eq!(cgroup_pids("4294967295\n").unwrap(), vec![4294967295]);
        assert!(cgroup_pids("4294967296\n").is_err(), "above u32");
    }
}
