//! Greenshank's own metrics for the monitoring (design §4.7), written as a node_exporter
//! textfile once a minute. `greenshank_p1_done` is worked out from facts on the build host every
//! time, never typed in by anyone: P1 holds only while every fact holds.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result};
use rusqlite::Connection;

/// The build's identity, for `gshank-server --version` and the `greenshank_build_info`
/// metric. Release builds set `GSHANK_RELEASE` and `GSHANK_COMMIT` at compile time; without
/// them this is a local build ("dev") of unknown commit.
macro_rules! env_or {
    ($var:literal, $fallback:literal) => {
        match option_env!($var) {
            Some(v) => v,
            None => $fallback,
        }
    };
}

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const RELEASE: &str = env_or!("GSHANK_RELEASE", "dev");
pub const COMMIT: &str = env_or!("GSHANK_COMMIT", "unknown");

/// Groups that would let the agent user act as root. Membership of the owner's own group
/// (named after the owner, as `useradd` makes it) counts too: it would let the agent act as them.
/// (`kvm` isn't here: it gives use of /dev/kvm only, and agents may run the
/// VM tests.)
const POWERFUL_GROUPS: &[&str] = &["sudo", "adm", "lxd", "docker", "incus-admin", "libvirt", "disk"];

/// What the facts are worked out from, all readable by the sandboxed server.
pub struct P1Inputs<'a> {
    pub passwd: &'a str,
    pub group: &'a str,
    /// The owner the `owner_*` facts are about (see [`write`]); None proves neither.
    pub owner: Option<&'a str>,
    /// Mode of the owner's home folder; None when it can't be found.
    pub home_mode: Option<u32>,
    /// Its POSIX access ACL (the `system.posix_acl_access` attribute), if it has one.
    pub home_acl: Option<Vec<u8>>,
    /// The `gshank` program every session runs and each folder above it: (path, owner, mode).
    pub tool_chain: Vec<(String, u32, u32)>,
}

/// The facts behind P1 ("agents get their own Linux user"), each true when it holds.
///
/// Some things P1 needs can't be seen from here, on purpose: the server's sandbox hides other
/// users' processes and the approver's home, so "no agent runs as alice" and "no repo keys left
/// in alice's ~/.ssh" are checked at the P1 sitting, not by this metric.
pub fn p1_facts(i: &P1Inputs, agent: &str) -> BTreeMap<&'static str, bool> {
    let user = i.passwd.lines().map(|l| l.split(':').collect::<Vec<_>>()).find(|f| f.first() == Some(&agent));
    let agent_exists = user.is_some();
    let agent_gid: Option<&str> = user.as_ref().and_then(|f| f.get(3).copied());
    let groups_of = |name: &str| -> Vec<String> {
        i.group
            .lines()
            .filter_map(|l| {
                let f: Vec<&str> = l.split(':').collect();
                let member = f.get(3)?.split(',').any(|m| m == name);
                member.then(|| f[0].to_string())
            })
            .collect()
    };
    let mut agent_groups = groups_of(agent);
    // The primary group (passwd's GID) counts too: an agent whose own group is sudo is in it.
    if let Some(gid) = agent_gid
        && let Some(g) = i.group.lines().map(|l| l.split(':').collect::<Vec<_>>()).find(|f| f.get(2) == Some(&gid))
    {
        agent_groups.push(g[0].to_string());
    }
    let tool_root_owned = !i.tool_chain.is_empty() && i.tool_chain.iter().all(|(_, uid, mode)| *uid == 0 && mode & 0o022 == 0);
    BTreeMap::from([
        ("agent_user_exists", agent_exists),
        ("agent_not_in_powerful_groups", agent_exists && !agent_groups.iter().any(|g| POWERFUL_GROUPS.contains(&g.as_str()) || i.owner == Some(g.as_str()))),
        // Others can't enter or read the approver's home, and no ACL lets anyone in: the agents'
        // repos live in their own home, so nothing needs passage.
        ("owner_home_closed_to_others", i.home_mode.is_some_and(|m| m & 0o007 == 0) && acl_names_no_one(i.home_acl.as_deref())),
        ("owner_not_in_lxd", i.owner.is_some_and(|o| !groups_of(o).iter().any(|g| g == "lxd"))),
        // No one but root can swap the gshank program every session runs.
        ("gshank_tool_root_owned", tool_root_owned),
    ])
}

/// A POSIX access ACL (version 2: a 4-byte header, then 8-byte entries of tag, perm, id)
/// that names no user and no group, so it gives no one more than the mode bits do. No ACL at
/// all is fine too; an ACL that can't be read is not.
fn acl_names_no_one(acl: Option<&[u8]>) -> bool {
    const USER: u16 = 0x02;
    const GROUP: u16 = 0x08;
    let Some(acl) = acl else { return true };
    if acl.len() < 4 || (acl.len() - 4) % 8 != 0 || acl[..4] != 2u32.to_le_bytes() {
        return false;
    }
    acl[4..].chunks(8).all(|e| !matches!(u16::from_le_bytes([e[0], e[1]]), USER | GROUP))
}

/// The access ACL of `path`, or None when it has none (or it can't be read).
fn read_acl(path: &Path) -> Option<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt;
    let p = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let name = c"system.posix_acl_access";
    let mut buf = vec![0u8; 4096];
    // SAFETY: both strings are NUL-terminated; buf is valid for buf.len() bytes.
    let n = unsafe { libc::getxattr(p.as_ptr(), name.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
    if n < 0 {
        return None;
    }
    buf.truncate(n as usize);
    Some(buf)
}

/// The installed `gshank` (beside this server) and every folder above it.
fn tool_chain() -> Vec<(String, u32, u32)> {
    use std::os::unix::fs::MetadataExt;
    let Ok(exe) = std::env::current_exe() else { return vec![] };
    let Some(dir) = exe.parent() else { return vec![] };
    let mut out = vec![];
    let mut p = Some(dir.join("gshank"));
    while let Some(path) = p {
        match std::fs::symlink_metadata(&path) {
            Ok(m) => out.push((path.display().to_string(), m.uid(), m.mode())),
            Err(_) => return vec![],
        }
        p = path.parent().map(Path::to_path_buf);
    }
    out
}

fn count(c: &Connection, sql: &str) -> i64 {
    c.query_row(sql, [], |r| r.get(0)).unwrap_or(-1)
}

/// Escape one label value for the Prometheus text format (as `label` in the receiver does):
/// `\` → `\\`, `"` → `\"`, newline → `\n`, and any other control byte → U+FFFD, so a value
/// can never break a line or its label out from under it.
pub(crate) fn esc(v: &str) -> String {
    let mut o = String::with_capacity(v.len());
    for c in v.chars() {
        match c {
            '\\' => o.push_str("\\\\"),
            '"' => o.push_str("\\\""),
            '\n' => o.push_str("\\n"),
            c if c.is_control() => o.push('\u{fffd}'),
            c => o.push(c),
        }
    }
    o
}

/// The metrics text: P1 facts, queues, waiting approvals, and outcomes so far.
pub fn render(c: &Connection, facts: &BTreeMap<&'static str, bool>, now_s: u64) -> String {
    let mut o = String::new();
    o.push_str("# HELP greenshank_build_info The server's version, release and commit.\n# TYPE greenshank_build_info gauge\n");
    o.push_str(&format!("greenshank_build_info{{version=\"{}\",release=\"{}\",commit=\"{}\"}} 1\n", esc(VERSION), esc(RELEASE), esc(COMMIT)));
    let p1 = facts.values().all(|v| *v);
    o.push_str("# HELP greenshank_p1_done 1 while every P1 fact holds (agents have their own, unprivileged Linux user).\n# TYPE greenshank_p1_done gauge\n");
    o.push_str(&format!("greenshank_p1_done{{service=\"greenshank\"}} {}\n", u8::from(p1)));
    o.push_str("# HELP greenshank_p1_fact Each fact behind greenshank_p1_done.\n# TYPE greenshank_p1_fact gauge\n");
    for (k, v) in facts {
        o.push_str(&format!("greenshank_p1_fact{{service=\"greenshank\",fact=\"{}\"}} {}\n", esc(k), u8::from(*v)));
    }
    o.push_str("# HELP greenshank_queued Work waiting or running.\n# TYPE greenshank_queued gauge\n");
    o.push_str(&format!("greenshank_queued{{service=\"greenshank\",kind=\"build\"}} {}\n", count(c, "SELECT count(*) FROM builds WHERE state IN ('queued','running')")));
    o.push_str(&format!(
        "greenshank_queued{{service=\"greenshank\",kind=\"deploy\"}} {}\n",
        count(c, "SELECT count(*) FROM deployments WHERE state IN ('queued','sending','running')")
    ));
    o.push_str("# HELP greenshank_pending_approvals Deployments waiting for the approver's passkey.\n# TYPE greenshank_pending_approvals gauge\n");
    o.push_str(&format!("greenshank_pending_approvals{{service=\"greenshank\"}} {}\n", count(c, "SELECT count(*) FROM deployments WHERE state = 'waiting_approval'")));
    o.push_str("# HELP greenshank_passkeys Passkeys Greenshank knows; a drop means one was removed.\n# TYPE greenshank_passkeys gauge\n");
    o.push_str(&format!("greenshank_passkeys{{service=\"greenshank\"}} {}\n", count(c, "SELECT count(*) FROM passkeys")));
    o.push_str("# HELP greenshank_deployments_total Finished deployments by the target's verdict.\n# TYPE greenshank_deployments_total counter\n");
    if let Ok(mut st) = c.prepare("SELECT outcome, count(*) FROM deployments WHERE state = 'finished' GROUP BY outcome ORDER BY outcome") {
        let rows = st.query_map([], |r| Ok((r.get::<_, Option<String>>(0)?, r.get::<_, i64>(1)?)));
        for (outcome, n) in rows.into_iter().flatten().flatten() {
            let outcome: String = outcome.unwrap_or_default().chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
            o.push_str(&format!("greenshank_deployments_total{{service=\"greenshank\",outcome=\"{}\"}} {n}\n", esc(&outcome)));
        }
    }
    o.push_str("# HELP greenshank_last_build_ok_timestamp_seconds When the last successful release build finished.\n# TYPE greenshank_last_build_ok_timestamp_seconds gauge\n");
    o.push_str(&format!(
        "greenshank_last_build_ok_timestamp_seconds{{service=\"greenshank\"}} {}\n",
        count(c, "SELECT coalesce(max(finished_ms), 0) / 1000 FROM builds WHERE ok = 1")
    ));
    o.push_str(
        "# HELP greenshank_metrics_written_timestamp_seconds When this file was written; alert if it goes stale.\n# TYPE greenshank_metrics_written_timestamp_seconds gauge\n",
    );
    o.push_str(&format!("greenshank_metrics_written_timestamp_seconds{{service=\"greenshank\"}} {now_s}\n"));
    o
}

/// The home folder in `/etc/passwd`'s entry for `name`, or None when there is no entry,
/// or its line is too short to name one.
fn home_of(passwd: &str, name: &str) -> Option<String> {
    passwd.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        (f.first() == Some(&name) && f.len() >= 7).then(|| f[5].to_string())
    })
}

/// Gather the facts from this machine and write the file atomically. `owner` is the login
/// the `alice_*` facts check: the `[web]` approver, else the config's only owner.
/// With `mesh`, the mesh's gauges are in the same file.
pub fn write(c: &Connection, path: &Path, agent: &str, owner: Option<&str>, now_s: u64, mesh: bool) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let passwd = std::fs::read_to_string("/etc/passwd").with_context(|| "cannot read /etc/passwd")?;
    let group = std::fs::read_to_string("/etc/group").with_context(|| "cannot read /etc/group")?;
    let home = owner.and_then(|o| home_of(&passwd, o));
    let inputs = P1Inputs {
        owner,
        passwd: &passwd,
        group: &group,
        home_mode: home.as_ref().and_then(|h| std::fs::metadata(h).ok().map(|m| m.permissions().mode())),
        home_acl: home.as_ref().and_then(|h| read_acl(Path::new(h))),
        tool_chain: tool_chain(),
    };
    let mut text = render(c, &p1_facts(&inputs, agent), now_s) + &audit_text(c)?;
    if mesh {
        text += &crate::mesh::render_metrics(c, now_s * 1000)?;
    }
    write_textfile(path, &text)
}

/// The push-audit gauges (docs/push-checks.md §3), from the `audit_state` table, appended to
/// the same textfile: the audit updates the table and this writer renders it, so the file has
/// one writer. Empty while no project has been audited.
fn audit_text(c: &Connection) -> Result<String> {
    Ok(crate::ciaudit::metrics(&crate::db::load_audit_states(c)?))
}

/// Write a node_exporter textfile atomically: a fresh temp file beside it (never through a
/// link, so a planted symlink is replaced by the rename, not written through), 0644 so
/// node_exporter reads it whatever the server's umask, then renamed into place.
fn write_textfile(path: &Path, text: &str) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let _ = std::fs::remove_file(path.with_extension("prom.tmp"));
    let mut f = std::fs::OpenOptions::new().create_new(true).write(true).mode(0o644).custom_flags(libc::O_NOFOLLOW).open(path.with_extension("prom.tmp"))?;
    f.write_all(text.as_bytes())?;
    f.sync_all()?;
    std::fs::set_permissions(path.with_extension("prom.tmp"), std::fs::Permissions::from_mode(0o644))?;
    std::fs::rename(path.with_extension("prom.tmp"), path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWD: &str = "root:x:0:0::/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\nagent:x:1001:1001::/home/agent:/bin/bash\n";

    fn root_tool() -> Vec<(String, u32, u32)> {
        vec![("/services/greenshank/bin/gshank".into(), 0, 0o100755), ("/services/greenshank/bin".into(), 0, 0o40755), ("/services".into(), 0, 0o40755), ("/".into(), 0, 0o40755)]
    }

    fn inputs<'a>(group: &'a str, home_mode: u32, acl: Option<Vec<u8>>) -> P1Inputs<'a> {
        P1Inputs { owner: Some("alice"), passwd: PASSWD, group, home_mode: Some(home_mode), home_acl: acl, tool_chain: root_tool() }
    }

    /// An ACL from (tag, perm, id) entries.
    fn acl(entries: &[(u16, u16, u32)]) -> Vec<u8> {
        let mut v = 2u32.to_le_bytes().to_vec();
        for (t, p, id) in entries {
            v.extend(t.to_le_bytes());
            v.extend(p.to_le_bytes());
            v.extend(id.to_le_bytes());
        }
        v
    }

    const AGENT_PASSAGE: &[(u16, u16, u32)] = &[(0x01, 7, u32::MAX), (0x02, 1, 1001), (0x04, 5, u32::MAX), (0x10, 1, u32::MAX), (0x20, 0, u32::MAX)];

    #[test]
    fn p1_holds_only_when_every_fact_does() {
        let groups = "sudo:x:27:alice\nagent:x:1001:\nkvm:x:992:agent\n";
        let good = p1_facts(&inputs(groups, 0o40750, None), "agent");
        assert!(good.values().all(|v| *v), "{good:?}");
        // Today on the build host: no agent user, and the approver in lxd until it was removed.
        let today = P1Inputs {
            owner: Some("alice"),
            passwd: "root:x:0:0::/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n",
            group: "lxd:x:110:alice\n",
            home_mode: Some(0o40755),
            home_acl: None,
            tool_chain: vec![],
        };
        let today = p1_facts(&today, "agent");
        assert!(!today["agent_user_exists"] && !today["owner_home_closed_to_others"] && !today["owner_not_in_lxd"] && !today["gshank_tool_root_owned"]);
        let in_sudo = p1_facts(&inputs("sudo:x:27:alice,agent\n", 0o40750, None), "agent");
        assert!(!in_sudo["agent_not_in_powerful_groups"]);
        let in_alices_group = p1_facts(&inputs("alice:x:1000:agent\n", 0o40750, None), "agent");
        assert!(!in_alices_group["agent_not_in_powerful_groups"]);
    }

    #[test]
    fn the_owners_home_comes_from_passwd() {
        assert_eq!(home_of(PASSWD, "alice").as_deref(), Some("/home/alice"));
        assert_eq!(home_of(PASSWD, "nobody"), None, "no entry means no home");
        assert_eq!(home_of("alice:x:1000:1000::\n", "alice"), None, "a line with too few fields names no home");
    }

    #[test]
    fn the_lxd_fact_follows_the_owner() {
        let lxd = |owner| p1_facts(&P1Inputs { owner, ..inputs("lxd:x:110:ann\n", 0o40750, None) }, "agent")["owner_not_in_lxd"];
        assert!(lxd(Some("alice")));
        assert!(!lxd(Some("ann")), "the owner in lxd");
        assert!(!lxd(None), "no owner proves nothing");
    }

    #[test]
    fn the_agents_own_primary_group_counts() {
        let passwd = "agent:x:1001:27::/home/agent:/bin/bash\n";
        let i = P1Inputs { owner: Some("alice"), passwd, group: "sudo:x:27:\n", home_mode: Some(0o40750), home_acl: None, tool_chain: root_tool() };
        assert!(!p1_facts(&i, "agent")["agent_not_in_powerful_groups"], "primary group sudo");
    }

    #[test]
    fn the_home_acl_may_name_no_one() {
        let closed = |a: &[(u16, u16, u32)]| p1_facts(&inputs("", 0o40750, Some(acl(a))), "agent")["owner_home_closed_to_others"];
        let plain = [(0x01, 7, u32::MAX), (0x04, 5, u32::MAX), (0x20, 0, u32::MAX)];
        assert!(closed(&plain));
        assert!(!closed(AGENT_PASSAGE), "not even passage for the agent: its repos live in its own home");
        let mut group = plain.to_vec();
        group.insert(2, (0x08, 1, 992));
        assert!(!closed(&group));
        assert!(!p1_facts(&inputs("", 0o40750, Some(vec![1, 2, 3])), "agent")["owner_home_closed_to_others"], "unreadable ACL fails");
    }

    #[test]
    fn the_tool_and_its_folders_must_be_roots_and_not_writable_by_others() {
        let with = |chain: Vec<(String, u32, u32)>| p1_facts(&P1Inputs { tool_chain: chain, ..inputs("", 0o40750, None) }, "agent")["gshank_tool_root_owned"];
        assert!(with(root_tool()));
        let mut alices_services = root_tool();
        alices_services[2].1 = 1000; // /services owned by alice: they could rename it away
        assert!(!with(alices_services));
        let mut group_writable = root_tool();
        group_writable[1].2 = 0o40775;
        assert!(!with(group_writable));
        assert!(!with(vec![]), "not found means not proven");
    }

    #[test]
    fn the_build_info_line_names_version_release_and_commit() {
        let d = tempfile::tempdir().unwrap();
        let c = crate::db::open(&d.path().join("g.db")).unwrap();
        let text = render(&c, &p1_facts(&inputs("", 0o40700, None), "agent"), 1_800_000_000);
        assert!(text.contains("# HELP greenshank_build_info") && text.contains("# TYPE greenshank_build_info gauge"), "\n{text}");
        let line = format!("greenshank_build_info{{version=\"{}\",release=\"{}\",commit=\"{}\"}} 1", esc(VERSION), esc(RELEASE), esc(COMMIT));
        assert!(text.contains(&line), "\n{line}\n{text}");
    }

    #[test]
    fn renders_from_the_database() {
        let d = tempfile::tempdir().unwrap();
        let c = crate::db::open(&d.path().join("g.db")).unwrap();
        let facts = p1_facts(&inputs("", 0o40700, None), "agent");
        let text = render(&c, &facts, 1_800_000_000);
        assert!(text.contains("greenshank_p1_done{service=\"greenshank\"} 1"), "{text}");
        assert!(text.contains("greenshank_pending_approvals{service=\"greenshank\"} 0") && text.contains("greenshank_queued{service=\"greenshank\",kind=\"deploy\"} 0"));
        assert!(text.contains("greenshank_metrics_written_timestamp_seconds{service=\"greenshank\"} 1800000000"));
    }

    #[test]
    fn label_values_are_escaped_so_they_cannot_break_the_line() {
        assert_eq!(esc("plain text"), "plain text");
        assert_eq!(esc("a\\b"), "a\\\\b");
        assert_eq!(esc("say \"hi\""), "say \\\"hi\\\"");
        assert_eq!(esc("line\nbreak"), "line\\nbreak");
        assert_eq!(esc("a\x00b"), "a\u{fffd}b", "a NUL becomes the replacement character");
        assert_eq!(esc("a\tb"), "a\u{fffd}b", "so does a tab");
        assert_eq!(esc("a\x1b[31m"), "a\u{fffd}[31m", "the ESC byte, not the rest");
        assert_eq!(esc("müller ✓"), "müller ✓", "ordinary non-ASCII passes");
    }

    #[test]
    fn each_fact_gets_its_own_line_with_its_value() {
        let d = tempfile::tempdir().unwrap();
        let c = crate::db::open(&d.path().join("g.db")).unwrap();
        // The agent in sudo and alice in lxd: two facts down, so p1 is 0.
        let facts = p1_facts(&inputs("sudo:x:27:agent\nlxd:x:110:alice\n", 0o40700, None), "agent");
        assert!(!facts.values().all(|v| *v));
        let text = render(&c, &facts, 42);
        assert!(text.contains("greenshank_p1_done{service=\"greenshank\"} 0"), "\n{text}");
        for (k, v) in &facts {
            assert!(text.contains(&format!("greenshank_p1_fact{{service=\"greenshank\",fact=\"{k}\"}} {}", u8::from(*v))), "missing or wrong line for {k}:\n{text}");
        }
    }

    #[test]
    fn the_counts_follow_the_database() {
        let d = tempfile::tempdir().unwrap();
        let c = crate::db::open(&d.path().join("g.db")).unwrap();
        c.execute("INSERT INTO projects (name, repo, created_ms, created_by) VALUES ('p', '/srv/repo/p', 1, 't')", []).unwrap();
        c.execute("INSERT INTO envs (name, host, project, app, gated) VALUES ('e', 'h', 'p', 'a', 0)", []).unwrap();
        for (state, ok, finished_ms) in [("queued", "NULL", "NULL"), ("running", "NULL", "NULL"), ("finished", "1", "1800000123"), ("finished", "0", "999000000")] {
            c.execute(&format!("INSERT INTO builds (project, commit_id, release, state, ok, finished_ms, requested_by, created_ms) VALUES ('p', 'c1', 'v1', '{state}', {ok}, {finished_ms}, 't', 1)"), []).unwrap();
        }
        for (state, outcome) in [("waiting_approval", "NULL"), ("sending", "NULL"), ("finished", "'deployed'"), ("finished", "'deployed'"), ("finished", "'rolled_back'")] {
            c.execute(&format!("INSERT INTO deployments (env, release, commit_id, artifact, hotfix, state, outcome, requested_by, created_ms) VALUES ('e', 'v1', 'c1', 'a', 0, '{state}', {outcome}, 't', 1)"), []).unwrap();
        }
        let text = render(&c, &p1_facts(&inputs("", 0o40700, None), "agent"), 1_800_000_000);
        assert!(text.contains("greenshank_queued{service=\"greenshank\",kind=\"build\"} 2"), "\n{text}");
        assert!(text.contains("greenshank_queued{service=\"greenshank\",kind=\"deploy\"} 1"), "\n{text}");
        assert!(text.contains("greenshank_pending_approvals{service=\"greenshank\"} 1"), "\n{text}");
        assert!(text.contains("greenshank_deployments_total{service=\"greenshank\",outcome=\"deployed\"} 2"), "\n{text}");
        assert!(text.contains("greenshank_deployments_total{service=\"greenshank\",outcome=\"rolled_back\"} 1"), "\n{text}");
        assert!(text.contains("greenshank_last_build_ok_timestamp_seconds{service=\"greenshank\"} 1800000"), "\n{text}");
    }

    #[test]
    fn an_outcome_is_sanitised_to_a_label_before_it_is_written() {
        let d = tempfile::tempdir().unwrap();
        let c = crate::db::open(&d.path().join("g.db")).unwrap();
        c.execute("INSERT INTO projects (name, repo, created_ms, created_by) VALUES ('p', '/srv/repo/p', 1, 't')", []).unwrap();
        c.execute("INSERT INTO envs (name, host, project, app, gated) VALUES ('e', 'h', 'p', 'a', 0)", []).unwrap();
        for (outcome, label) in [("weird- stuff!", "weirdstuff"), ("", "")] {
            c.execute(&format!("INSERT INTO deployments (env, release, commit_id, artifact, hotfix, state, outcome, requested_by, created_ms) VALUES ('e', 'v1', 'c1', 'a', 0, 'finished', '{outcome}', 't', 1)"), []).unwrap();
            let text = render(&c, &p1_facts(&inputs("", 0o40700, None), "agent"), 1);
            assert!(text.contains(&format!("greenshank_deployments_total{{service=\"greenshank\",outcome=\"{label}\"}} 1")), "\n{text}");
        }
    }

    #[test]
    fn a_path_without_an_acl_reports_none() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("f");
        std::fs::write(&p, b"x").unwrap();
        assert!(read_acl(&p).is_none(), "no ACL means None, which the fact counts as fine");
    }

    fn draw(x: &mut u64, n: usize) -> usize {
        *x ^= *x << 13;
        *x ^= *x >> 7;
        *x ^= *x << 17;
        (*x % n.max(1) as u64) as usize
    }

    /// What `esc` should leave behind, written plain: every control character but `\n`
    /// becomes U+FFFD, the rest kept.
    fn ref_map(s: &str) -> String {
        s.chars().map(|c| if c.is_control() && c != '\n' { '\u{fffd}' } else { c }).collect()
    }

    /// The test's own unescape: `\\`, `\"` and `\n` come back; nothing else may be escaped.
    fn unesc(o: &str) -> String {
        let mut out = String::new();
        let mut it = o.chars();
        while let Some(c) = it.next() {
            if c == '\\' {
                match it.next() {
                    Some('\\') => out.push('\\'),
                    Some('"') => out.push('"'),
                    Some('n') => out.push('\n'),
                    other => panic!("bad escape {other:?} in {o:?}"),
                }
            } else {
                out.push(c);
            }
        }
        out
    }

    #[test]
    fn esc_random_is_safe_to_show_and_unescapes_to_the_input() {
        const POOL: &[char] = &['a', 'b', 'c', 'k', 'm', 'r', 't', 'z', ' ', '\\', '"', '\n', '\r', '\t', '\u{1b}', '\u{7f}', '}', ',', '=', '\u{e}', '\u{4e2d}'];
        let mut x: u64 = 0x9e3779b97f4a7c15;
        for i in 0..10000 {
            let s: String = (0..draw(&mut x, 31))
                .map(|_| match draw(&mut x, 12) {
                    0 => char::from(draw(&mut x, 0x20) as u8),          // a random C0 control
                    1 => char::from((0x80 + draw(&mut x, 0x20)) as u8), // a random C1 control
                    _ => POOL[draw(&mut x, POOL.len())],
                })
                .collect();
            let o = esc(&s);
            // No control character at all, hence no newline.
            assert!(o.chars().all(|c| !c.is_control()), "string {i}: a control character in the output: {o:?}");
            // No unescaped quote, and every backslash starts one of the three escapes.
            let mut escaped = false;
            for c in o.chars() {
                if escaped {
                    assert!(matches!(c, '\\' | '"' | 'n'), "string {i}: a bad escape in {o:?}");
                    escaped = false;
                } else if c == '\\' {
                    escaped = true;
                } else {
                    assert!(c != '"', "string {i}: an unescaped quote in {o:?}");
                }
            }
            assert!(!escaped, "string {i}: a dangling backslash in {o:?}");
            // The small unescape gives back the input with each other control char as U+FFFD.
            assert_eq!(unesc(&o), ref_map(&s), "string {i}: {s:?} -> {o:?}");
        }
    }
}
