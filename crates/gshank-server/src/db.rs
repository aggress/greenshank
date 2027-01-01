//! SQLite state (design §4.2). The schema is versioned with `PRAGMA user_version`; each
//! migration runs once, in a transaction. The audit log refuses updates and deletes.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;

use crate::ciaudit::{AuditKind, State, TagState};

const MIGRATIONS: &[&str] = &[
    // 1: the audit log and projects. Deployments, builds and envs arrive with their features.
    r#"
    CREATE TABLE audit (
        id      INTEGER PRIMARY KEY,
        at_ms   INTEGER NOT NULL,
        actor   TEXT NOT NULL,   -- Linux user name, or "uid:<n>" when unknown
        via     TEXT NOT NULL,   -- "cli" or "web"
        action  TEXT NOT NULL,   -- e.g. "GET /v1/whoami"
        detail  TEXT NOT NULL,
        outcome INTEGER NOT NULL -- HTTP status
    );
    CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT, 'the audit log is append-only'); END;
    CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT, 'the audit log is append-only'); END;
    CREATE TABLE projects (
        name       TEXT PRIMARY KEY,
        repo       TEXT NOT NULL,
        created_ms INTEGER NOT NULL,
        created_by TEXT NOT NULL
    );
    "#,
    // 2: deploy targets and deployments.
    r#"
    CREATE TABLE envs (
        name    TEXT PRIMARY KEY,
        host    TEXT NOT NULL,
        project TEXT NOT NULL REFERENCES projects(name),
        app     TEXT NOT NULL,
        gated   INTEGER NOT NULL
    );
    CREATE TABLE deployments (
        id           INTEGER PRIMARY KEY,
        env          TEXT NOT NULL REFERENCES envs(name),
        release      TEXT NOT NULL,
        commit_id    TEXT NOT NULL,
        artifact     TEXT NOT NULL,
        hotfix       INTEGER NOT NULL,
        state        TEXT NOT NULL,  -- waiting_approval | sending | finished
        statement    TEXT,           -- the exact text sent (and, for gated envs, signed)
        outcome      TEXT,           -- the target's verdict: deployed, rolled_back, refused, ...
        message      TEXT,
        requested_by TEXT NOT NULL,
        created_ms   INTEGER NOT NULL,
        finished_ms  INTEGER
    );
    "#,
    // 3: release builds; a deployment names the build it ships, so its release,
    // commit and artifact always describe each other.
    r#"
    CREATE TABLE builds (
        id           INTEGER PRIMARY KEY,
        project      TEXT NOT NULL REFERENCES projects(name),
        commit_id    TEXT NOT NULL,
        release      TEXT NOT NULL,
        state        TEXT NOT NULL,  -- queued | running | finished
        ok           INTEGER,        -- 1 built and stored, 0 failed
        artifact     TEXT,
        glibc        TEXT,           -- newest glibc any binary needs, e.g. "2.39"
        message      TEXT,
        requested_by TEXT NOT NULL,
        created_ms   INTEGER NOT NULL,
        finished_ms  INTEGER
    );
    ALTER TABLE deployments ADD COLUMN build_id INTEGER REFERENCES builds(id);
    "#,
    // 4: the toolchain each release was built with, for rebuilding it later.
    r#"
    ALTER TABLE builds ADD COLUMN toolchain TEXT;
    "#,
    // 5: passkeys and approvals. The server's copy of the keys is a convenience
    // (an early check); each gated target checks against the keys pinned in its own
    // root-owned settings.
    r#"
    CREATE TABLE passkeys (
        id            INTEGER PRIMARY KEY,
        credential_id TEXT NOT NULL UNIQUE,
        public_key    TEXT NOT NULL,   -- es256:<base64url SPKI>, as pinned in envs.toml
        name          TEXT NOT NULL,
        created_ms    INTEGER NOT NULL,
        created_by    TEXT NOT NULL
    );
    ALTER TABLE deployments ADD COLUMN approval TEXT;      -- the passkey assertion (JSON)
    ALTER TABLE deployments ADD COLUMN decided_by TEXT;
    ALTER TABLE deployments ADD COLUMN decided_ms INTEGER;
    "#,
    // 6: building new release tags by themselves. The pattern is set by the owner on
    // the server, never by the repo. Tags seen before the first look are not built.
    r#"
    ALTER TABLE projects ADD COLUMN release_tags TEXT;
    ALTER TABLE projects ADD COLUMN tags_baselined INTEGER NOT NULL DEFAULT 0;
    CREATE TABLE seen_tags (
        project       TEXT NOT NULL REFERENCES projects(name),
        tag           TEXT NOT NULL,
        commit_id     TEXT NOT NULL,
        first_seen_ms INTEGER NOT NULL,
        PRIMARY KEY (project, tag)
    );
    "#,
    // 7: how a release build runs the project's tests. Per project, set by the owner
    // on the server, never from the repo. All three are nullable: a null means "the default
    //", so a project can set just the time limit, say, and leave the rest alone.
    r#"
    ALTER TABLE projects ADD COLUMN test_minutes INTEGER;
    ALTER TABLE projects ADD COLUMN test_jobs INTEGER;
    ALTER TABLE projects ADD COLUMN test_tz TEXT;
    "#,
    // 8: the "same build first" gate: a deploy to this env needs the same artifact
    // fingerprint to have finished healthy (outcome 'deployed') on another env first. Set by
    // the owner on the server, never from the repo.
    r#"
    ALTER TABLE envs ADD COLUMN needs_same_build TEXT;
    "#,
    // 9: what a release tells the approver (its [deploy] section, deploy-model §6): the
    // migration line, if any, and the notes (a JSON array of one-line strings). Both null
    // for builds before this, and for releases that declare nothing.
    r#"
    ALTER TABLE builds ADD COLUMN migrations TEXT;
    ALTER TABLE builds ADD COLUMN notes TEXT;
    "#,
    // 10: the "at least build" gate: a deploy to this env needs another env to be
    // running a build at least as new as the named one (e.g. a module needs the server it
    // plugs into to know its config keys). Both columns set together, or both null. Set by
    // the owner on the server, never from the repo.
    r#"
    ALTER TABLE envs ADD COLUMN needs_at_least_env TEXT;
    ALTER TABLE envs ADD COLUMN needs_at_least_build INTEGER;
    "#,
    // 11: the third-party files a release fetched (deploy-model §2 "Fetched"): a JSON
    // array of { to, url, sha256, size }. Null for builds before this, and for releases that
    // fetch nothing. Stored like the migration line and notes.
    r#"
    ALTER TABLE builds ADD COLUMN fetch TEXT;
    "#,
    // 12: a deploy the machine accepted and is applying on its own (docs/receiver-wiring.md):
    // state 'running', watched until the machine's outcome for watch_seq arrives or
    // watch_until_ms is reached. Both null when nothing is being watched.
    r#"
    ALTER TABLE deployments ADD COLUMN watch_seq INTEGER;
    ALTER TABLE deployments ADD COLUMN watch_until_ms INTEGER;
    "#,
    // 13: a watch that is a root change held for the approver (docs/apply-root.md §5): it waits
    // up to a day, so a restarted server keeps watching it until its deadline, where a
    // short ordinary watch is given up on as unknown.
    r#"
    ALTER TABLE deployments ADD COLUMN waiting_root INTEGER NOT NULL DEFAULT 0;
    "#,
    // 14: recorded checks before pushes (docs/push-checks.md). Rows are only
    // ever added and kept for good, like the audit table.
    r#"
    CREATE TABLE push_checks (
        id           INTEGER PRIMARY KEY,
        at_ms        INTEGER NOT NULL,
        actor        TEXT NOT NULL,   -- the Linux user, from the CLI socket
        remote       TEXT NOT NULL,   -- the remote URL, credentials stripped
        "commit"     TEXT NOT NULL,   -- the 40-hex commit checked (tags peeled)
        refs         TEXT NOT NULL,   -- the refs pushed, as git gave them; [] for --record
        verdict      TEXT NOT NULL,   -- passed | failed | lost
        kind         TEXT NOT NULL,   -- push | advisory | cached | record
        dirty        INTEGER NOT NULL,
        run_id       TEXT NOT NULL,   -- the local check's id (c-YYYYMMDD-HHMMSS-xxxx)
        steps_hash   TEXT NOT NULL,
        gshank_build TEXT NOT NULL
    );
    CREATE TRIGGER push_checks_no_update BEFORE UPDATE ON push_checks BEGIN SELECT RAISE(ABORT, 'push_checks is append-only'); END;
    CREATE TRIGGER push_checks_no_delete BEFORE DELETE ON push_checks BEGIN SELECT RAISE(ABORT, 'push_checks is append-only'); END;
    -- INSERT OR REPLACE deletes the old row without firing a DELETE trigger: refuse it here,
    -- and for the audit log too.
    CREATE TRIGGER push_checks_no_replace BEFORE INSERT ON push_checks WHEN EXISTS (SELECT 1 FROM push_checks WHERE id = NEW.id) BEGIN SELECT RAISE(ABORT, 'push_checks is append-only'); END;
    CREATE TRIGGER audit_no_replace BEFORE INSERT ON audit WHEN EXISTS (SELECT 1 FROM audit WHERE id = NEW.id) BEGIN SELECT RAISE(ABORT, 'the audit log is append-only'); END;
    "#,
    // 15: the push audit's per-project state. Unlike push_checks and audit, this
    // is mutable: the list_main job rewrites the main columns each round, and the tag poller
    // rewrites the tag columns. Each writer touches only its own columns, so they never
    // clobber each other; the state survives a restart so an alert is not re-noted.
    r#"
    CREATE TABLE audit_state (
        project            TEXT PRIMARY KEY,
        unchecked          INTEGER NOT NULL,   -- main holds a commit no passing check covered
        main_commit        TEXT,               -- the last main commit seen
        unchecked_since_ms INTEGER,            -- when the current streak began; null while fine
        audited_ok         INTEGER NOT NULL,   -- the last audit ran and saw main
        last_success_ms    INTEGER,            -- when the audit last saw main; null until then
        tag_name           TEXT,               -- the newest release tag looked at
        tag_unchecked      INTEGER,            -- 1 while that tag's commit has no passing check
        noted              TEXT                -- unchecked | unaudited | skipped; null while fine
    );
    "#,
    // 16: root steps (docs/root-step.md): one script at one commit, for one host, run as
    // root there once the approver has approved it with their passkey and typed its number on the
    // host. The statement is made with the row (its step is the id) and never changes.
    r#"
    CREATE TABLE root_steps (
        id           INTEGER PRIMARY KEY,
        project      TEXT NOT NULL REFERENCES projects(name),
        host         TEXT NOT NULL,
        commit_id    TEXT NOT NULL,
        script       TEXT NOT NULL,
        args         TEXT NOT NULL,  -- as in the statement: tokens one space apart
        statement    TEXT NOT NULL,  -- greenshank-rootstep/1, the exact text signed
        state        TEXT NOT NULL,  -- waiting_approval | sending | finished
        outcome      TEXT,           -- root_step_waiting (on the host), refused, rejected, not_sent, unknown, expired
        message      TEXT,
        approval     TEXT,           -- the passkey assertion, JSON
        requested_by TEXT NOT NULL,
        created_ms   INTEGER NOT NULL,
        decided_by   TEXT,
        decided_ms   INTEGER,
        finished_ms  INTEGER
    );
    "#,
    // 17: the identity mesh's approved tables and requests (mesh.rs).
    crate::mesh::MIGRATION,
    // 18: the approver says a root step sent to its host has run there (the server can't see it).
    r#"
    ALTER TABLE root_steps ADD COLUMN done_ms INTEGER;
    ALTER TABLE root_steps ADD COLUMN done_by TEXT;
    "#,
    // 19: when a build left the queue, so a row can say how long it waited and ran.
    r#"
    ALTER TABLE builds ADD COLUMN started_ms INTEGER;
    "#,
    // 20: the stored artifact's sha256 and each file's.
    r#"
    ALTER TABLE builds ADD COLUMN sha256 TEXT;
    ALTER TABLE builds ADD COLUMN files TEXT;
    "#,
    // 21: an owner lifts the hour's hold a rejected root step puts on its asker (docs/root-step-hosts.md §3).
    r#"
    ALTER TABLE root_steps ADD COLUMN hold_cleared_by TEXT;
    "#,
    // 22: a host keeps only its newest root step, so an older one still open there no longer
    // waits once a newer one reaches it; and the owner's note when closing a step.
    r#"
    ALTER TABLE root_steps ADD COLUMN replaced_by INTEGER;
    ALTER TABLE root_steps ADD COLUMN done_note TEXT;
    UPDATE root_steps SET replaced_by = (
        SELECT min(n.id) FROM root_steps n WHERE n.host = root_steps.host AND n.outcome = 'root_step_waiting' AND n.id > root_steps.id
    ) WHERE outcome IN ('root_step_waiting', 'unknown') AND done_ms IS NULL;
    "#,
    // 23: a root step tied to a deployment can't be approved until that deployment has deployed
    // (a step once ran 43 s before the deployment it needed had applied there).
    r#"
    ALTER TABLE root_steps ADD COLUMN after_deployment INTEGER;
    "#,
    // 24: how the host says a root step ended (apply-root records it, status reports it).
    r#"
    ALTER TABLE root_steps ADD COLUMN host_ending TEXT;
    "#,
    // 25: the asker's reason, in words, for every notice of the step.
    r#"
    ALTER TABLE root_steps ADD COLUMN why TEXT;
    "#,
    // 26: what a release does, in one sentence of the asking project's, for its approval page.
    r#"
    ALTER TABLE deployments ADD COLUMN why TEXT;
    "#,
    // 27: what defines passing for each build (docs/cedar-releases.md §2), for the approval policy.
    r#"
    ALTER TABLE builds ADD COLUMN check_fp TEXT;
    "#,
    // 28: the project's own check steps as each release build ran them (docs/cedar-releases.md §1).
    r#"
    ALTER TABLE builds ADD COLUMN checks TEXT;
    "#,
    // 29: root's signed build line from the build host, and the server's check of it
    // (docs/cedar-signer-receiver.md §1b).
    r#"
    ALTER TABLE builds ADD COLUMN line TEXT;
    ALTER TABLE builds ADD COLUMN line_sig TEXT;
    ALTER TABLE builds ADD COLUMN line_check TEXT;
    "#,
];

pub fn open(path: &Path) -> Result<Connection> {
    let mut c = Connection::open(path).with_context(|| format!("cannot open {}", path.display()))?;
    c.pragma_update(None, "journal_mode", "WAL")?;
    c.pragma_update(None, "foreign_keys", true)?;
    c.pragma_update(None, "synchronous", "FULL")?;
    migrate(&mut c)?;
    Ok(c)
}

/// Copy the database at `from` while the server may be using it (SQLite's `VACUUM INTO`, one
/// consistent snapshot), into `to`: a new file in a new folder, both private (0700 and
/// 0600), never over anything that exists. The copy must pass `integrity_check`.
pub fn copy(from: &Path, to: &Path) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    let folder = to.parent().filter(|p| !p.as_os_str().is_empty()).context("the copy needs a folder of its own")?;
    std::fs::DirBuilder::new().mode(0o700).create(folder).with_context(|| format!("cannot make the new folder {}", folder.display()))?;
    let src = Connection::open_with_flags(from, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX)
        .with_context(|| format!("cannot open {}", from.display()))?;
    let dest = to.to_str().context("the copy's path must be text")?;
    src.execute("VACUUM INTO ?1", [dest]).with_context(|| format!("cannot copy {} to {}", from.display(), to.display()))?;
    std::fs::set_permissions(to, std::fs::Permissions::from_mode(0o600))?;
    let c = Connection::open_with_flags(to, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let check: String = c.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
    if check != "ok" {
        anyhow::bail!("the copy at {} failed integrity_check: {check}", to.display());
    }
    Ok(())
}

pub fn schema_version(c: &Connection) -> Result<i64> {
    Ok(c.pragma_query_value(None, "user_version", |r| r.get(0))?)
}

fn migrate(c: &mut Connection) -> Result<()> {
    let have = schema_version(c)? as usize;
    if have > MIGRATIONS.len() {
        anyhow::bail!("the database is from a newer Greenshank (schema {have}); refusing to touch it");
    }
    for (i, sql) in MIGRATIONS.iter().enumerate().skip(have) {
        let tx = c.transaction()?;
        tx.execute_batch(sql).with_context(|| format!("migration {}", i + 1))?;
        tx.pragma_update(None, "user_version", (i + 1) as i64)?;
        tx.commit()?;
    }
    Ok(())
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct AuditEntry {
    pub id: i64,
    pub at_ms: i64,
    pub actor: String,
    pub via: String,
    pub action: String,
    pub detail: String,
    pub outcome: i64,
}

pub fn audit(c: &Connection, at_ms: u64, actor: &str, via: &str, action: &str, detail: &str, outcome: u16) -> Result<()> {
    c.execute("INSERT INTO audit (at_ms, actor, via, action, detail, outcome) VALUES (?1, ?2, ?3, ?4, ?5, ?6)", params![at_ms as i64, actor, via, action, detail, outcome])?;
    Ok(())
}

pub fn recent_audit(c: &Connection, limit: u32) -> Result<Vec<AuditEntry>> {
    let mut st = c.prepare("SELECT id, at_ms, actor, via, action, detail, outcome FROM audit ORDER BY id DESC LIMIT ?1")?;
    let rows =
        st.query_map([limit], |r| Ok(AuditEntry { id: r.get(0)?, at_ms: r.get(1)?, actor: r.get(2)?, via: r.get(3)?, action: r.get(4)?, detail: r.get(5)?, outcome: r.get(6)? }))?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

/// The verdicts and kinds a push check may carry (docs/push-checks.md §2).
pub const PUSH_CHECK_VERDICTS: &[&str] = &["passed", "failed", "lost"];
pub const PUSH_CHECK_KINDS: &[&str] = &["push", "advisory", "cached", "record"];

/// One recorded push check (docs/push-checks.md §2). The table is append-only.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct PushCheck {
    pub id: i64,
    pub at_ms: i64,
    pub actor: String,
    pub remote: String,
    pub commit: String,
    pub refs: Vec<String>,
    pub verdict: String,
    pub kind: String,
    pub dirty: bool,
    pub run_id: String,
    pub steps_hash: String,
    pub gshank_build: String,
}

/// What a push check records: everything the table holds but `id` and `at_ms`.
#[derive(Debug, Clone)]
pub struct NewPushCheck {
    pub actor: String,
    pub remote: String,
    pub commit: String,
    pub refs: Vec<String>,
    pub verdict: String,
    pub kind: String,
    pub dirty: bool,
    pub run_id: String,
    pub steps_hash: String,
    pub gshank_build: String,
}

pub fn add_push_check(c: &Connection, at_ms: u64, p: &NewPushCheck) -> Result<i64> {
    let refs_json = serde_json::to_string(&p.refs)?;
    c.execute(
        "INSERT INTO push_checks (at_ms, actor, remote, \"commit\", refs, verdict, kind, dirty, run_id, steps_hash, gshank_build) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![at_ms as i64, p.actor, p.remote, p.commit, refs_json, p.verdict, p.kind, p.dirty as i64, p.run_id, p.steps_hash, p.gshank_build],
    )?;
    Ok(c.last_insert_rowid())
}

/// The rows recorded for a commit, oldest first. Both the pre-push hook and the
/// audit read them.
pub fn push_checks_for(c: &Connection, commit: &str) -> Result<Vec<PushCheck>> {
    let mut st =
        c.prepare("SELECT id, at_ms, actor, remote, \"commit\", refs, verdict, kind, dirty, run_id, steps_hash, gshank_build FROM push_checks WHERE \"commit\" = ?1 ORDER BY id")?;
    let rows = st.query_map([commit], |r| {
        let refs_raw: String = r.get(5)?;
        let refs: Vec<String> = serde_json::from_str(&refs_raw).map_err(|e| rusqlite::Error::FromSqlConversionFailure(5, rusqlite::types::Type::Text, Box::new(e)))?;
        Ok(PushCheck {
            id: r.get(0)?,
            at_ms: r.get(1)?,
            actor: r.get(2)?,
            remote: r.get(3)?,
            commit: r.get(4)?,
            refs,
            verdict: r.get(6)?,
            kind: r.get(7)?,
            dirty: r.get::<_, i64>(8)? != 0,
            run_id: r.get(9)?,
            steps_hash: r.get(10)?,
            gshank_build: r.get(11)?,
        })
    })?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

/// A recorded pass for exactly this commit, steps hash and gshank build: the
/// run's id. Every kind counts, wherever the commit was pushed; a dirty run and
/// a non-passed verdict never do.
pub fn passed(c: &Connection, commit: &str, steps_hash: &str, gshank_build: &str) -> Result<Option<String>> {
    let sql = "SELECT run_id FROM push_checks WHERE \"commit\" = ?1 AND steps_hash = ?2 AND gshank_build = ?3 AND verdict = 'passed' AND dirty = 0 ORDER BY id DESC LIMIT 1";
    Ok(c.query_row(sql, params![commit, steps_hash, gshank_build], |r| r.get(0)).optional()?)
}

/// Whether any recorded pass covers this commit (docs/push-checks.md §3): verdict passed and
/// not dirty, any kind, any steps hash, any gshank build, any remote. A database error fails
/// the audit round loudly rather than reading as "unchecked".
pub fn passed_any(c: &Connection, commit: &str) -> Result<bool> {
    let n: i64 = c.query_row("SELECT count(*) FROM push_checks WHERE \"commit\" = ?1 AND verdict = 'passed' AND dirty = 0", params![commit], |r| r.get(0))?;
    Ok(n > 0)
}

/// Load every project's audit state. `noted` comes from the table, so a restart never
/// re-notes an unchanged problem (and never clears a firing one): the audit log stays one
/// line per state change, not one per restart.
pub fn load_audit_states(c: &Connection) -> Result<BTreeMap<String, State>> {
    let mut st = c.prepare("SELECT project, unchecked, main_commit, unchecked_since_ms, audited_ok, last_success_ms, tag_name, tag_unchecked, noted FROM audit_state")?;
    let rows = st.query_map([], |r| {
        let tag = match (r.get::<_, Option<String>>(6)?, r.get::<_, Option<i64>>(7)?) {
            (Some(name), Some(unchecked)) => Some(TagState { name, unchecked: unchecked != 0 }),
            _ => None,
        };
        let noted: Option<String> = r.get(8)?;
        Ok((
            r.get::<_, String>(0)?,
            State {
                unchecked: r.get::<_, i64>(1)? != 0,
                main_commit: r.get(2)?,
                unchecked_since_ms: r.get::<_, Option<i64>>(3)?.map(|v| v as u64),
                audited_ok: r.get::<_, i64>(4)? != 0,
                last_success_ms: r.get::<_, Option<i64>>(5)?.map(|v| v as u64),
                tag,
                noted: kind_of_text(noted.as_deref()),
            },
        ))
    })?;
    Ok(rows.collect::<std::result::Result<BTreeMap<_, _>, _>>()?)
}

/// The text of each audit kind in the `audit_state` table; `None` is fine.
fn kind_text(k: Option<AuditKind>) -> Option<&'static str> {
    match k {
        Some(AuditKind::Unchecked) => Some("unchecked"),
        Some(AuditKind::Unaudited) => Some("unaudited"),
        Some(AuditKind::Skipped) => Some("skipped"),
        None => None,
    }
}
fn kind_of_text(t: Option<&str>) -> Option<AuditKind> {
    match t {
        Some("unchecked") => Some(AuditKind::Unchecked),
        Some("unaudited") => Some(AuditKind::Unaudited),
        Some("skipped") => Some(AuditKind::Skipped),
        _ => None,
    }
}

/// Record a project's main state (the list_main job's columns). The tag columns are left
/// alone: the tag poller owns them, and this upsert must not clobber a gauge it just set.
pub fn save_main_state(c: &Connection, project: &str, s: &State) -> Result<()> {
    c.execute(
        "INSERT INTO audit_state (project, unchecked, main_commit, unchecked_since_ms, audited_ok, last_success_ms, noted)\n         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)\n         ON CONFLICT(project) DO UPDATE SET unchecked = excluded.unchecked, main_commit = excluded.main_commit, unchecked_since_ms = excluded.unchecked_since_ms, audited_ok = excluded.audited_ok, last_success_ms = excluded.last_success_ms, noted = excluded.noted",
        params![project, s.unchecked as i64, s.main_commit, s.unchecked_since_ms.map(|v| v as i64), s.audited_ok as i64, s.last_success_ms.map(|v| v as i64), kind_text(s.noted)],
    )?;
    Ok(())
}

/// Record the newest release tag's gauge (the tag poller's columns). A new row is made with
/// the main columns at their "never audited" values; an existing row keeps them.
pub fn set_tag_state(c: &Connection, project: &str, tag: &str, unchecked: bool) -> Result<()> {
    c.execute(
        "INSERT INTO audit_state (project, unchecked, main_commit, unchecked_since_ms, audited_ok, last_success_ms, tag_name, tag_unchecked)\n         VALUES (?1, 0, NULL, NULL, 0, NULL, ?2, ?3)\n         ON CONFLICT(project) DO UPDATE SET tag_name = excluded.tag_name, tag_unchecked = excluded.tag_unchecked",
        params![project, tag, unchecked as i64],
    )?;
    Ok(())
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Project {
    pub name: String,
    pub repo: String,
    pub created_ms: i64,
    pub created_by: String,
    /// Tags matching this are built by themselves.
    pub release_tags: Option<String>,
    /// The tags already there when the pattern was set have been recorded, so only new ones
    /// get built from here on.
    pub tags_baselined: bool,
    /// How long the release build's test step may take (minutes); the default when null.
    pub test_minutes: Option<i64>,
    /// How many jobs the release build's test step runs with; the default when null.
    pub test_jobs: Option<i64>,
    /// The timezone the release build's test step runs in (e.g. `Europe/London`); the
    /// default (`UTC`) when null.
    pub test_tz: Option<String>,
}

pub fn add_project(c: &Connection, name: &str, repo: &str, now_ms: u64, by: &str) -> Result<bool> {
    let n = c.execute("INSERT OR IGNORE INTO projects (name, repo, created_ms, created_by) VALUES (?1, ?2, ?3, ?4)", params![name, repo, now_ms as i64, by])?;
    Ok(n == 1)
}

/// Point a project at another git URL (owner only: a repo renamed, its public code
/// moved out). Returns the old URL, or None if there is no such project. When the URL changes,
/// the tags seen in the old repo are forgotten and the tag poller starts over (as
/// set_release_tags does): its next look only records the new repo's tags, so none of them
/// is built as new or reported as moved. Callers limited to the project see only push checks
/// to the new remote from then on.
pub fn set_project_repo(c: &Connection, name: &str, repo: &str) -> Result<Option<String>> {
    let tx = c.unchecked_transaction()?;
    let old: Option<String> = tx.query_row("SELECT repo FROM projects WHERE name = ?1", [name], |r| r.get(0)).optional()?;
    if old.as_deref().is_some_and(|o| o != repo) {
        tx.execute("UPDATE projects SET repo = ?2, tags_baselined = 0 WHERE name = ?1", params![name, repo])?;
        tx.execute("DELETE FROM seen_tags WHERE project = ?1", [name])?;
    }
    tx.commit()?;
    Ok(old)
}

pub fn projects(c: &Connection) -> Result<Vec<Project>> {
    let mut st = c.prepare("SELECT name, repo, created_ms, created_by, release_tags, tags_baselined, test_minutes, test_jobs, test_tz FROM projects ORDER BY name")?;
    let rows = st.query_map([], |r| {
        Ok(Project {
            name: r.get(0)?,
            repo: r.get(1)?,
            created_ms: r.get(2)?,
            created_by: r.get(3)?,
            release_tags: r.get(4)?,
            tags_baselined: r.get(5)?,
            test_minutes: r.get(6)?,
            test_jobs: r.get(7)?,
            test_tz: r.get(8)?,
        })
    })?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

/// Set a project's release test settings (owner only). Each `None` leaves that
/// setting as it is; the range and zone checks are done by the caller before this is called.
pub fn set_test_settings(c: &Connection, project: &str, minutes: Option<i64>, jobs: Option<i64>, tz: Option<&str>) -> Result<bool> {
    let n = c.execute("UPDATE projects SET test_minutes = ?2, test_jobs = ?3, test_tz = ?4 WHERE name = ?1", params![project, minutes, jobs, tz])?;
    Ok(n == 1)
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Env {
    pub name: String,
    pub host: String,
    pub project: String,
    pub app: String,
    pub gated: bool,
    /// The "same build first" gate: this env's deploys need the same artifact to be
    /// healthy on that env. `None` means no gate.
    pub needs_same_build: Option<String>,
    /// The "at least build" gate: this env's deploys need that env to be running a
    /// build at least as new as `needs_at_least_build`. Set together, or both `None`.
    pub needs_at_least_env: Option<String>,
    pub needs_at_least_build: Option<i64>,
}

pub fn add_env(c: &Connection, e: &Env) -> Result<bool> {
    let n = c.execute("INSERT OR IGNORE INTO envs (name, host, project, app, gated) VALUES (?1, ?2, ?3, ?4, ?5)", params![e.name, e.host, e.project, e.app, e.gated])?;
    Ok(n == 1)
}

pub fn envs(c: &Connection) -> Result<Vec<Env>> {
    let mut st = c.prepare("SELECT name, host, project, app, gated, needs_same_build, needs_at_least_env, needs_at_least_build FROM envs ORDER BY name")?;
    let rows = st.query_map([], |r| {
        Ok(Env {
            name: r.get(0)?,
            host: r.get(1)?,
            project: r.get(2)?,
            app: r.get(3)?,
            gated: r.get(4)?,
            needs_same_build: r.get(5)?,
            needs_at_least_env: r.get(6)?,
            needs_at_least_build: r.get(7)?,
        })
    })?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

/// Set or clear an env's "same build first" gate (owner only; the other env's existence, the
/// same-project rule and loop checks are done by the caller). `None` clears it.
pub fn set_env_needs_same_build(c: &Connection, env: &str, on: Option<&str>) -> Result<bool> {
    let n = c.execute("UPDATE envs SET needs_same_build = ?2 WHERE name = ?1", params![env, on])?;
    Ok(n == 1)
}

/// Set or clear an env's "at least build" gate (owner only; the other env's existence and
/// the build's project and success are checked by the caller). `None` clears it.
pub fn set_env_needs_at_least(c: &Connection, env: &str, on: Option<(&str, i64)>) -> Result<bool> {
    let (env_name, build) = on.map(|(e, b)| (Some(e), Some(b))).unwrap_or((None, None));
    let n = c.execute("UPDATE envs SET needs_at_least_env = ?2, needs_at_least_build = ?3 WHERE name = ?1", params![env, env_name, build])?;
    Ok(n == 1)
}

pub fn env(c: &Connection, name: &str) -> Result<Option<Env>> {
    Ok(envs(c)?.into_iter().find(|e| e.name == name))
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Deployment {
    pub id: i64,
    pub build: Option<i64>,
    /// Who approved or rejected it on the web page (gated envs).
    pub decided_by: Option<String>,
    pub env: String,
    pub release: String,
    pub commit: String,
    pub artifact: String,
    pub hotfix: bool,
    pub state: String,
    pub statement: Option<String>,
    pub outcome: Option<String>,
    pub message: Option<String>,
    pub requested_by: String,
    pub created_ms: i64,
    /// When it was approved or rejected on the web page (gated envs).
    pub decided_ms: Option<i64>,
    pub finished_ms: Option<i64>,
    /// The machine's sequence number the build host watches it under (the number apply-root asks for).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seq: Option<i64>,
    /// What the release does, in one sentence of the asker's; none from an older CLI.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
}

/// A deployment of `build` (whose release, commit and artifact it copies) to `env`.
pub fn new_deployment(c: &Connection, env: &str, b: &Build, hotfix: bool, state: &str, by: &str, now_ms: u64) -> Result<i64> {
    let artifact = b.artifact.as_deref().context("the build has no artifact")?;
    c.execute(
        "INSERT INTO deployments (env, build_id, release, commit_id, artifact, hotfix, state, requested_by, created_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![env, b.id, b.release, b.commit, artifact, hotfix, state, by, now_ms as i64],
    )?;
    Ok(c.last_insert_rowid())
}

/// What deployment `id` does, in the asker's sentence, set as it is made.
pub fn set_deployment_why(c: &Connection, id: i64, why: &str) -> Result<()> {
    c.execute("UPDATE deployments SET why = ?2 WHERE id = ?1", params![id, why])?;
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
pub struct RootStep {
    pub id: i64,
    pub project: String,
    pub host: String,
    pub commit: String,
    pub script: String,
    pub args: String,
    /// Never sent by the API: its sha256 is the code the approver types from their phone page, and the
    /// agent that asked mustn't be able to hand it to them another way.
    #[serde(skip_serializing)]
    pub statement: String,
    pub state: String,
    pub outcome: Option<String>,
    pub message: Option<String>,
    pub requested_by: String,
    pub created_ms: i64,
    pub decided_by: Option<String>,
    pub finished_ms: Option<i64>,
    /// When the approver (or the owner) said it has run on its host.
    pub done_ms: Option<i64>,
    /// The owner's note when closing it.
    pub done_note: Option<String>,
    /// Who said it has run: `web:<name>` for the approver's button, else the owner's account.
    pub done_by: Option<String>,
    /// The newer step that reached the same host: the host keeps only its newest, so this one
    /// no longer waits there (run, declined or replaced).
    pub replaced_by: Option<i64>,
    /// The deployment this step waits for: it can't be approved until that one has deployed.
    pub after_deployment: Option<i64>,
    /// How its host says it ended (`ran`, `failed` or `declined`), when the host reported it.
    pub host_ending: Option<String>,
    /// The asker's reason, in words (at most 120 characters), shown wherever the step is.
    pub why: Option<String>,
    /// What the step is now, in one word: waiting_approval, sending, waiting_on_host, run,
    /// failed_on_host, declined_on_host, superseded, window_closed, or its outcome (rejected, refused, not_sent, unknown, expired).
    pub status: String,
}

impl RootStep {
    /// Sent to its host, where it waits for the approver to run it: until they say it has run, or
    /// its statement's window closes (the host refuses it after that).
    pub fn waits_on_host(&self, now_ms: u64) -> bool {
        self.outcome.as_deref() == Some("root_step_waiting")
            && self.done_ms.is_none()
            && self.replaced_by.is_none()
            && gshank_statement::RootStep::parse(&self.statement).is_ok_and(|s| s.not_after.saturating_mul(1000) > now_ms)
    }

    /// Waits on its host, or may: sent but its delivery's answer was lost (`unknown`), so the
    /// host may hold it. Before a new step for that host, the host is asked.
    pub fn may_wait_on_host(&self, now_ms: u64) -> bool {
        matches!(self.outcome.as_deref(), Some("root_step_waiting" | "unknown"))
            && self.done_ms.is_none()
            && self.replaced_by.is_none()
            && gshank_statement::RootStep::parse(&self.statement).is_ok_and(|s| s.not_after.saturating_mul(1000) > now_ms)
    }

    /// Whether its host may yet report how it ended: as [`Self::may_wait_on_host`], and
    /// for [`ENDING_GRACE_MS`] after its window, for a step answered near the end that ran on.
    pub fn may_end_on_host(&self, now_ms: u64) -> bool {
        matches!(self.outcome.as_deref(), Some("root_step_waiting" | "unknown"))
            && self.done_ms.is_none()
            && self.replaced_by.is_none()
            && gshank_statement::RootStep::parse(&self.statement).is_ok_and(|s| s.not_after.saturating_mul(1000).saturating_add(ENDING_GRACE_MS) > now_ms)
    }

    /// `status`, worked out from the row at `now_ms`.
    fn status_at(&self, now_ms: u64) -> String {
        match (self.state.as_str(), self.outcome.as_deref()) {
            (s @ ("waiting_approval" | "sending"), _) => s.to_string(),
            (_, Some("root_step_waiting" | "unknown")) if self.done_ms.is_some() => match self.host_ending.as_deref() {
                Some("failed") => "failed_on_host".to_string(),
                Some("declined") => "declined_on_host".to_string(),
                _ => "run".to_string(),
            },
            (_, Some("root_step_waiting" | "unknown")) if self.replaced_by.is_some() => "superseded".to_string(),
            (_, Some("root_step_waiting")) if self.waits_on_host(now_ms) => "waiting_on_host".to_string(),
            (_, Some("root_step_waiting")) => "window_closed".to_string(),
            (_, Some(o)) => o.to_string(),
            (s, None) => s.to_string(),
        }
    }
}

/// A new root step, its statement made from its id by `statement(id)`, in one transaction:
/// refused (`Ok(None)`) while another step for the same host waits for the approver or is being
/// sent, so at most one waits per host.
#[allow(clippy::too_many_arguments)] // each is a distinct fact about the step
pub fn new_root_step(
    c: &Connection,
    project: &str,
    host: &str,
    commit: &str,
    script: &str,
    args: &str,
    by: &str,
    now_ms: u64,
    statement: impl FnOnce(i64) -> String,
) -> Result<Option<(i64, String)>> {
    new_root_step_after(c, project, host, commit, script, args, by, now_ms, None, None, statement)
}

/// `new_root_step`, tied to deployment `after`: it can't be approved until that one has deployed.
#[allow(clippy::too_many_arguments)] // each is a distinct fact about the step
pub fn new_root_step_after(
    c: &Connection,
    project: &str,
    host: &str,
    commit: &str,
    script: &str,
    args: &str,
    by: &str,
    now_ms: u64,
    after: Option<i64>,
    why: Option<&str>,
    statement: impl FnOnce(i64) -> String,
) -> Result<Option<(i64, String)>> {
    // The server's one connection is behind a mutex, so nothing else writes in between.
    let tx = c.unchecked_transaction()?;
    let busy: i64 = tx.query_row("SELECT count(*) FROM root_steps WHERE host = ?1 AND state IN ('waiting_approval', 'sending')", [host], |r| r.get(0))?;
    if busy > 0 {
        return Ok(None);
    }
    tx.execute(
        "INSERT INTO root_steps (project, host, commit_id, script, args, statement, state, requested_by, created_ms, after_deployment, why) VALUES (?1, ?2, ?3, ?4, ?5, '', 'waiting_approval', ?6, ?7, ?8, ?9)",
        params![project, host, commit, script, args, by, now_ms as i64, after, why],
    )?;
    let id = tx.last_insert_rowid();
    let text = statement(id);
    tx.execute("UPDATE root_steps SET statement = ?2 WHERE id = ?1", params![id, text])?;
    tx.commit()?;
    Ok(Some((id, text)))
}

pub fn root_steps(c: &Connection, id: Option<i64>, limit: u32) -> Result<Vec<RootStep>> {
    let mut st = c.prepare(
        "SELECT id, project, host, commit_id, script, args, statement, state, outcome, message, requested_by, created_ms, decided_by, finished_ms, done_ms, done_note, replaced_by, after_deployment, done_by, host_ending, why FROM root_steps WHERE ?1 IS NULL OR id = ?1 ORDER BY id DESC LIMIT ?2",
    )?;
    let now = gshank_core::time::now_ms();
    let rows = st.query_map(params![id, limit], |r| {
        let mut x = RootStep {
            id: r.get(0)?,
            project: r.get(1)?,
            host: r.get(2)?,
            commit: r.get(3)?,
            script: r.get(4)?,
            args: r.get(5)?,
            statement: r.get(6)?,
            state: r.get(7)?,
            outcome: r.get(8)?,
            message: r.get(9)?,
            requested_by: r.get(10)?,
            created_ms: r.get(11)?,
            decided_by: r.get(12)?,
            finished_ms: r.get(13)?,
            done_ms: r.get(14)?,
            done_note: r.get(15)?,
            replaced_by: r.get(16)?,
            after_deployment: r.get(17)?,
            done_by: r.get(18)?,
            host_ending: r.get(19)?,
            why: r.get(20)?,
            status: String::new(),
        };
        x.status = x.status_at(now);
        Ok(x)
    })?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

/// Where a root step's deployment is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AfterDeployment {
    /// Not tied to one, or it has deployed: the step may be approved.
    Ready,
    /// Not finished yet: waiting for approval, queued or applying (its state).
    Waiting(i64, String),
    /// Finished another way (its outcome): this step won't become approvable.
    Ended(i64, String),
}

/// Where deployment `id` is, for a root step that waits for it.
pub fn after_deployment(c: &Connection, id: Option<i64>) -> Result<AfterDeployment> {
    let Some(id) = id else { return Ok(AfterDeployment::Ready) };
    let row: Option<(String, Option<String>)> = c.query_row("SELECT state, outcome FROM deployments WHERE id = ?1", [id], |r| Ok((r.get(0)?, r.get(1)?))).optional()?;
    Ok(match row {
        None => AfterDeployment::Ended(id, "missing".into()),
        Some((s, _)) if s != "finished" => AfterDeployment::Waiting(id, s),
        Some((_, Some(o))) if o == "deployed" => AfterDeployment::Ready,
        // Polling the machine may still settle an unknown outcome as deployed.
        Some((_, Some(o))) if o == "unknown" => AfterDeployment::Waiting(id, o),
        Some((_, o)) => AfterDeployment::Ended(id, o.unwrap_or_else(|| "unknown".into())),
    })
}

/// Whether root step `r` may be approved now: its own deployment has deployed, and none
/// of its project's deployments to that host is approved and still applying (one approved after
/// the step was asked for, or on another env there), so it can't run while a release changes.
pub fn root_step_gate(c: &Connection, r: &RootStep) -> Result<AfterDeployment> {
    let own = after_deployment(c, r.after_deployment)?;
    if own != AfterDeployment::Ready {
        return Ok(own);
    }
    let busy: Option<(i64, String)> = c
        .query_row(
            "SELECT d.id, d.state FROM deployments d JOIN envs e ON e.name = d.env WHERE e.project = ?1 AND e.host = ?2 AND d.state IN ('queued', 'sending') ORDER BY d.id DESC LIMIT 1",
            params![r.project, r.host],
            |x| Ok((x.get(0)?, x.get(1)?)),
        )
        .optional()?;
    Ok(busy.map_or(AfterDeployment::Ready, |(id, st)| AfterDeployment::Waiting(id, st)))
}

/// The deployments of `project` to an env on `host` that haven't finished, oldest first.
pub fn unfinished_deployments(c: &Connection, project: &str, host: &str) -> Result<Vec<i64>> {
    let mut st = c.prepare("SELECT d.id FROM deployments d JOIN envs e ON e.name = d.env WHERE e.project = ?1 AND e.host = ?2 AND d.state != 'finished' ORDER BY d.id")?;
    let ids = st.query_map(params![project, host], |r| r.get(0))?.collect::<std::result::Result<_, _>>()?;
    Ok(ids)
}

/// Deployment `id`'s env's project and host, if it exists.
pub fn deployment_place(c: &Connection, id: i64) -> Result<Option<(String, String)>> {
    Ok(c.query_row("SELECT e.project, e.host FROM deployments d JOIN envs e ON e.name = d.env WHERE d.id = ?1", [id], |r| Ok((r.get(0)?, r.get(1)?))).optional()?)
}

/// What waits for the approver's passkey: deployments and root steps (the pages' badge).
/// Root steps sent to their host and waiting there count too (`RootStep::waits_on_host`).
pub fn waiting_count(c: &Connection) -> Result<i64> {
    let asked: i64 =
        c.query_row("SELECT (SELECT count(*) FROM deployments WHERE state = 'waiting_approval') + (SELECT count(*) FROM root_steps WHERE state = 'waiting_approval')", [], |r| {
            r.get(0)
        })?;
    let now = gshank_core::time::now_ms();
    let mut st = c.prepare("SELECT statement FROM root_steps WHERE outcome = 'root_step_waiting' AND done_ms IS NULL AND replaced_by IS NULL")?;
    let on_host = st
        .query_map([], |r| r.get::<_, String>(0))?
        .filter_map(|t| t.ok())
        .filter(|t| gshank_statement::RootStep::parse(t).is_ok_and(|s| s.not_after.saturating_mul(1000) > now))
        .count();
    Ok(asked + on_host as i64)
}

/// How long a rejected root step holds back the account that asked for it, on that host.
pub const ROOT_STEP_HOLD_MS: u64 = 3600 * 1000;

/// The rejected step holding `by` back on `host` now, and when the hold ends (ms), if any:
/// rejected by the approver within the last hour and not lifted by an owner.
pub fn root_step_hold(c: &Connection, by: &str, host: &str, now_ms: u64) -> Result<Option<(i64, u64)>> {
    Ok(c.query_row(
        // A step rejected because the deployment it waited for failed isn't the asker's doing.
        "SELECT id, decided_ms FROM root_steps WHERE requested_by = ?1 AND host = ?2 AND outcome = 'rejected' AND hold_cleared_by IS NULL AND decided_ms > ?3
           AND (after_deployment IS NULL OR EXISTS (SELECT 1 FROM deployments d WHERE d.id = root_steps.after_deployment AND (d.state != 'finished' OR d.outcome = 'deployed')))
         ORDER BY decided_ms DESC LIMIT 1",
        params![by, host, now_ms.saturating_sub(ROOT_STEP_HOLD_MS) as i64],
        |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)? as u64 + ROOT_STEP_HOLD_MS)),
    )
    .optional()?)
}

/// An owner lifts the hold rejected step `id` puts on its asker. False if it wasn't rejected
/// or was lifted already.
pub fn clear_root_step_hold(c: &Connection, id: i64, by: &str) -> Result<bool> {
    Ok(c.execute("UPDATE root_steps SET hold_cleared_by = ?2 WHERE id = ?1 AND outcome = 'rejected' AND hold_cleared_by IS NULL", params![id, by])? == 1)
}

/// The approver says root step `id` has run on its host. False if it wasn't waiting there.
pub fn mark_root_step_done(c: &Connection, id: i64, by: &str, now_ms: u64) -> Result<bool> {
    // Only while it waits on its host: not after its window closed.
    let waits = root_steps(c, Some(id), 1)?.into_iter().next().is_some_and(|r| r.waits_on_host(now_ms));
    if !waits {
        return Ok(false);
    }
    Ok(c.execute(
        "UPDATE root_steps SET done_ms = ?2, done_by = ?3 WHERE id = ?1 AND outcome = 'root_step_waiting' AND done_ms IS NULL AND replaced_by IS NULL",
        params![id, now_ms as i64, by],
    )? == 1)
}

/// The owner closes root step `id` as run on its host, with a note: for a step the host can't
/// report on, whatever its window. False unless it was sent there and is still open.
pub fn close_root_step(c: &Connection, id: i64, by: &str, note: &str, now_ms: u64) -> Result<bool> {
    Ok(c.execute(
        "UPDATE root_steps SET done_ms = ?2, done_by = ?3, done_note = ?4 WHERE id = ?1 AND outcome IN ('root_step_waiting', 'unknown') AND done_ms IS NULL AND replaced_by IS NULL",
        params![id, now_ms as i64, by, note],
    )? == 1)
}

/// How long after a root step's window its host is still asked how it ended.
pub const ENDING_GRACE_MS: u64 = 2 * 3600 * 1000;

/// The host reports how root step `id` ended (`ran`, `failed` or `declined`, at `at_ms` by its
/// clock): closes it, whatever its window, if it was sent there and is still open.
pub fn host_ended_root_step(c: &Connection, id: i64, host: &str, ending: &str, at_ms: u64, now_ms: u64) -> Result<bool> {
    host_ended_root_step_with(c, id, host, ending, at_ms, now_ms, None, None, None)
}

/// The note a step's end leaves: when, then how the script ended and its last `SUMMARY` line as
/// the host passed them, cleaned and bounded again here. A host too old to pass them
/// leaves the note as before.
pub fn ending_note(host: &str, ending: &str, at_ms: u64, exit: Option<&str>, summary: Option<&str>, copied: Option<bool>) -> String {
    use gshank_receive::rootstep::{SUMMARY_MAX, bounded, clean_text, exit_ok, is_summary};
    let mut note = format!("{host} reports it {ending} at {}", gshank_statement::format_time(at_ms / 1000));
    let summary = summary.map(|s| bounded(clean_text(s).trim(), SUMMARY_MAX)).filter(|s| is_summary(s));
    match (exit.filter(|x| exit_ok(x)), summary) {
        (Some(x), Some(s)) => note.push_str(&format!(" ({x}): {s}")),
        // With no copy of the output (no log could be made), there was nothing to look in.
        (Some(x), None) if copied == Some(false) => note.push_str(&format!(" ({x}; output not copied)")),
        (Some(x), None) => note.push_str(&format!(" ({x}; no SUMMARY line)")),
        (None, Some(s)) => note.push_str(&format!(": {s}")),
        (None, None) => {}
    }
    note
}

/// [`host_ended_root_step`] with the script's exit and `SUMMARY` line, as [`ending_note`] words them.
#[allow(clippy::too_many_arguments)]
pub fn host_ended_root_step_with(
    c: &Connection,
    id: i64,
    host: &str,
    ending: &str,
    at_ms: u64,
    now_ms: u64,
    exit: Option<&str>,
    summary: Option<&str>,
    copied: Option<bool>,
) -> Result<bool> {
    if !matches!(ending, "ran" | "failed" | "declined") {
        return Ok(false);
    }
    let note = ending_note(host, ending, at_ms, exit, summary, copied);
    Ok(c.execute(
        "UPDATE root_steps SET done_ms = ?2, done_by = ?3, done_note = ?4, host_ending = ?5 WHERE id = ?1 AND host = ?6 AND outcome IN ('root_step_waiting', 'unknown') AND done_ms IS NULL AND replaced_by IS NULL AND ?7 >= COALESCE(decided_ms, created_ms) - 300000",
        params![id, now_ms as i64, format!("host:{host}"), note, ending, host, at_ms as i64],
    )? == 1)
}

/// The commit of the last step of `script` in `project` that reached `host` (for the page's
/// compare link): what the host's own diff starts from, if the approver ran it.
pub fn last_root_commit(c: &Connection, project: &str, host: &str, script: &str, before: i64) -> Result<Option<String>> {
    Ok(c.query_row(
        "SELECT commit_id FROM root_steps WHERE project = ?1 AND host = ?2 AND script = ?3 AND id < ?4 AND outcome = 'root_step_waiting' ORDER BY id DESC LIMIT 1",
        params![project, host, script, before],
        |r| r.get(0),
    )
    .optional()?)
}

/// Record the approval and mark the step as being sent. False if it no longer waits.
pub fn approve_root_step(c: &Connection, id: i64, approval: &str, by: &str, now_ms: u64) -> Result<bool> {
    let n = c.execute(
        "UPDATE root_steps SET state = 'sending', approval = ?2, decided_by = ?3, decided_ms = ?4 WHERE id = ?1 AND state = 'waiting_approval'",
        params![id, approval, by, now_ms as i64],
    )?;
    Ok(n == 1)
}

pub fn reject_root_step(c: &Connection, id: i64, by: &str, now_ms: u64) -> Result<bool> {
    let n = c.execute(
        "UPDATE root_steps SET state = 'finished', outcome = 'rejected', message = 'Rejected by you with your passkey.', decided_by = ?2, decided_ms = ?3, finished_ms = ?3 WHERE id = ?1 AND state = 'waiting_approval'",
        params![id, by, now_ms as i64],
    )?;
    Ok(n == 1)
}

pub fn finish_root_step(c: &Connection, id: i64, outcome: &str, message: &str, now_ms: u64) -> Result<()> {
    let tx = c.unchecked_transaction()?;
    tx.execute("UPDATE root_steps SET state = 'finished', outcome = ?2, message = ?3, finished_ms = ?4 WHERE id = ?1", params![id, outcome, message, now_ms as i64])?;
    if outcome == "root_step_waiting" {
        // Its host keeps only this newest step: older ones still open there no longer wait.
        tx.execute(
            "UPDATE root_steps SET replaced_by = ?1 WHERE host = (SELECT host FROM root_steps WHERE id = ?1) AND id < ?1 AND outcome IN ('root_step_waiting', 'unknown') AND done_ms IS NULL AND replaced_by IS NULL",
            [id],
        )?;
    }
    tx.commit()?;
    Ok(())
}

/// At start: a step left `sending` may or may not have reached its host (the host's own
/// record decides), and one whose approval window closed while waiting has expired.
pub fn settle_root_steps(c: &Connection, now_ms: u64, window_ms: u64) -> Result<usize> {
    let a = c.execute(
        "UPDATE root_steps SET state = 'finished', outcome = 'unknown', message = 'Greenshank restarted while sending it; the host may have it waiting. Ask for the step again if not.', finished_ms = ?1 WHERE state = 'sending'",
        [now_ms as i64],
    )?;
    let b = expire_root_steps(c, now_ms, window_ms)?;
    Ok(a + b)
}

/// Steps still waiting for the approver after their window: expired, so the host is free again.
/// And steps waiting for a deployment that ended without deploying (withdrawn, rejected, failed):
/// closed, as they could never be approved (step 60 kept waiting after deployment 261 was
/// withdrawn).
pub fn expire_root_steps(c: &Connection, now_ms: u64, window_ms: u64) -> Result<usize> {
    let a = c.execute(
        "UPDATE root_steps SET state = 'finished', outcome = 'expired', message = 'Not approved within its 24 hours.', finished_ms = ?1 WHERE state = 'waiting_approval' AND created_ms + ?2 <= ?1",
        params![now_ms as i64, window_ms as i64],
    )?;
    // Not for one superseded while the deploy approved over it is still queued: withdrawing that
    // one brings it back.
    let b = c.execute(
        "UPDATE root_steps SET state = 'finished', outcome = 'closed', finished_ms = ?1, \
         message = 'Closed by itself: deployment ' || after_deployment || COALESCE((SELECT ' ended ' || COALESCE(outcome, 'without an outcome') FROM deployments d WHERE d.id = root_steps.after_deployment), ' is gone') || ', without deploying, so this step could never be approved. The project asks again if it still needs it.' \
         WHERE state = 'waiting_approval' AND after_deployment IS NOT NULL AND NOT EXISTS (SELECT 1 FROM deployments d WHERE d.id = root_steps.after_deployment AND (d.state != 'finished' OR d.outcome IN ('deployed', 'unknown') \
           OR (d.outcome = 'superseded' AND EXISTS (SELECT 1 FROM deployments n WHERE d.message = 'Replaced by deployment ' || n.id || ', which you approved.' AND n.state = 'queued'))))",
        [now_ms as i64],
    )?;
    Ok(a + b)
}

/// The asker takes back its own root step while it waits for approval: withdrawing only stops a
/// step, so no passkey. False unless `by` asked for it and it still waits.
pub fn withdraw_root_step(c: &Connection, id: i64, by: &str, now_ms: u64) -> Result<bool> {
    Ok(c.execute(
        "UPDATE root_steps SET state = 'finished', outcome = 'withdrawn', message = 'Withdrawn by ' || ?2 || ', who asked for it.', finished_ms = ?3 WHERE id = ?1 AND state = 'waiting_approval' AND requested_by = ?2",
        params![id, by, now_ms as i64],
    )? == 1)
}

/// A gated deployment's statement, prepared for the approver to sign. Only while it waits.
pub fn set_prepared(c: &Connection, id: i64, statement: &str) -> Result<()> {
    c.execute("UPDATE deployments SET statement = ?2 WHERE id = ?1 AND state = 'waiting_approval'", params![id, statement])?;
    Ok(())
}

/// Record the approval of exactly `statement` and queue it. False if it was no longer
/// waiting, or the statement changed meanwhile.
/// Older requests for the same env still waiting are closed as `superseded` in the same
/// transaction: approving a deploy is choosing it over them.
pub fn approve(c: &Connection, id: i64, statement: &str, approval: &str, by: &str, now_ms: u64) -> Result<bool> {
    let tx = c.unchecked_transaction()?;
    let n = tx.execute(
        "UPDATE deployments SET state = 'queued', approval = ?3, decided_by = ?4, decided_ms = ?5 WHERE id = ?1 AND state = 'waiting_approval' AND statement = ?2",
        params![id, statement, approval, by, now_ms as i64],
    )?;
    if n != 1 {
        return Ok(false);
    }
    tx.execute(
        "UPDATE deployments SET state = 'finished', outcome = 'superseded', message = 'Replaced by deployment ' || ?1 || ', which you approved.', finished_ms = ?2 \
         WHERE env = (SELECT env FROM deployments WHERE id = ?1) AND state = 'waiting_approval' AND id < ?1",
        params![id, now_ms as i64],
    )?;
    tx.commit()?;
    Ok(true)
}

/// Undo `approve`'s superseding when the approved deploy was never sent (the queue was full):
/// the requests it closed wait for the approver again.
pub fn unsupersede(c: &Connection, id: i64) -> Result<usize> {
    Ok(c.execute(
        "UPDATE deployments SET state = 'waiting_approval', outcome = NULL, message = NULL, finished_ms = NULL \
         WHERE state = 'finished' AND outcome = 'superseded' AND message = 'Replaced by deployment ' || ?1 || ', which you approved.'",
        [id],
    )?)
}

/// The one who asked for a waiting deploy takes it back. Withdrawing can only stop a
/// deploy, so it needs no passkey; only the asker may, while it waits for approval. A deploy
/// held for a busy machine (still `queued`) may be withdrawn by the asker or by whoever
/// approved it; the requests its approval replaced wait for the approver again.
pub fn withdraw(c: &Connection, id: i64, by: &str, now_ms: u64) -> Result<bool> {
    let n = c.execute(
        "UPDATE deployments SET state = 'finished', outcome = 'withdrawn', \
         message = 'Withdrawn by ' || ?2 || CASE WHEN requested_by = ?2 THEN ', who asked for it.' ELSE ', who approved it.' END, finished_ms = ?3 \
         WHERE id = ?1 AND ((state = 'waiting_approval' AND requested_by = ?2) OR (state = 'queued' AND (requested_by = ?2 OR decided_by = ?2)))",
        params![id, by, now_ms as i64],
    )?;
    if n == 1 {
        unsupersede(c, id)?;
    }
    Ok(n == 1)
}

/// The newest other request for `env` still waiting after deployment `id`, if any.
pub fn newer_waiting(c: &Connection, env: &str, id: i64) -> Result<Option<i64>> {
    Ok(c.query_row("SELECT max(id) FROM deployments WHERE env = ?1 AND state = 'waiting_approval' AND id > ?2", params![env, id], |r| r.get(0))?)
}

pub fn reject(c: &Connection, id: i64, by: &str, now_ms: u64) -> Result<bool> {
    let n = c.execute(
        "UPDATE deployments SET state = 'finished', outcome = 'rejected', message = 'Rejected by you with your passkey.', decided_by = ?2, decided_ms = ?3, finished_ms = ?3 WHERE id = ?1 AND state = 'waiting_approval'",
        params![id, by, now_ms as i64],
    )?;
    Ok(n == 1)
}

pub fn approval(c: &Connection, id: i64) -> Result<Option<String>> {
    Ok(c.query_row("SELECT approval FROM deployments WHERE id = ?1", [id], |r| r.get(0))?)
}

#[derive(Debug, Clone, Serialize)]
pub struct Passkey {
    pub id: i64,
    pub credential_id: String,
    pub public_key: String,
    pub name: String,
    pub created_ms: i64,
}

pub fn add_passkey(c: &Connection, credential_id: &str, public_key: &str, name: &str, by: &str, now_ms: u64) -> Result<()> {
    c.execute(
        "INSERT INTO passkeys (credential_id, public_key, name, created_ms, created_by) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![credential_id, public_key, name, now_ms as i64, by],
    )?;
    Ok(())
}

/// Remove one passkey row, only if it still holds that key. False if it was already gone.
pub fn remove_passkey(c: &Connection, id: i64, public_key: &str) -> Result<bool> {
    Ok(c.execute("DELETE FROM passkeys WHERE id = ?1 AND public_key = ?2", params![id, public_key])? == 1)
}

pub fn passkeys(c: &Connection) -> Result<Vec<Passkey>> {
    let mut st = c.prepare("SELECT id, credential_id, public_key, name, created_ms FROM passkeys ORDER BY id")?;
    let rows = st.query_map([], |r| Ok(Passkey { id: r.get(0)?, credential_id: r.get(1)?, public_key: r.get(2)?, name: r.get(3)?, created_ms: r.get(4)? }))?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

/// What the server's records say is live on an env: the newest deploy that left its release
/// running there. `None` if nothing has been.
pub fn live_deployment(c: &Connection, env: &str) -> Result<Option<Deployment>> {
    let id: Option<i64> =
        c.query_row("SELECT id FROM deployments WHERE env = ?1 AND outcome IN ('deployed', 'locked_in_place') ORDER BY id DESC LIMIT 1", [env], |r| r.get(0)).optional()?;
    Ok(match id {
        Some(id) => deployments(c, Some(id), 1)?.into_iter().next(),
        None => None,
    })
}

/// What is live on an env: its newest finished deployment that the target accepted
/// (`outcome` 'deployed'). A rolled-back deploy doesn't count, so a later rollback leaves
/// the earlier accepted release live.
pub fn deployed_deployment(c: &Connection, env: &str) -> Result<Option<Deployment>> {
    let id: Option<i64> =
        c.query_row("SELECT id FROM deployments WHERE env = ?1 AND state = 'finished' AND outcome = 'deployed' ORDER BY id DESC LIMIT 1", [env], |r| r.get(0)).optional()?;
    Ok(match id {
        Some(id) => deployments(c, Some(id), 1)?.into_iter().next(),
        None => None,
    })
}

/// What the "same build first" gate looks for: the artifact is healthy on `env`
/// only when the env's newest deployment that reached the machine (sent, running or
/// finished) is a deployment of exactly `artifact` that finished `deployed`. An older
/// healthy deploy of the same artifact does not count if a newer one of it failed, another
/// build replaced it, or a deploy is in flight. Deployments that never left the server
/// (waiting for approval, queued, rejected, not sent) don't change what the machine runs,
/// so they don't count either way.
pub fn healthy_deployment_of(c: &Connection, env: &str, artifact: &str) -> Result<Option<Deployment>> {
    let Some(id) = c.query_row(&format!("SELECT id FROM deployments l WHERE l.env = ?1 AND {REACHED} ORDER BY l.id DESC LIMIT 1"), [env], |r| r.get::<_, i64>(0)).optional()?
    else {
        return Ok(None);
    };
    let Some(d) = deployments(c, Some(id), 1)?.into_iter().next() else {
        return Ok(None);
    };
    Ok((d.artifact == artifact && d.outcome.as_deref() == Some("deployed")).then_some(d))
}

/// Would giving `name` the rule "needs the same build on `other`" make a loop, following
/// `other`'s `needs_same_build` chain? (A needs B needs C needs A, in any length: the chain
/// is followed up to the number of envs, and a longer one must already be looping.)
pub fn needs_loop(envs: &[Env], name: &str, other: &str) -> bool {
    let mut cur = other.to_string();
    for _ in 0..=envs.len() {
        match envs.iter().find(|e| e.name == cur).and_then(|e| e.needs_same_build.clone()) {
            None => return false,
            Some(next) if next == name => return true,
            Some(next) => cur = next,
        }
    }
    true
}

/// An env's "at least build" gate, ready to check: the other env, the floor build
/// id, and what is live on the other env (its newest finished deployment that the target
/// accepted), as (build id, release, the build's project). `None` when the env has no gate.
pub struct AtLeastGate {
    /// The env that must be running at least the floor build.
    pub other: String,
    /// The project the other env runs; the live build must be a build of it.
    pub other_project: String,
    /// The floor: the gate holds from this build id onwards.
    pub needed: i64,
    /// What is live on the other env: (build id, release, the build's project).
    pub live: Option<(i64, String, String)>,
}

impl AtLeastGate {
    pub fn load(c: &Connection, env: &Env) -> Result<Option<AtLeastGate>> {
        let (Some(other), Some(needed)) = (env.needs_at_least_env.clone(), env.needs_at_least_build) else {
            return Ok(None);
        };
        let other_env = crate::db::env(c, &other)?.ok_or_else(|| anyhow::anyhow!("no env {other:?} (the at-least-build rule names it)"))?;
        let live = match deployed_deployment(c, &other)? {
            Some(d) => d.build.map(|b| {
                let release = d.release;
                let project = builds(c, Some(b), 1).ok().and_then(|v| v.into_iter().next()).map(|x| x.project).unwrap_or_default();
                (b, release, project)
            }),
            None => None,
        };
        Ok(Some(AtLeastGate { other, other_project: other_env.project, needed, live }))
    }

    /// Builds of one project are made in order, so a larger build id means a newer build:
    /// the gate holds when what is live on the other env is a build of that env's project
    /// whose id is at least the floor.
    pub fn met(&self) -> bool {
        matches!(&self.live, Some((id, _, p)) if p == &self.other_project && *id >= self.needed)
    }

    /// The plain refusal, e.g. "mon1-mon is running build 41 (v52); this needs build 45 or newer".
    pub fn refusal(&self) -> String {
        match &self.live {
            Some((id, release, _)) => format!("{} is running build {id} ({release}); this needs build {} or newer", self.other, self.needed),
            None => format!("{} has nothing running; this needs build {} or newer", self.other, self.needed),
        }
    }
}

/// Take a queued deployment to send it: true for exactly one caller, and never for one
/// that was withdrawn or already taken.
pub fn claim_deployment(c: &Connection, id: i64) -> Result<bool> {
    Ok(c.execute("UPDATE deployments SET state = 'sending', message = NULL WHERE id = ?1 AND state = 'queued'", [id])? == 1)
}

/// Note why a queued deployment waits. False if it is no longer queued.
pub fn hold_deployment(c: &Connection, id: i64, message: &str) -> Result<bool> {
    Ok(c.execute("UPDATE deployments SET message = ?2 WHERE id = ?1 AND state = 'queued'", params![id, message])? == 1)
}

/// Finish a deployment that is still queued (never sent). False if it had already moved on.
pub fn finish_queued(c: &Connection, id: i64, outcome: &str, message: &str, now_ms: u64) -> Result<bool> {
    Ok(c.execute(
        "UPDATE deployments SET state = 'finished', outcome = ?2, message = ?3, finished_ms = ?4 WHERE id = ?1 AND state = 'queued'",
        params![id, outcome, message, now_ms as i64],
    )? == 1)
}

pub fn set_deployment_state(c: &Connection, id: i64, state: &str) -> Result<()> {
    c.execute("UPDATE deployments SET state = ?2 WHERE id = ?1", params![id, state])?;
    Ok(())
}

pub fn set_statement(c: &Connection, id: i64, statement: &str) -> Result<()> {
    c.execute("UPDATE deployments SET statement = ?2 WHERE id = ?1", params![id, statement])?;
    Ok(())
}

pub fn finish_deployment(c: &Connection, id: i64, outcome: &str, message: &str, now_ms: u64) -> Result<()> {
    c.execute("UPDATE deployments SET state = 'finished', outcome = ?2, message = ?3, finished_ms = ?4 WHERE id = ?1", params![id, outcome, message, now_ms as i64])?;
    Ok(())
}

/// A deploy the machine accepted and is applying on its own (docs/receiver-wiring.md): it
/// becomes `running`, watched until the machine's outcome for `seq` arrives or `until_ms`
/// is reached, with `message` (e.g. the reply's, plus what is applying). `waiting_root`
/// marks a root change held for the approver (docs/apply-root.md §5), so a restarted server
/// keeps watching it while an ordinary watch is given up on.
pub fn start_watch(c: &Connection, id: i64, seq: i64, until_ms: i64, message: &str, waiting_root: bool) -> Result<()> {
    c.execute(
        "UPDATE deployments SET state = 'running', watch_seq = ?2, watch_until_ms = ?3, message = ?4, waiting_root = ?5 WHERE id = ?1",
        params![id, seq, until_ms, message, waiting_root],
    )?;
    Ok(())
}

/// One of the deployments the watcher is waiting on: (deployment id, the env's host, env,
/// the sequence number being watched, or none).
pub type Watch = (i64, String, String, Option<i64>);

/// The `running` deployments the watcher is waiting on, oldest first per host.
pub fn running_watches(c: &Connection) -> Result<Vec<Watch>> {
    let mut st = c.prepare("SELECT d.id, e.host, d.env, d.watch_seq FROM deployments d JOIN envs e ON e.name = d.env WHERE d.state = 'running' ORDER BY e.host, d.id")?;
    let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

/// Close one of the deployments the watcher is waiting on, but only while it is still
/// `running` and being watched with the same sequence number: something may have closed it
/// in between. True if the row changed.
pub fn finish_watch(c: &Connection, id: i64, seq: Option<i64>, outcome: &str, message: &str, now_ms: u64) -> Result<bool> {
    let n = c.execute(
        "UPDATE deployments SET state = 'finished', outcome = ?2, message = ?3, finished_ms = ?4 WHERE id = ?1 AND state = 'running' AND watch_seq = ?5",
        params![id, outcome, message, now_ms as i64, seq],
    )?;
    Ok(n == 1)
}

/// Replace a deployment's `unknown` outcome with what its machine reported later, but only
/// while it is still finished as `unknown` with the same watched sequence number. True if the
/// row changed.
///
/// Nor while a later deploy of the same env may have reached the machine: a machine's
/// sequence numbers can start again if its state is reset, so a later deploy's outcome could
/// carry the same number. Checked in the write itself, so one that starts while the machine
/// is being asked still counts.
pub fn settle_unknown(c: &Connection, id: i64, seq: i64, outcome: &str, message: &str) -> Result<bool> {
    let n = c.execute(
        &format!(
            "UPDATE deployments SET outcome = ?2, message = ?3 WHERE id = ?1 AND state = 'finished' AND outcome = 'unknown' AND watch_seq = ?4
             AND NOT EXISTS (SELECT 1 FROM deployments l WHERE l.env = deployments.env AND l.id > deployments.id AND {REACHED})"
        ),
        params![id, outcome, message, seq],
    )?;
    Ok(n == 1)
}

/// A deployment row that may have reached its machine: anything sending, running or
/// finished, except those refused before sending (`rejected` on the page, `not_sent`).
const REACHED: &str = "l.state IN ('sending', 'running', 'finished') AND COALESCE(l.outcome, '') NOT IN ('rejected', 'not_sent', 'superseded', 'withdrawn')";

/// Whether a deploy of `env` later than `id` may have reached its machine.
pub fn later_deploy_reached(c: &Connection, id: i64, env: &str) -> Result<bool> {
    Ok(c.query_row(&format!("SELECT EXISTS(SELECT 1 FROM deployments l WHERE l.env = ?2 AND l.id > ?1 AND {REACHED})"), params![id, env], |r| r.get(0))?)
}

/// The sequence number a deployment was (or is) watched for, if any.
pub fn watch_seq(c: &Connection, id: i64) -> Result<Option<i64>> {
    let s: Option<Option<i64>> = c.query_row("SELECT watch_seq FROM deployments WHERE id = ?1", [id], |r| r.get(0)).optional()?;
    Ok(s.flatten())
}

/// While the watcher is still waiting on a deploy, change its message (to show the machine's
/// current step), but only while it is still `running` with the same sequence number.
pub fn set_watch_message(c: &Connection, id: i64, seq: Option<i64>, message: &str) -> Result<bool> {
    let n = c.execute("UPDATE deployments SET message = ?2 WHERE id = ?1 AND state = 'running' AND watch_seq = ?3", params![id, message, seq])?;
    Ok(n == 1)
}

pub fn deployments(c: &Connection, id: Option<i64>, limit: u32) -> Result<Vec<Deployment>> {
    deployments_where(c, id, None, limit)
}

/// The newest deployments to the envs of `projects`, or to every env with `None`.
pub fn deployments_of(c: &Connection, projects: Option<&std::collections::BTreeSet<String>>, limit: u32) -> Result<Vec<Deployment>> {
    deployments_where(c, None, projects, limit)
}

fn deployments_where(c: &Connection, id: Option<i64>, projects: Option<&std::collections::BTreeSet<String>>, limit: u32) -> Result<Vec<Deployment>> {
    let scope = projects.map(serde_json::to_string).transpose()?;
    let mut st = c.prepare(
        "SELECT id, env, release, commit_id, artifact, hotfix, state, statement, outcome, message, requested_by, created_ms, finished_ms, build_id, decided_by, decided_ms, watch_seq, why
         FROM deployments WHERE (?1 IS NULL OR id = ?1)
           AND (?3 IS NULL OR env IN (SELECT name FROM envs WHERE project IN (SELECT value FROM json_each(?3))))
         ORDER BY id DESC LIMIT ?2",
    )?;
    let rows = st.query_map(params![id, limit, scope], |r| {
        Ok(Deployment {
            id: r.get(0)?,
            build: r.get(13)?,
            decided_by: r.get(14)?,
            decided_ms: r.get(15)?,
            env: r.get(1)?,
            release: r.get(2)?,
            commit: r.get(3)?,
            artifact: r.get(4)?,
            hotfix: r.get(5)?,
            state: r.get(6)?,
            statement: r.get(7)?,
            outcome: r.get(8)?,
            message: r.get(9)?,
            requested_by: r.get(10)?,
            created_ms: r.get(11)?,
            finished_ms: r.get(12)?,
            seq: r.get(16)?,
            why: r.get(17)?,
        })
    })?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

/// Work cut off by a restart is closed honestly, never retried: a deployment whose
/// statement was never built was not sent; one with a statement may have reached the
/// target, so its outcome is unknown (the target's status says). Builds are failed.
pub fn mark_interrupted(c: &Connection, now_ms: u64) -> Result<usize> {
    let t = now_ms as i64;
    let mut n = c.execute(
        "UPDATE deployments SET state = 'finished', outcome = 'not_sent', message = 'the server restarted before sending', finished_ms = ?1 WHERE state IN ('queued', 'sending') AND statement IS NULL",
        params![t],
    )?;
    n += c.execute(
        "UPDATE deployments SET state = 'finished', outcome = 'not_sent', message = 'the server restarted before sending; ask again (an approval must be given again)', finished_ms = ?1 WHERE state = 'queued'",
        params![t],
    )?;
    n += c.execute(
        "UPDATE deployments SET state = 'finished', outcome = 'unknown', message = 'the server restarted while sending; check the target''s status', finished_ms = ?1 WHERE state = 'sending'",
        params![t],
    )?;
    n += c.execute(
        "UPDATE builds SET state = 'finished', ok = 0, message = 'the server restarted during the build', finished_ms = ?1 WHERE state IN ('queued', 'running')",
        params![t],
    )?;
    Ok(n)
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Build {
    pub id: i64,
    pub project: String,
    pub commit: String,
    pub release: String,
    pub state: String,
    pub ok: Option<bool>,
    pub artifact: Option<String>,
    pub glibc: Option<String>,
    pub message: Option<String>,
    pub requested_by: String,
    pub created_ms: i64,
    /// When it left the queue; `None` for builds from before schema 19.
    pub started_ms: Option<i64>,
    pub finished_ms: Option<i64>,
    /// `rustc -vV` of the toolchain it was built with.
    pub toolchain: Option<String>,
    /// The release's declared migration: present means it changes stored data, and the text
    /// says what a rollback would lose. Set when the build finishes.
    pub migrations: Option<String>,
    /// The release's notes for the approver, one line each. Set when the build finishes.
    pub notes: Vec<String>,
    /// Third-party files the release fetched, each checked against its pinned sha256. Set
    /// when the build finishes; empty for releases that fetch nothing.
    pub fetch: Vec<gshank_core::FetchRecord>,
    /// The stored artifact's whole-file sha256 and each file's; none for builds
    /// from before schema 20.
    pub sha256: Option<String>,
    pub files: Vec<gshank_core::FileHash>,
    /// What defines passing (docs/cedar-releases.md §2): the check steps and the scripts their
    /// `run` steps name, as one sha256. None for builds from before schema 27.
    pub check_fp: Option<String>,
    /// The project's check steps as the build ran them (docs/cedar-releases.md §1). None for
    /// builds from before schema 28, from an older build host, or that ran none of them.
    pub checks: Option<Vec<crate::build::CheckRun>>,
    /// Root's signed build line as the build host sent it, its signature line, and this
    /// server's check of the two: `verified (key <id>)` or `not verified: <why>`. None for a
    /// build that came with no line. The line and signature stay in the database (part 2
    /// reads them there), out of the API's build lists.
    #[serde(skip_serializing)]
    pub line: Option<String>,
    #[serde(skip_serializing)]
    pub line_sig: Option<String>,
    pub line_check: Option<String>,
}

pub fn new_build(c: &Connection, project: &str, commit: &str, release: &str, by: &str, now_ms: u64) -> Result<i64> {
    c.execute(
        "INSERT INTO builds (project, commit_id, release, state, requested_by, created_ms) VALUES (?1, ?2, ?3, 'queued', ?4, ?5)",
        params![project, commit, release, by, now_ms as i64],
    )?;
    Ok(c.last_insert_rowid())
}

/// One line of a running build's log, kept in `message` as it arrives so the log can be
/// read before the build ends; the finish replaces it with the final text.
pub fn add_build_line(c: &Connection, id: i64, line: &str) -> Result<()> {
    c.execute(
        "UPDATE builds SET message = CASE WHEN message IS NULL OR message = '' THEN ?2 ELSE message || char(10) || ?2 END WHERE id = ?1 AND state = 'running'",
        params![id, line],
    )?;
    Ok(())
}

/// The build leaves the queue: running from `now_ms`. False if it had already left it (a
/// cancelled build), and then nothing changes.
pub fn start_build(c: &Connection, id: i64, now_ms: u64) -> Result<bool> {
    Ok(c.execute("UPDATE builds SET state = 'running', started_ms = ?2 WHERE id = ?1 AND state = 'queued'", params![id, now_ms as i64])? == 1)
}

/// How a cancelled build's message starts; `cancelled` reads it.
pub const CANCELLED: &str = "cancelled by ";

/// A build taken out of the queue before it started, not one that failed.
pub fn cancelled(b: &Build) -> bool {
    b.state == "finished" && b.ok == Some(false) && b.started_ms.is_none() && b.message.as_deref().is_some_and(|m| m.starts_with(CANCELLED))
}

/// Take a queued build out of the queue before it starts: it finishes as failed, saying
/// who cancelled it. False if it isn't queued (running or finished), and then nothing changes.
pub fn cancel_build(c: &Connection, id: i64, by: &str, now_ms: u64) -> Result<bool> {
    let message = format!("{CANCELLED}{by} before it started");
    Ok(c.execute("UPDATE builds SET state = 'finished', ok = 0, message = ?2, finished_ms = ?3 WHERE id = ?1 AND state = 'queued'", params![id, message, now_ms as i64])? == 1)
}

pub fn set_build_state(c: &Connection, id: i64, state: &str) -> Result<()> {
    c.execute("UPDATE builds SET state = ?2 WHERE id = ?1", params![id, state])?;
    Ok(())
}

pub fn finish_build(c: &Connection, id: i64, ok: bool, artifact: Option<&str>, glibc: Option<&str>, message: &str, now_ms: u64) -> Result<()> {
    c.execute(
        "UPDATE builds SET state = 'finished', ok = ?2, artifact = ?3, glibc = ?4, message = ?5, finished_ms = ?6 WHERE id = ?1",
        params![id, ok, artifact, glibc, message, now_ms as i64],
    )?;
    Ok(())
}

pub fn set_build_toolchain(c: &Connection, id: i64, toolchain: &str) -> Result<()> {
    c.execute("UPDATE builds SET toolchain = ?2 WHERE id = ?1", params![id, toolchain])?;
    Ok(())
}

/// The release's `[deploy]` section as the build finished it: the migration line (or none)
/// and the notes, stored as a JSON array.
pub fn set_build_release_flags(c: &Connection, id: i64, migrations: Option<&str>, notes: &[String]) -> Result<()> {
    let notes = serde_json::to_string(notes)?;
    c.execute("UPDATE builds SET migrations = ?2, notes = ?3 WHERE id = ?1", params![id, migrations, notes])?;
    Ok(())
}

/// What defines passing for the build (docs/cedar-releases.md §2).
pub fn set_build_checks(c: &Connection, id: i64, check_fp: Option<&str>, checks: Option<&[crate::build::CheckRun]>) -> Result<()> {
    let checks = checks.map(serde_json::to_string).transpose()?;
    c.execute("UPDATE builds SET check_fp = ?2, checks = ?3 WHERE id = ?1", params![id, check_fp, checks])?;
    Ok(())
}

/// Root's build line, its signature and this server's check of them.
pub fn set_build_line(c: &Connection, id: i64, line: Option<&str>, sig: Option<&str>, check: Option<&str>) -> Result<()> {
    c.execute("UPDATE builds SET line = ?2, line_sig = ?3, line_check = ?4 WHERE id = ?1", params![id, line, sig, check])?;
    Ok(())
}

/// The stored artifact's sha256 and its files', the files as a JSON array.
pub fn set_build_hashes(c: &Connection, id: i64, sha256: Option<&str>, files: &[gshank_core::FileHash]) -> Result<()> {
    let files = serde_json::to_string(files)?;
    c.execute("UPDATE builds SET sha256 = ?2, files = ?3 WHERE id = ?1", params![id, sha256, files])?;
    Ok(())
}

/// The third-party files the release fetched, stored as a JSON array (null = none).
pub fn set_build_fetch(c: &Connection, id: i64, fetch: &[gshank_core::FetchRecord]) -> Result<()> {
    let fetch = serde_json::to_string(fetch)?;
    c.execute("UPDATE builds SET fetch = ?2 WHERE id = ?1", params![id, fetch])?;
    Ok(())
}

/// The [deploy] declarations of every successful build of `project` with an id after `from`
/// and at most `to`, oldest first. When build `to` goes live over what `from` built, the
/// page's flags are the union of this range, so a skipped release's migration and notes are
/// not hidden by the release deployed on top of it.
pub fn release_flags_between(c: &Connection, project: &str, from: i64, to: i64) -> Result<(Vec<String>, Vec<String>)> {
    let mut st = c.prepare("SELECT migrations, notes FROM builds WHERE project = ?1 AND ok = 1 AND id > ?2 AND id <= ?3 ORDER BY id")?;
    // Notes are null for builds made before they existed.
    let rows = st.query_map(params![project, from, to], |r| Ok((r.get::<_, Option<String>>(0)?, r.get::<_, Option<String>>(1)?)))?;
    let (mut migrations, mut notes) = (vec![], vec![]);
    for r in rows {
        let (m, n) = r?;
        // A rebuild of an undeployed release (v39.2.0 then v39.2.1) declares the same
        // lines again: show each once, in first-seen order.
        if let Some(m) = m.filter(|m| !migrations.contains(m)) {
            migrations.push(m);
        }
        for n in parse_notes(n)? {
            if !notes.contains(&n) {
                notes.push(n);
            }
        }
    }
    Ok((migrations, notes))
}

/// A build row before its JSON columns are parsed: the build with empty notes/fetch, plus the
/// raw notes and fetch strings.
type BuildRow = (Build, (Option<String>, Option<String>, Option<String>));

pub fn builds(c: &Connection, id: Option<i64>, limit: u32) -> Result<Vec<Build>> {
    builds_where(c, id, None, limit)
}

/// The newest builds of `projects`, or of every project with `None`.
pub fn builds_of(c: &Connection, projects: Option<&std::collections::BTreeSet<String>>, limit: u32) -> Result<Vec<Build>> {
    builds_where(c, None, projects, limit)
}

fn builds_where(c: &Connection, id: Option<i64>, projects: Option<&std::collections::BTreeSet<String>>, limit: u32) -> Result<Vec<Build>> {
    let scope = projects.map(serde_json::to_string).transpose()?;
    let mut st = c.prepare(
        "SELECT id, project, commit_id, release, state, ok, artifact, glibc, message, requested_by, created_ms, finished_ms, toolchain, migrations, notes, fetch, started_ms, sha256, files, check_fp, checks, line, line_sig, line_check
         FROM builds WHERE (?1 IS NULL OR id = ?1) AND (?3 IS NULL OR project IN (SELECT value FROM json_each(?3)))
         ORDER BY id DESC LIMIT ?2",
    )?;
    let rows = st.query_map(params![id, limit, scope], |r: &rusqlite::Row| -> rusqlite::Result<BuildRow> {
        Ok((
            Build {
                id: r.get(0)?,
                project: r.get(1)?,
                commit: r.get(2)?,
                release: r.get(3)?,
                state: r.get(4)?,
                ok: r.get(5)?,
                artifact: r.get(6)?,
                glibc: r.get(7)?,
                message: r.get(8)?,
                requested_by: r.get(9)?,
                created_ms: r.get(10)?,
                started_ms: r.get(16)?,
                finished_ms: r.get(11)?,
                toolchain: r.get(12)?,
                migrations: r.get(13)?,
                notes: vec![],
                fetch: vec![],
                sha256: r.get(17)?,
                files: vec![],
                check_fp: r.get(19)?,
                // Written only by this server from a checked list: an unreadable one is shown as none.
                checks: r.get::<_, Option<String>>(20)?.and_then(|t| serde_json::from_str(&t).ok()),
                line: r.get(21)?,
                line_sig: r.get(22)?,
                line_check: r.get(23)?,
            },
            (r.get::<_, Option<String>>(14)?, r.get::<_, Option<String>>(15)?, r.get::<_, Option<String>>(18)?),
        ))
    })?;
    let mut out = vec![];
    for (mut b, (raw, rawf, files)) in rows.collect::<std::result::Result<Vec<BuildRow>, _>>()? {
        b.notes = parse_notes(raw)?;
        b.fetch = parse_fetch(rawf)?;
        b.files = files.map(|s| serde_json::from_str(&s).context("a build's files are not a JSON array")).transpose()?.unwrap_or_default();
        out.push(b);
    }
    Ok(out)
}

/// A build's notes, stored as a JSON array of one-line strings.
fn parse_notes(raw: Option<String>) -> Result<Vec<String>> {
    Ok(raw.map(|s| serde_json::from_str(&s).context("a build's notes are not a JSON array")).transpose()?.unwrap_or_default())
}

/// A build's fetched files, stored as a JSON array of { to, url, sha256, size }.
fn parse_fetch(raw: Option<String>) -> Result<Vec<gshank_core::FetchRecord>> {
    Ok(raw.map(|s| serde_json::from_str(&s).context("a build's fetch list is not a JSON array")).transpose()?.unwrap_or_default())
}

/// Projects with a release-tag pattern: (name, repo, pattern, baselined).
pub fn tag_watched(c: &Connection) -> Result<Vec<(String, String, String, bool)>> {
    let mut st = c.prepare("SELECT name, repo, release_tags, tags_baselined FROM projects WHERE release_tags IS NOT NULL ORDER BY name")?;
    let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

/// Set or clear a project's release-tag pattern. Setting a new one starts a fresh baseline.
pub fn set_release_tags(c: &Connection, project: &str, pattern: Option<&str>) -> Result<bool> {
    let n = c.execute("UPDATE projects SET release_tags = ?2, tags_baselined = 0 WHERE name = ?1", params![project, pattern])?;
    Ok(n == 1)
}

pub fn set_baselined(c: &Connection, project: &str) -> Result<()> {
    c.execute("UPDATE projects SET tags_baselined = 1 WHERE name = ?1", [project])?;
    Ok(())
}

/// The commit a tag pointed at when first seen, if it has been.
pub fn seen_tag(c: &Connection, project: &str, tag: &str) -> Result<Option<String>> {
    Ok(c.query_row("SELECT commit_id FROM seen_tags WHERE project = ?1 AND tag = ?2", [project, tag], |r| r.get(0)).optional()?)
}

/// A tag that moved: remember where it points now, so the move is reported once. It stays
/// "seen", so it is never built.
pub fn moved_tag(c: &Connection, project: &str, tag: &str, commit: &str) -> Result<()> {
    c.execute("UPDATE seen_tags SET commit_id = ?3 WHERE project = ?1 AND tag = ?2", params![project, tag, commit])?;
    Ok(())
}

/// Is there already a build of `project` with this release name (from a person or a tag)?
pub fn release_used(c: &Connection, project: &str, release: &str) -> Result<bool> {
    Ok(c.query_row("SELECT 1 FROM builds WHERE project = ?1 AND release = ?2 LIMIT 1", [project, release], |_| Ok(())).optional()?.is_some())
}

pub fn add_seen_tag(c: &Connection, project: &str, tag: &str, commit: &str, now_ms: u64) -> Result<()> {
    c.execute("INSERT OR IGNORE INTO seen_tags (project, tag, commit_id, first_seen_ms) VALUES (?1, ?2, ?3, ?4)", params![project, tag, commit, now_ms as i64])?;
    Ok(())
}

pub fn project(c: &Connection, name: &str) -> Result<Option<Project>> {
    Ok(projects(c)?.into_iter().find(|p| p.name == name))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A root step on `host` sent there (`root_step_waiting`), its window open for a day.
    fn sent_step(c: &Connection, host: &str, outcome: &str) -> i64 {
        let now = gshank_core::time::now_ms();
        let (id, _) = new_root_step(c, "p", host, &"a".repeat(40), "s.sh", "", "agent", now, |id| {
            gshank_statement::RootStep {
                step: id as u64,
                project: "p".into(),
                host: host.into(),
                commit: "a".repeat(40),
                script: "s.sh".into(),
                args: vec![],
                not_before: now / 1000,
                not_after: now / 1000 + 86_400,
                nonce: "0".repeat(32),
            }
            .to_text()
        })
        .unwrap()
        .unwrap();
        assert!(approve_root_step(c, id, "{}", "alice", now).unwrap());
        finish_root_step(c, id, outcome, "", now).unwrap();
        id
    }

    fn step(c: &Connection, id: i64) -> RootStep {
        root_steps(c, Some(id), 1).unwrap().remove(0)
    }

    // A step that had run read "waiting" until someone pressed "I've run it".
    #[test]
    fn the_host_s_report_closes_a_step_with_its_ending() {
        let d = tempfile::tempdir().unwrap();
        let c = open(&d.path().join("g.db")).unwrap();
        add_project(&c, "p", "git@x:p.git", 1, "alice").unwrap();
        let now = gshank_core::time::now_ms();
        let (ran, failed, declined, lost) =
            (sent_step(&c, "h1", "root_step_waiting"), sent_step(&c, "h2", "root_step_waiting"), sent_step(&c, "h3", "root_step_waiting"), sent_step(&c, "h4", "unknown"));
        assert!(!host_ended_root_step(&c, ran, "h9", "ran", now, now).unwrap(), "another host can't close it");
        assert!(!host_ended_root_step(&c, ran, "h1", "shown", now, now).unwrap(), "shown doesn't close it");
        assert!(host_ended_root_step(&c, ran, "h1", "ran", now, now).unwrap());
        assert!(!host_ended_root_step(&c, ran, "h1", "failed", now, now).unwrap(), "once only");
        assert!(host_ended_root_step(&c, failed, "h2", "failed", now, now).unwrap());
        assert!(host_ended_root_step(&c, declined, "h3", "declined", now, now).unwrap());
        assert!(host_ended_root_step(&c, lost, "h4", "ran", now, now).unwrap(), "a step whose delivery answer was lost");
        let t = gshank_statement::format_time(0);
        assert_eq!(ending_note("h1", "ran", 0, Some("exit 0"), Some("SUMMARY: OK \x1b[1mx"), None), format!("h1 reports it ran at {t} (exit 0): SUMMARY: OK [1mx"));
        assert_eq!(ending_note("h1", "failed", 0, Some("exit 3"), None, None), format!("h1 reports it failed at {t} (exit 3; no SUMMARY line)"));
        assert_eq!(
            ending_note("h1", "ran", 0, Some("exit 0; bad"), Some("not one"), None),
            format!("h1 reports it ran at {t}"),
            "a bad exit or a line that isn't a SUMMARY is dropped"
        );
        assert_eq!(ending_note("h1", "ran", 0, None, None, None), format!("h1 reports it ran at {t}"), "an older host: as before");
        assert_eq!(ending_note("h1", "ran", 0, Some("exit 0"), None, Some(false)), format!("h1 reports it ran at {t} (exit 0; output not copied)"));
        assert_eq!(
            ending_note("h1", "ran", 0, Some("exit 0"), Some("SUMMARYX: forged"), Some(true)),
            format!("h1 reports it ran at {t} (exit 0; no SUMMARY line)"),
            "SUMMARYX isn't one"
        );
        assert_eq!(
            ending_note("h1", "ran", 0, Some("exit 0"), Some("SUMMARY: OK\u{e0041}\u{2028}x"), None),
            format!("h1 reports it ran at {t} (exit 0): SUMMARY: OKx"),
            "tag characters and separators go"
        );
        let r = step(&c, ran);
        assert_eq!((r.status.as_str(), r.done_by.as_deref()), ("run", Some("host:h1")));
        assert!(r.done_note.as_deref().unwrap().starts_with("h1 reports it ran at "), "{:?}", r.done_note);
        assert_eq!(step(&c, failed).status, "failed_on_host");
        assert_eq!(step(&c, declined).status, "declined_on_host");
        assert_eq!(step(&c, lost).status, "run");
    }

    // If this failed, a root step its host can no longer run would still read "waiting" in
    // gshank root-step, on the page and in the monitoring's approval count.
    #[test]
    fn a_newer_step_reaching_its_host_supersedes_the_older_open_ones_there_only() {
        let d = tempfile::tempdir().unwrap();
        let c = open(&d.path().join("g.db")).unwrap();
        add_project(&c, "p", "git@x:p.git", 1, "alice").unwrap();
        let a1 = sent_step(&c, "build1", "root_step_waiting");
        let a2 = sent_step(&c, "build1", "unknown");
        let b1 = sent_step(&c, "hub1", "root_step_waiting");
        assert_eq!((step(&c, a1).status.as_str(), step(&c, a2).status.as_str()), ("waiting_on_host", "unknown"));
        assert_eq!(waiting_count(&c).unwrap(), 2);
        let a3 = sent_step(&c, "build1", "root_step_waiting");
        for old in [a1, a2] {
            let r = step(&c, old);
            assert_eq!((r.status.as_str(), r.replaced_by), ("superseded", Some(a3)), "step {old}");
            assert!(!r.may_wait_on_host(gshank_core::time::now_ms()));
        }
        assert_eq!(step(&c, b1).status, "waiting_on_host", "another host's step is untouched");
        assert_eq!(step(&c, a3).status, "waiting_on_host");
        assert_eq!(waiting_count(&c).unwrap(), 2, "a3 and b1");
        // A step refused by its host supersedes nothing: the older one may still wait there.
        sent_step(&c, "hub1", "refused");
        assert_eq!(step(&c, b1).status, "waiting_on_host");
    }

    // If this failed, the owner couldn't clear a step a host can't report on, or could
    // "close" one that was never sent, or close one twice and lose the first note.
    #[test]
    fn the_owner_closes_an_open_step_with_a_note_once() {
        let d = tempfile::tempdir().unwrap();
        let c = open(&d.path().join("g.db")).unwrap();
        add_project(&c, "p", "git@x:p.git", 1, "alice").unwrap();
        let a = sent_step(&c, "build1", "root_step_waiting");
        assert!(close_root_step(&c, a, "alice", "ticked on the page 10 Dec", 5).unwrap());
        let r = step(&c, a);
        assert_eq!((r.status.as_str(), r.done_note.as_deref(), r.done_ms), ("run", Some("ticked on the page 10 Dec"), Some(5)));
        assert!(!close_root_step(&c, a, "alice", "again", 6).unwrap());
        assert_eq!(step(&c, a).done_note.as_deref(), Some("ticked on the page 10 Dec"));
        let refused = sent_step(&c, "hub1", "refused");
        assert!(!close_root_step(&c, refused, "alice", "x", 7).unwrap(), "never sent there");
        // A window that has closed doesn't stop it: the step may well have run in time.
        let late = sent_step(&c, "docs", "root_step_waiting");
        c.execute("UPDATE root_steps SET statement = 'unreadable' WHERE id = ?1", [late]).unwrap();
        assert_eq!(step(&c, late).status, "window_closed");
        assert!(close_root_step(&c, late, "alice", "ran 4 Dec", 8).unwrap());
    }

    // If this failed, the steps already stuck at "waiting" (the build host 3 to 16, hub1 17 to 30)
    // would stay so after the upgrade.
    #[test]
    fn migration_22_supersedes_older_open_steps_already_stored() {
        let mut c = Connection::open_in_memory().unwrap();
        for (i, sql) in MIGRATIONS.iter().enumerate().take(21) {
            c.execute_batch(sql).unwrap();
            c.pragma_update(None, "user_version", (i + 1) as i64).unwrap();
        }
        c.execute("INSERT INTO projects (name, repo, created_ms, created_by) VALUES ('p', 'r', 1, 'x')", []).unwrap();
        for (id, host, outcome, done) in [
            (1, "build1", "root_step_waiting", None),
            (2, "build1", "root_step_waiting", Some(9)),
            (3, "build1", "unknown", None),
            (4, "build1", "root_step_waiting", None),
            (5, "hub1", "root_step_waiting", None),
            (6, "build1", "refused", None),
        ] {
            c.execute(
                "INSERT INTO root_steps (id, project, host, commit_id, script, args, statement, state, outcome, requested_by, created_ms, done_ms) VALUES (?1, 'p', ?2, 'c', 's', '', '', 'finished', ?3, 'a', 1, ?4)",
                params![id, host, outcome, done],
            )
            .unwrap();
        }
        migrate(&mut c).unwrap();
        let by: Vec<Option<i64>> = (1..=6).map(|id| c.query_row("SELECT replaced_by FROM root_steps WHERE id = ?1", [id], |r| r.get(0)).unwrap()).collect();
        assert_eq!(by, [Some(2), None, Some(4), None, None, None], "the next sent step on its host; a marked-run one keeps its mark");
    }

    #[test]
    fn migrates_once_and_audit_is_append_only() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("g.db");
        let c = open(&p).unwrap();
        assert_eq!(schema_version(&c).unwrap(), MIGRATIONS.len() as i64);
        audit(&c, 1, "alice", "cli", "GET /v1/whoami", "", 200).unwrap();
        assert!(c.execute("UPDATE audit SET actor = 'x'", []).is_err());
        assert!(c.execute("DELETE FROM audit", []).is_err());
        drop(c);
        let c = open(&p).unwrap();
        assert_eq!(recent_audit(&c, 10).unwrap().len(), 1);
        c.pragma_update(None, "user_version", 99).unwrap();
        drop(c);
        assert!(open(&p).is_err(), "a newer schema is left alone");
    }

    #[test]
    fn envs_gain_a_needs_same_build_gate() {
        let d = tempfile::tempdir().unwrap();
        let c = open(&d.path().join("g.db")).unwrap();
        assert_eq!(schema_version(&c).unwrap(), MIGRATIONS.len() as i64);
        let cols: Vec<String> = c.prepare("PRAGMA table_info(envs)").unwrap().query_map([], |r| r.get::<_, String>(1)).unwrap().collect::<std::result::Result<_, _>>().unwrap();
        assert!(cols.contains(&"needs_same_build".to_string()), "{cols:?}");

        add_project(&c, "hello", "git@x:hello.git", 1, "alice").unwrap();
        let e = Env {
            name: "prod".into(),
            host: "web1".into(),
            project: "hello".into(),
            app: "hello".into(),
            gated: true,
            needs_same_build: None,
            needs_at_least_env: None,
            needs_at_least_build: None,
        };
        assert!(add_env(&c, &e).unwrap());
        assert_eq!(env(&c, "prod").unwrap().unwrap().needs_same_build, None);
        assert!(set_env_needs_same_build(&c, "prod", Some("rehearsal")).unwrap());
        assert_eq!(env(&c, "prod").unwrap().unwrap().needs_same_build, Some("rehearsal".into()));
        assert!(set_env_needs_same_build(&c, "prod", None).unwrap());
        assert_eq!(env(&c, "prod").unwrap().unwrap().needs_same_build, None);
    }

    #[test]
    fn envs_gain_an_at_least_build_gate() {
        let d = tempfile::tempdir().unwrap();
        let c = open(&d.path().join("g.db")).unwrap();
        let cols: Vec<String> = c.prepare("PRAGMA table_info(envs)").unwrap().query_map([], |r| r.get::<_, String>(1)).unwrap().collect::<std::result::Result<_, _>>().unwrap();
        assert!(cols.contains(&"needs_at_least_env".to_string()) && cols.contains(&"needs_at_least_build".to_string()), "{cols:?}");

        add_project(&c, "mon", "git@x:mon.git", 1, "alice").unwrap();
        add_project(&c, "auth-module", "git@x:auth-module.git", 1, "alice").unwrap();
        let prod = Env {
            name: "prod".into(),
            host: "web1".into(),
            project: "auth-module".into(),
            app: "auth".into(),
            gated: true,
            needs_same_build: None,
            needs_at_least_env: None,
            needs_at_least_build: None,
        };
        let mon = Env {
            name: "mon".into(),
            host: "build1".into(),
            project: "mon".into(),
            app: "mon".into(),
            gated: false,
            needs_same_build: None,
            needs_at_least_env: None,
            needs_at_least_build: None,
        };
        assert!(add_env(&c, &prod).unwrap());
        assert!(add_env(&c, &mon).unwrap());

        // A gate may name an env of another project (the module needs the server it plugs into).
        assert!(set_env_needs_at_least(&c, "prod", Some(("mon", 45))).unwrap());
        let p = env(&c, "prod").unwrap().unwrap();
        assert_eq!((p.needs_at_least_env.as_deref(), p.needs_at_least_build), (Some("mon"), Some(45)));
        assert!(set_env_needs_at_least(&c, "prod", None).unwrap());
        let p = env(&c, "prod").unwrap().unwrap();
        assert_eq!((p.needs_at_least_env, p.needs_at_least_build), (None, None));
    }

    #[test]
    fn builds_carry_their_migration_and_notes() {
        let d = tempfile::tempdir().unwrap();
        let c = open(&d.path().join("g.db")).unwrap();
        let cols: Vec<String> = c.prepare("PRAGMA table_info(builds)").unwrap().query_map([], |r| r.get::<_, String>(1)).unwrap().collect::<std::result::Result<_, _>>().unwrap();
        assert!(cols.contains(&"migrations".to_string()) && cols.contains(&"notes".to_string()), "{cols:?}");

        add_project(&c, "hello", "git@x:hello.git", 1, "alice").unwrap();
        let id = new_build(&c, "hello", &"a".repeat(40), "v1", "alice", 1).unwrap();
        // Nothing declared: both null.
        assert_eq!(builds(&c, Some(id), 1).unwrap()[0].migrations, None);
        assert!(builds(&c, Some(id), 1).unwrap()[0].notes.is_empty());
        set_build_release_flags(&c, id, Some("moves the vault index"), &["resets the 20-day clock".into()]).unwrap();
        finish_build(&c, id, true, Some("blake3:ab"), Some("2.39"), "ok", 2).unwrap();
        let b = builds(&c, Some(id), 1).unwrap()[0].clone();
        assert_eq!(b.migrations.as_deref(), Some("moves the vault index"));
        assert_eq!(b.notes, vec!["resets the 20-day clock"]);
        // A second build with nothing declared stays empty.
        let id2 = new_build(&c, "hello", &"b".repeat(40), "v2", "alice", 3).unwrap();
        finish_build(&c, id2, true, Some("blake3:cd"), None, "ok", 4).unwrap();
        assert!(builds(&c, Some(id2), 1).unwrap()[0].notes.is_empty());
    }

    #[test]
    fn a_running_build_keeps_its_log_lines_as_they_come() {
        let d = tempfile::tempdir().unwrap();
        let c = open(&d.path().join("g.db")).unwrap();
        add_project(&c, "hello", "git@x:hello.git", 1, "alice").unwrap();
        let id = new_build(&c, "hello", &"a".repeat(40), "v1", "alice", 1).unwrap();
        add_build_line(&c, id, "queued, so not kept").unwrap();
        assert_eq!(builds(&c, Some(id), 1).unwrap()[0].message, None);
        set_build_state(&c, id, "running").unwrap();
        add_build_line(&c, id, "init").unwrap();
        add_build_line(&c, id, "fetch").unwrap();
        assert_eq!(builds(&c, Some(id), 1).unwrap()[0].message.as_deref(), Some("init\nfetch"));
        finish_build(&c, id, false, None, None, "the test step failed", 2).unwrap();
        add_build_line(&c, id, "late").unwrap();
        assert_eq!(builds(&c, Some(id), 1).unwrap()[0].message.as_deref(), Some("the test step failed"));
    }

    #[test]
    fn projects_are_unique() {
        let d = tempfile::tempdir().unwrap();
        let c = open(&d.path().join("g.db")).unwrap();
        assert!(add_project(&c, "notes", "git@github.com:x/notes.git", 1, "alice").unwrap());
        assert!(!add_project(&c, "notes", "other", 2, "alice").unwrap());
        assert_eq!(projects(&c).unwrap()[0].repo, "git@github.com:x/notes.git");
    }

    fn gated_env_with_build(c: &Connection, env: &str) -> Build {
        let _ = add_project(c, "hello", "git@x:hello.git", 1, "alice");
        add_env(
            c,
            &Env {
                name: env.into(),
                host: "web1".into(),
                project: "hello".into(),
                app: "hello".into(),
                gated: true,
                needs_same_build: None,
                needs_at_least_env: None,
                needs_at_least_build: None,
            },
        )
        .unwrap();
        let b = new_build(c, "hello", &"a".repeat(40), "v1", "alice", 1).unwrap();
        finish_build(c, b, true, Some("blake3:aa"), None, "ok", 2).unwrap();
        builds(c, Some(b), 1).unwrap()[0].clone()
    }

    fn state_of(c: &Connection, id: i64) -> (String, Option<String>) {
        let d = deployments(c, Some(id), 1).unwrap().remove(0);
        (d.state, d.outcome)
    }

    #[test]
    fn approving_a_request_supersedes_only_older_waiting_ones_for_its_env() {
        let d = tempfile::tempdir().unwrap();
        let c = open(&d.path().join("g.db")).unwrap();
        let b = gated_env_with_build(&c, "web1-x");
        gated_env_with_build(&c, "other");
        let old = new_deployment(&c, "web1-x", &b, false, "waiting_approval", "agent", 3).unwrap();
        let elsewhere = new_deployment(&c, "other", &b, false, "waiting_approval", "agent", 4).unwrap();
        let chosen = new_deployment(&c, "web1-x", &b, false, "waiting_approval", "agent", 5).unwrap();
        let newer = new_deployment(&c, "web1-x", &b, false, "waiting_approval", "agent", 6).unwrap();
        assert_eq!(newer_waiting(&c, "web1-x", old).unwrap(), Some(newer));
        assert_eq!(newer_waiting(&c, "web1-x", newer).unwrap(), None);
        set_prepared(&c, chosen, "stmt").unwrap();
        assert!(!approve(&c, chosen, "changed", "{}", "web:r", 7).unwrap(), "a changed statement approves nothing");
        assert_eq!(state_of(&c, old), ("waiting_approval".into(), None), "nothing superseded by a refused approval");
        assert!(approve(&c, chosen, "stmt", "{}", "web:r", 7).unwrap());
        assert_eq!(state_of(&c, chosen).0, "queued");
        let o = deployments(&c, Some(old), 1).unwrap().remove(0);
        assert_eq!((o.state.as_str(), o.outcome.as_deref()), ("finished", Some("superseded")));
        assert_eq!(o.message.as_deref(), Some(format!("Replaced by deployment {chosen}, which you approved.").as_str()));
        assert_eq!(o.decided_by, None, "no one approved the superseded one");
        assert_eq!(state_of(&c, newer), ("waiting_approval".into(), None), "a newer request still waits");
        assert_eq!(state_of(&c, elsewhere), ("waiting_approval".into(), None), "another env is untouched");
        // The approved one never left (queue full): the one it closed waits again.
        assert_eq!(unsupersede(&c, chosen).unwrap(), 1);
        assert_eq!(state_of(&c, old), ("waiting_approval".into(), None));
        assert_eq!(deployments(&c, Some(old), 1).unwrap()[0].finished_ms, None);
    }

    #[test]
    fn only_the_asker_withdraws_and_only_while_it_waits() {
        let d = tempfile::tempdir().unwrap();
        let c = open(&d.path().join("g.db")).unwrap();
        let b = gated_env_with_build(&c, "web1-x");
        let w = new_deployment(&c, "web1-x", &b, false, "waiting_approval", "agent-a", 3).unwrap();
        assert!(!withdraw(&c, w, "agent-b", 4).unwrap(), "someone else can't");
        assert_eq!(state_of(&c, w).0, "waiting_approval");
        assert!(withdraw(&c, w, "agent-a", 4).unwrap());
        assert_eq!(state_of(&c, w), ("finished".into(), Some("withdrawn".into())));
        assert!(!withdraw(&c, w, "agent-a", 5).unwrap(), "twice is a no");
        // A queued deploy (held for a busy machine) may be withdrawn by its asker or by
        // whoever approved it, until it is taken to be sent.
        let q = new_deployment(&c, "web1-x", &b, false, "queued", "agent-a", 6).unwrap();
        c.execute("UPDATE deployments SET decided_by = 'alice' WHERE id = ?1", [q]).unwrap();
        assert!(!withdraw(&c, q, "agent-b", 7).unwrap(), "someone else can't");
        assert!(withdraw(&c, q, "alice", 7).unwrap(), "the approver can");
        assert_eq!(deployments(&c, Some(q), 1).unwrap()[0].message.as_deref(), Some("Withdrawn by alice, who approved it."));
        assert!(!claim_deployment(&c, q).unwrap(), "a withdrawn deploy is never taken to send");
        let s = new_deployment(&c, "web1-x", &b, false, "queued", "agent-a", 8).unwrap();
        assert!(claim_deployment(&c, s).unwrap());
        assert!(!claim_deployment(&c, s).unwrap(), "taken once");
        assert!(!withdraw(&c, s, "agent-a", 9).unwrap(), "once it is being sent, it can't be withdrawn");
        assert_eq!(state_of(&c, s).0, "sending");
    }

    #[test]
    fn the_same_build_gate_counts_only_the_newest_deployment() {
        let d = tempfile::tempdir().unwrap();
        let c = open(&d.path().join("g.db")).unwrap();
        add_project(&c, "hello", "git@x:hello.git", 1, "alice").unwrap();
        assert!(
            add_env(
                &c,
                &Env {
                    name: "rehearsal".into(),
                    host: "build1".into(),
                    project: "hello".into(),
                    app: "hello".into(),
                    gated: false,
                    needs_same_build: None,
                    needs_at_least_env: None,
                    needs_at_least_build: None
                }
            )
            .unwrap()
        );
        let b1 = new_build(&c, "hello", &"a".repeat(40), "v1", "alice", 1).unwrap();
        finish_build(&c, b1, true, Some("blake3:aa"), None, "ok", 2).unwrap();
        let b2 = new_build(&c, "hello", &"b".repeat(40), "v2", "alice", 3).unwrap();
        finish_build(&c, b2, true, Some("blake3:bb"), None, "ok", 4).unwrap();
        let b1 = builds(&c, Some(b1), 1).unwrap()[0].clone();
        let b2 = builds(&c, Some(b2), 1).unwrap()[0].clone();
        // A healthy deploy of build 1: the gate is met for its artifact.
        let d1 = new_deployment(&c, "rehearsal", &b1, false, "queued", "alice", 5).unwrap();
        finish_deployment(&c, d1, "deployed", "ok", 6).unwrap();
        assert!(healthy_deployment_of(&c, "rehearsal", "blake3:aa").unwrap().is_some());
        // A newer deploy of the same build that failed: the env is no longer on it healthy.
        let d2 = new_deployment(&c, "rehearsal", &b1, false, "queued", "alice", 7).unwrap();
        finish_deployment(&c, d2, "rolled_back", "unhealthy", 8).unwrap();
        assert!(healthy_deployment_of(&c, "rehearsal", "blake3:aa").unwrap().is_none(), "a failed newer deploy breaks the gate");
        // A healthy deploy of the other build: the env is on that one, not on aa.
        let d3 = new_deployment(&c, "rehearsal", &b2, false, "queued", "alice", 9).unwrap();
        finish_deployment(&c, d3, "deployed", "ok", 10).unwrap();
        assert!(healthy_deployment_of(&c, "rehearsal", "blake3:bb").unwrap().is_some());
        assert!(healthy_deployment_of(&c, "rehearsal", "blake3:aa").unwrap().is_none());
        // A deploy in flight is not a healthy one.
        // A deploy waiting for approval, queued, rejected or not sent never reached the
        // machine: the env is still on bb, healthy.
        for state in ["waiting_approval", "queued"] {
            let _ = new_deployment(&c, "rehearsal", &b1, false, state, "alice", 11).unwrap();
            assert!(healthy_deployment_of(&c, "rehearsal", "blake3:bb").unwrap().is_some(), "{state}");
        }
        for outcome in ["rejected", "not_sent"] {
            let d = new_deployment(&c, "rehearsal", &b1, false, "waiting_approval", "alice", 11).unwrap();
            c.execute("UPDATE deployments SET state = 'finished', outcome = ?2 WHERE id = ?1", params![d, outcome]).unwrap();
            assert!(healthy_deployment_of(&c, "rehearsal", "blake3:bb").unwrap().is_some(), "{outcome}");
        }
        // Nor did one withdrawn or superseded.
        let w = new_deployment(&c, "rehearsal", &b1, false, "waiting_approval", "alice", 11).unwrap();
        withdraw(&c, w, "alice", 11).unwrap();
        c.execute(
            "UPDATE deployments SET state = 'finished', outcome = 'superseded' WHERE id = ?1",
            [new_deployment(&c, "rehearsal", &b1, false, "waiting_approval", "alice", 11).unwrap()],
        )
        .unwrap();
        assert!(healthy_deployment_of(&c, "rehearsal", "blake3:bb").unwrap().is_some(), "withdrawn or superseded");
        // A deploy in flight is not a healthy one.
        let _d4 = new_deployment(&c, "rehearsal", &b2, false, "sending", "alice", 12).unwrap();
        assert!(healthy_deployment_of(&c, "rehearsal", "blake3:bb").unwrap().is_none());
    }

    #[test]
    fn needs_rules_are_checked_for_loops_of_any_length() {
        let mk = |name: &str, needs: Option<&str>| Env {
            name: name.into(),
            host: "h".into(),
            project: "p".into(),
            app: "a".into(),
            gated: true,
            needs_same_build: needs.map(str::to_string),
            needs_at_least_env: None,
            needs_at_least_build: None,
        };
        // b needs c and c needs a: giving a the rule "needs b" would close a -> b -> c -> a.
        let envs = vec![mk("a", None), mk("b", Some("c")), mk("c", Some("a"))];
        assert!(needs_loop(&envs, "a", "b"));
        // b needs a: the chain from a does not reach b, so no loop.
        assert!(!needs_loop(&envs, "b", "a"));
        // The two-step loop.
        let envs = vec![mk("a", Some("b")), mk("b", None), mk("c", None)];
        assert!(needs_loop(&envs, "b", "a"));
        // A chain that just ends is fine.
        let envs = vec![mk("a", None), mk("b", Some("c")), mk("c", None)];
        assert!(!needs_loop(&envs, "a", "b"));
    }

    #[test]
    fn the_flags_span_the_skipped_releases() {
        let d = tempfile::tempdir().unwrap();
        let c = open(&d.path().join("g.db")).unwrap();
        add_project(&c, "hello", "git@x:hello.git", 1, "alice").unwrap();
        let a = new_build(&c, "hello", &"a".repeat(40), "v1", "alice", 1).unwrap();
        let b = new_build(&c, "hello", &"b".repeat(40), "v2", "alice", 2).unwrap();
        let t = new_build(&c, "hello", &"c".repeat(40), "v3", "alice", 3).unwrap();
        for id in [a, b, t] {
            finish_build(&c, id, true, Some("blake3:x"), None, "ok", 4).unwrap();
        }
        set_build_release_flags(&c, a, None, &[]).unwrap();
        set_build_release_flags(&c, b, Some("moves the vault"), &["b's note".to_string()]).unwrap();
        set_build_release_flags(&c, t, Some("moves the vault"), &["b's note".to_string(), "t's note".to_string()]).unwrap();
        // Deploying t over what a built: b's migration and notes come along, each line once
        // though t (a rebuild of b) declares them again.
        let (migrations, notes) = release_flags_between(&c, "hello", a, t).unwrap();
        assert_eq!(migrations, vec!["moves the vault".to_string()]);
        assert_eq!(notes, vec!["b's note".to_string(), "t's note".to_string()]);
        // No range over itself: nothing.
        let (m, n) = release_flags_between(&c, "hello", a, a).unwrap();
        assert!(m.is_empty() && n.is_empty());
        // A failed build in the range declares nothing, whatever was written.
        let e = new_build(&c, "hello", &"d".repeat(40), "v4", "alice", 5).unwrap();
        finish_build(&c, e, false, None, None, "the project's tests failed", 6).unwrap();
        set_build_release_flags(&c, e, Some("never ran"), &["failed note".to_string()]).unwrap();
        let (m, n) = release_flags_between(&c, "hello", a, e).unwrap();
        assert!(!m.contains(&"never ran".to_string()) && !n.contains(&"failed note".to_string()), "({m:?}, {n:?})");
    }

    fn pc(actor: &str, commit: &str, verdict: &str, kind: &str, dirty: bool) -> NewPushCheck {
        NewPushCheck {
            actor: actor.into(),
            remote: "git@x:hello.git".into(),
            commit: commit.into(),
            refs: vec!["refs/heads/main".into()],
            verdict: verdict.into(),
            kind: kind.into(),
            dirty,
            run_id: "c-1".into(),
            steps_hash: "h".into(),
            gshank_build: "dev".into(),
        }
    }

    #[test]
    fn passed_any_counts_any_pass_but_never_a_dirty_or_failed_row() {
        let d = tempfile::tempdir().unwrap();
        let c = open(&d.path().join("g.db")).unwrap();
        let commit = "a".repeat(40);
        assert!(!passed_any(&c, &commit).unwrap(), "nothing recorded yet");
        // A dirty pass and a failed verdict never count.
        add_push_check(&c, 1, &pc("alice", &commit, "passed", "push", true)).unwrap();
        assert!(!passed_any(&c, &commit).unwrap(), "a dirty pass does not count");
        add_push_check(&c, 2, &pc("alice", &commit, "failed", "push", false)).unwrap();
        assert!(!passed_any(&c, &commit).unwrap(), "a failed verdict does not count");
        // Any kind, any steps hash or build, any remote counts.
        add_push_check(&c, 3, &pc("agent", &commit, "passed", "advisory", false)).unwrap();
        assert!(passed_any(&c, &commit).unwrap(), "an advisory pass counts");
        // A different commit is unaffected.
        assert!(!passed_any(&c, &"b".repeat(40)).unwrap());
    }

    #[test]
    fn the_main_and_tag_columns_are_saved_by_their_own_writers() {
        use crate::ciaudit::{AuditKind, State};
        let d = tempfile::tempdir().unwrap();
        let c = open(&d.path().join("g.db")).unwrap();
        // The tag poller sets the gauge first: a fresh row with the main columns at their
        // never-audited values.
        set_tag_state(&c, "hello", "v39", true).unwrap();
        let mut s = State::fresh();
        s.unchecked = true;
        s.main_commit = Some("a".repeat(40));
        s.unchecked_since_ms = Some(1_000);
        s.audited_ok = true;
        s.last_success_ms = Some(2_000);
        s.noted = Some(AuditKind::Unchecked);
        // The list_main job saves its columns; the tag gauge must survive.
        save_main_state(&c, "hello", &s).unwrap();
        let st = load_audit_states(&c).unwrap();
        let got = &st["hello"];
        assert!(got.unchecked && got.audited_ok && got.noted == Some(AuditKind::Unchecked), "{got:?}");
        let main = "a".repeat(40);
        assert_eq!(got.main_commit.as_deref(), Some(main.as_str()));
        assert_eq!(got.unchecked_since_ms, Some(1_000));
        assert_eq!(got.last_success_ms, Some(2_000));
        assert_eq!(got.tag.as_ref().map(|t| (t.name.as_str(), t.unchecked)), Some(("v39", true)), "the tag gauge is not clobbered");

        // A later tag must survive a later main save too.
        set_tag_state(&c, "hello", "v40", false).unwrap();
        save_main_state(&c, "hello", &s).unwrap();
        let got = &load_audit_states(&c).unwrap()["hello"];
        assert_eq!(got.tag.as_ref().map(|t| (t.name.as_str(), t.unchecked)), Some(("v40", false)), "the newer tag wins and is not clobbered");
        assert!(got.noted == Some(AuditKind::Unchecked), "the main columns are intact");
    }

    #[test]
    fn the_audit_state_survives_a_restart_without_renoting() {
        use crate::ciaudit::{AuditKind, State};
        let d = tempfile::tempdir().unwrap();
        let open_db = || open(&d.path().join("g.db")).unwrap();
        let mut s = State::fresh();
        s.unchecked = true;
        s.main_commit = Some("a".repeat(40));
        s.unchecked_since_ms = Some(1_000);
        s.audited_ok = true;
        s.last_success_ms = Some(1_000);
        s.noted = Some(AuditKind::Unchecked);
        {
            let c = open_db();
            save_main_state(&c, "hello", &s).unwrap();
        }
        // A "restart": a fresh connection reads the same state, noted included, so the next
        // round will not note the unchanged problem again.
        let c = open_db();
        let got = &load_audit_states(&c).unwrap()["hello"];
        assert_eq!(got.noted, Some(AuditKind::Unchecked), "the note is remembered");
        assert!(got.unchecked && got.unchecked_since_ms == Some(1_000), "the streak survives");
    }

    fn pcx(commit: &str, verdict: &str, dirty: bool, steps: &str, build: &str, run: &str) -> NewPushCheck {
        NewPushCheck {
            actor: "alice".into(),
            remote: "git@x:hello.git".into(),
            commit: commit.into(),
            refs: vec!["refs/heads/main".into()],
            verdict: verdict.into(),
            kind: "push".into(),
            dirty,
            run_id: run.into(),
            steps_hash: steps.into(),
            gshank_build: build.into(),
        }
    }

    #[test]
    fn a_pass_is_found_by_its_exact_run_signature() {
        let d = tempfile::tempdir().unwrap();
        let c = open(&d.path().join("g.db")).unwrap();
        let commit = "a".repeat(40);
        assert_eq!(passed(&c, &commit, "h", "dev").unwrap(), None, "nothing recorded yet");
        // A dirty pass and a failed verdict never count.
        add_push_check(&c, 1, &pcx(&commit, "passed", true, "h", "dev", "c-1")).unwrap();
        assert_eq!(passed(&c, &commit, "h", "dev").unwrap(), None, "a dirty pass does not count");
        add_push_check(&c, 2, &pcx(&commit, "failed", false, "h", "dev", "c-1")).unwrap();
        assert_eq!(passed(&c, &commit, "h", "dev").unwrap(), None, "a failed verdict does not count");
        // A different steps hash or gshank build is a different run.
        add_push_check(&c, 3, &pcx(&commit, "passed", false, "other", "dev", "c-1")).unwrap();
        add_push_check(&c, 4, &pcx(&commit, "passed", false, "h", "other", "c-1")).unwrap();
        assert_eq!(passed(&c, &commit, "h", "dev").unwrap(), None, "a different signature does not count");
        // A pass of exactly this commit, steps hash and build: the run's id.
        add_push_check(&c, 5, &pcx(&commit, "passed", false, "h", "dev", "c-1")).unwrap();
        assert_eq!(passed(&c, &commit, "h", "dev").unwrap().as_deref(), Some("c-1"));
        // A later pass of the same signature is the one named.
        add_push_check(&c, 6, &pcx(&commit, "passed", false, "h", "dev", "c-2")).unwrap();
        assert_eq!(passed(&c, &commit, "h", "dev").unwrap().as_deref(), Some("c-2"));
        // A different commit is unaffected.
        assert_eq!(passed(&c, &"b".repeat(40), "h", "dev").unwrap(), None);
    }

    #[test]
    fn the_at_least_gate_holds_from_the_floor_build_onwards() {
        let d = tempfile::tempdir().unwrap();
        let c = open(&d.path().join("g.db")).unwrap();
        add_project(&c, "hello", "git@x:hello.git", 1, "alice").unwrap();
        let mk_env = |name: &str, project: &str, needs: Option<(&str, i64)>| Env {
            name: name.into(),
            host: "h".into(),
            project: project.into(),
            app: "a".into(),
            gated: true,
            needs_same_build: None,
            needs_at_least_env: needs.map(|(e, _)| e.to_string()),
            needs_at_least_build: needs.map(|(_, b)| b),
        };
        let e = mk_env("rehearsal", "hello", None);
        assert!(add_env(&c, &e).unwrap());
        let o = mk_env("mon1", "hello", None);
        assert!(add_env(&c, &o).unwrap());
        let v1 = new_build(&c, "hello", &"a".repeat(40), "v1", "alice", 1).unwrap();
        let v2 = new_build(&c, "hello", &"b".repeat(40), "v2", "alice", 2).unwrap();
        for id in [v1, v2] {
            finish_build(&c, id, true, Some("blake3:x"), None, "ok", 2).unwrap();
        }
        let v1 = builds(&c, Some(v1), 1).unwrap()[0].clone();
        let v2 = builds(&c, Some(v2), 1).unwrap()[0].clone();
        // No rule: no gate.
        assert!(AtLeastGate::load(&c, &mk_env("rehearsal", "hello", None)).unwrap().is_none());
        // A rule with nothing deployed on the other env: the gate fails, with the plain refusal.
        assert!(set_env_needs_at_least(&c, "rehearsal", Some(("mon1", v1.id))).unwrap());
        let g = AtLeastGate::load(&c, &mk_env("rehearsal", "hello", Some(("mon1", v1.id)))).unwrap().unwrap();
        assert!(!g.met());
        assert!(g.refusal() == format!("mon1 has nothing running; this needs build {} or newer", v1.id), "{}", g.refusal());
        // Deploy v1 on mon1: the floor of v1 itself is met, one above it is not.
        let d1 = new_deployment(&c, "mon1", &v1, false, "queued", "alice", 3).unwrap();
        finish_deployment(&c, d1, "deployed", "ok", 4).unwrap();
        let g = AtLeastGate::load(&c, &mk_env("rehearsal", "hello", Some(("mon1", v1.id)))).unwrap().unwrap();
        assert!(g.met(), "{}", g.refusal());
        let g = AtLeastGate::load(&c, &mk_env("rehearsal", "hello", Some(("mon1", v2.id)))).unwrap().unwrap();
        assert!(!g.met());
        assert_eq!(g.refusal(), format!("mon1 is running build {} (v1); this needs build {} or newer", v1.id, v2.id));
        // Deploy v2: the higher floor is met too.
        let d2 = new_deployment(&c, "mon1", &v2, false, "queued", "alice", 5).unwrap();
        finish_deployment(&c, d2, "deployed", "ok", 6).unwrap();
        let g = AtLeastGate::load(&c, &mk_env("rehearsal", "hello", Some(("mon1", v2.id)))).unwrap().unwrap();
        assert!(g.met(), "{}", g.refusal());
        // The gate only trusts a build of the other env's own project.
        let mut g = g;
        g.other_project = "other".into();
        assert!(!g.met(), "a build of another project never meets the gate");
    }

    #[test]
    fn release_tags_track_their_baseline_and_their_moves() {
        let d = tempfile::tempdir().unwrap();
        let c = open(&d.path().join("g.db")).unwrap();
        add_project(&c, "hello", "git@x:hello.git", 1, "alice").unwrap();
        // A project without a pattern is not watched.
        assert!(tag_watched(&c).unwrap().is_empty());
        assert!(set_release_tags(&c, "hello", Some("v*")).unwrap());
        let w = tag_watched(&c).unwrap();
        assert_eq!(w, vec![("hello".into(), "git@x:hello.git".into(), "v*".into(), false)], "{w:?}");
        assert!(!set_release_tags(&c, "nope", Some("v*")).unwrap(), "an unknown project is refused");
        // An unseen tag is unknown; first seen remembers the commit.
        assert_eq!(seen_tag(&c, "hello", "v39").unwrap(), None);
        let a = "a".repeat(40);
        add_seen_tag(&c, "hello", "v39", &a, 1).unwrap();
        add_seen_tag(&c, "hello", "v39", &"b".repeat(40), 2).unwrap();
        assert_eq!(seen_tag(&c, "hello", "v39").unwrap().as_deref(), Some(a.as_str()), "first seen wins");
        // A moved tag remembers where it points now, and stays seen, so it is never built.
        let b = "c".repeat(40);
        moved_tag(&c, "hello", "v39", &b).unwrap();
        assert_eq!(seen_tag(&c, "hello", "v39").unwrap().as_deref(), Some(b.as_str()));
        moved_tag(&c, "hello", "no-such-tag", &b).unwrap();
        assert_eq!(seen_tag(&c, "hello", "no-such-tag").unwrap(), None, "a move of an unseen tag is a no-op");
        // Baselining is recorded and visible to the watcher.
        set_baselined(&c, "hello").unwrap();
        assert!(tag_watched(&c).unwrap()[0].3);
        // A name already built is never offered by a tag again.
        assert!(!release_used(&c, "hello", "v40").unwrap());
        let _ = new_build(&c, "hello", &"d".repeat(40), "v40", "alice", 3).unwrap();
        assert!(release_used(&c, "hello", "v40").unwrap());
        // Clearing the pattern stops the watch.
        assert!(set_release_tags(&c, "hello", None).unwrap());
        assert!(tag_watched(&c).unwrap().is_empty());
    }
}
