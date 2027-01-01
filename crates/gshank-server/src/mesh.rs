//! The identity mesh's peer-table approvals (docs/mesh-table-approval.md): the store
//! and its rules. Everything that checks bytes or signatures (canonical statements and tables,
//! the passkey assertion against `[mesh] keys`) happens before these functions are called; they
//! take the checked values and decide, in one transaction each, what the server holds.

use anyhow::Result;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde_json::{Value, json};

/// A request expires this long after it is made (§4); worked out on every read, never swept.
pub const EXPIRY_MS: u64 = 24 * 60 * 60 * 1000;
/// At most this many new requests an hour (§4.6), so at most this many notifications.
pub const RATE_PER_HOUR: i64 = 6;
/// At most this many entries in one `/chain` batch or one `/entries` answer.
pub const BATCH: usize = 32;
/// The sha256 a seq-1 statement names as its prev.
pub const ZERO: &str = "0000000000000000000000000000000000000000000000000000000000000000";

pub const MIGRATION: &str = r#"
    CREATE TABLE mesh_entries (
        seq              INTEGER PRIMARY KEY,   -- 1, 2, 3 … with no gaps
        statement        BLOB NOT NULL,         -- hirgoes-table/1, the exact bytes signed
        statement_sha256 TEXT NOT NULL UNIQUE,
        prev             TEXT NOT NULL,         -- sha256 of table seq-1 (all zeros for seq 1)
        table_sha256     TEXT NOT NULL,
        table_bytes      BLOB NOT NULL,
        assertion        TEXT NOT NULL,         -- the passkey assertion, JSON, as hosts check it
        added_ms         INTEGER NOT NULL
    );
    CREATE TRIGGER mesh_entries_no_update BEFORE UPDATE ON mesh_entries BEGIN SELECT RAISE(ABORT, 'mesh entries never change'); END;
    CREATE TRIGGER mesh_entries_no_delete BEFORE DELETE ON mesh_entries BEGIN SELECT RAISE(ABORT, 'mesh entries never change'); END;
    CREATE TABLE mesh_requests (
        id               INTEGER PRIMARY KEY,
        seq              INTEGER NOT NULL,
        prev             TEXT NOT NULL,
        statement        BLOB NOT NULL,
        statement_sha256 TEXT NOT NULL,
        table_sha256     TEXT NOT NULL,
        table_bytes      BLOB NOT NULL,
        short_code       TEXT NOT NULL,
        state            TEXT NOT NULL,         -- waiting_approval | approved | rejected | cancelled | superseded
        assertion        TEXT,                  -- when approved
        created_ms       INTEGER NOT NULL,
        decided_by       TEXT,
        decided_ms       INTEGER
    );
    CREATE INDEX mesh_requests_by_statement ON mesh_requests(statement_sha256);
    CREATE TABLE mesh_state (
        id                   INTEGER PRIMARY KEY CHECK (id = 1),
        hold                 INTEGER NOT NULL,
        fork_total           INTEGER NOT NULL,
        chain_refused_total  INTEGER NOT NULL,
        rate_limited_total   INTEGER NOT NULL
    );
    INSERT INTO mesh_state VALUES (1, 0, 0, 0, 0);
"#;

/// A refusal the API passes on as it is: an HTTP status and a JSON body.
#[derive(Debug, Clone, PartialEq)]
pub struct Refusal {
    pub status: u16,
    pub body: Value,
}

fn refuse(status: u16, msg: impl Into<String>) -> Refusal {
    Refusal { status, body: json!({ "error": msg.into() }) }
}

pub type Outcome<T> = std::result::Result<T, Refusal>;

/// One statement and its table, already checked: canonical bytes, `table_sha256` is the
/// sha256 of `table_bytes` and is what the statement names, and (for chain entries) the
/// assertion verifies against `[mesh] keys`.
#[derive(Debug, Clone)]
pub struct Checked {
    pub seq: u64,
    pub prev: String,
    pub statement: Vec<u8>,
    pub statement_sha256: String,
    pub table_sha256: String,
    pub table_bytes: Vec<u8>,
    pub short_code: String,
}

/// The latest approved seq and its statement's sha256 (`(0, None)` when none is held).
pub fn latest(c: &Connection) -> Result<(u64, Option<String>)> {
    Ok(c.query_row("SELECT seq, statement_sha256 FROM mesh_entries ORDER BY seq DESC LIMIT 1", [], |r| Ok((r.get::<_, i64>(0)? as u64, Some(r.get(1)?))))
        .optional()?
        .unwrap_or((0, None)))
}

/// The table bytes of entry `seq`, if held.
pub fn table_of(c: &Connection, seq: u64) -> Result<Option<Vec<u8>>> {
    Ok(c.query_row("SELECT table_bytes FROM mesh_entries WHERE seq = ?1", [seq as i64], |r| r.get(0)).optional()?)
}

/// The table whose sha256 is `sha`, if held (the page diffs against the statement's prev).
pub fn table_by_sha(c: &Connection, sha: &str) -> Result<Option<Vec<u8>>> {
    Ok(c.query_row("SELECT table_bytes FROM mesh_entries WHERE table_sha256 = ?1 ORDER BY seq DESC LIMIT 1", [sha], |r| r.get(0)).optional()?)
}

fn latest_table_sha(c: &Connection) -> Result<String> {
    Ok(c.query_row("SELECT table_sha256 FROM mesh_entries ORDER BY seq DESC LIMIT 1", [], |r| r.get(0)).optional()?.unwrap_or_else(|| ZERO.to_string()))
}

pub fn hold(c: &Connection) -> Result<bool> {
    Ok(c.query_row("SELECT hold FROM mesh_state WHERE id = 1", [], |r| r.get::<_, i64>(0))? != 0)
}

/// Set the hold (§6): every waiting request becomes superseded with it.
pub fn set_hold(c: &mut Connection) -> Result<()> {
    let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute("UPDATE mesh_state SET hold = 1 WHERE id = 1", [])?;
    tx.execute("UPDATE mesh_requests SET state = 'superseded' WHERE state = 'waiting_approval'", [])?;
    tx.commit()?;
    Ok(())
}

pub fn clear_hold(c: &Connection) -> Result<()> {
    c.execute("UPDATE mesh_state SET hold = 0 WHERE id = 1", [])?;
    Ok(())
}

fn bump(c: &Connection, counter: &str) -> Result<()> {
    // `counter` is one of the column names below, never input.
    debug_assert!(matches!(counter, "fork_total" | "chain_refused_total" | "rate_limited_total"));
    c.execute(&format!("UPDATE mesh_state SET {counter} = {counter} + 1 WHERE id = 1"), [])?;
    Ok(())
}

/// The counters for the metrics: (fork, chain refused, rate limited).
pub fn counters(c: &Connection) -> Result<(u64, u64, u64)> {
    Ok(c.query_row("SELECT fork_total, chain_refused_total, rate_limited_total FROM mesh_state WHERE id = 1", [], |r| {
        Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64, r.get::<_, i64>(2)? as u64))
    })?)
}

/// One `/chain` entry, checked by the caller (canonical, signed, table hash), with its assertion.
#[derive(Debug, Clone)]
pub struct ChainEntry {
    pub checked: Checked,
    pub assertion: String,
}

/// `POST /v1/mesh/chain` (§4): store a contiguous batch in one transaction. Entries the
/// server already holds with the same bytes are skipped; different bytes at a held seq are a
/// fork (409, nothing stored). Waiting requests the new latest reaches become superseded.
/// Returns the new latest seq.
pub fn chain(c: &mut Connection, now_ms: u64, batch: &[ChainEntry]) -> Result<Outcome<u64>> {
    if batch.is_empty() || batch.len() > BATCH {
        bump(c, "chain_refused_total")?;
        return Ok(Err(refuse(400, format!("a batch holds 1 to {BATCH} entries"))));
    }
    let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let (start_latest, _) = latest(&tx)?;
    let first = batch[0].checked.seq;
    let mut outcome: Option<(Refusal, bool)> = None;
    if first == 0 || first > start_latest + 1 {
        outcome = Some((refuse(400, format!("the batch must start at or below {} (the server is at seq {start_latest})", start_latest + 1)), false));
    }
    let mut want = first;
    if outcome.is_none() {
        for e in batch {
            let k = &e.checked;
            if k.seq != want {
                outcome = Some((refuse(400, format!("the batch isn't contiguous: seq {} where {want} was expected", k.seq)), false));
                break;
            }
            want += 1;
            let held: Option<(Vec<u8>, Vec<u8>)> =
                tx.query_row("SELECT statement, table_bytes FROM mesh_entries WHERE seq = ?1", [k.seq as i64], |r| Ok((r.get(0)?, r.get(1)?))).optional()?;
            if let Some((st, tb)) = held {
                if st == k.statement && tb == k.table_bytes {
                    continue; // already held: safe to send again
                }
                outcome = Some((json_refusal(409, "fork", format!("seq {} differs from the statement the server holds", k.seq)), true));
                break;
            }
            let prev_sha =
                if k.seq == 1 { ZERO.to_string() } else { tx.query_row("SELECT table_sha256 FROM mesh_entries WHERE seq = ?1", [(k.seq - 1) as i64], |r| r.get::<_, String>(0))? };
            if k.prev != prev_sha {
                outcome = Some((refuse(400, format!("seq {}'s prev isn't the hash of table {}", k.seq, k.seq - 1)), false));
                break;
            }
            tx.execute(
                "INSERT INTO mesh_entries (seq, statement, statement_sha256, prev, table_sha256, table_bytes, assertion, added_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![k.seq as i64, k.statement, k.statement_sha256, k.prev, k.table_sha256, k.table_bytes, e.assertion, now_ms as i64],
            )?;
        }
    }
    if let Some((r, fork)) = outcome {
        drop(tx);
        bump(c, if fork { "fork_total" } else { "chain_refused_total" })?;
        return Ok(Err(r));
    }
    let (new_latest, _) = latest(&tx)?;
    tx.execute("UPDATE mesh_requests SET state = 'superseded' WHERE state = 'waiting_approval' AND seq <= ?1", [new_latest as i64])?;
    tx.commit()?;
    Ok(Ok(new_latest))
}

fn json_refusal(status: u16, kind: &str, msg: String) -> Refusal {
    Refusal { status, body: json!({ "error": msg, "kind": kind }) }
}

/// `GET /v1/mesh/entries?after=n`: up to [`BATCH`] approved entries after seq n, in `/chain`'s shape.
/// One held entry: (statement, assertion JSON, table).
pub type Entry = (Vec<u8>, String, Vec<u8>);

pub fn entries_after(c: &Connection, after: u64) -> Result<Vec<Entry>> {
    let mut q = c.prepare("SELECT statement, assertion, table_bytes FROM mesh_entries WHERE seq > ?1 ORDER BY seq LIMIT ?2")?;
    let rows = q.query_map(params![after as i64, BATCH as i64], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

/// A request as `GET /v1/mesh/requests/{id}` shows it.
#[derive(Debug, Clone, PartialEq)]
pub struct Request {
    pub id: i64,
    pub seq: u64,
    pub prev: String,
    pub statement: Vec<u8>,
    pub statement_sha256: String,
    pub table_sha256: String,
    pub table_bytes: Vec<u8>,
    pub short_code: String,
    /// As shown: `expired` worked out from the time it was made.
    pub state: String,
    pub assertion: Option<String>,
    pub created_ms: u64,
}

fn shown_state(stored: &str, created_ms: u64, now_ms: u64) -> String {
    if stored == "waiting_approval" && now_ms >= created_ms.saturating_add(EXPIRY_MS) { "expired".into() } else { stored.into() }
}

fn row_to_request(r: &rusqlite::Row, now_ms: u64) -> rusqlite::Result<Request> {
    let created_ms = r.get::<_, i64>(10)? as u64;
    let stored: String = r.get(8)?;
    Ok(Request {
        id: r.get(0)?,
        seq: r.get::<_, i64>(1)? as u64,
        prev: r.get(2)?,
        statement: r.get(3)?,
        statement_sha256: r.get(4)?,
        table_sha256: r.get(5)?,
        table_bytes: r.get(6)?,
        short_code: r.get(7)?,
        state: shown_state(&stored, created_ms, now_ms),
        assertion: r.get(9)?,
        created_ms,
    })
}

const COLS: &str = "id, seq, prev, statement, statement_sha256, table_sha256, table_bytes, short_code, state, assertion, created_ms";

pub fn request(c: &Connection, id: i64, now_ms: u64) -> Result<Option<Request>> {
    Ok(c.query_row(&format!("SELECT {COLS} FROM mesh_requests WHERE id = ?1"), [id], |r| row_to_request(r, now_ms)).optional()?)
}

/// The one waiting request (not expired), if any.
pub fn waiting(c: &Connection, now_ms: u64) -> Result<Option<Request>> {
    let mut q = c.prepare(&format!("SELECT {COLS} FROM mesh_requests WHERE state = 'waiting_approval' AND created_ms > ?1 ORDER BY id DESC LIMIT 1"))?;
    let rows = q.query_map([now_ms as i64 - EXPIRY_MS as i64], |r| row_to_request(r, now_ms))?;
    for r in rows {
        let r = r?;
        if r.state == "waiting_approval" {
            return Ok(Some(r));
        }
    }
    Ok(None)
}

/// `POST /v1/mesh/requests` (§4, checks in that order). `checked` is canonical and its table
/// diff is not empty (the caller checked both). Returns (status, request): 200 for one the
/// server already had, 201 for a new one.
///
/// `floor` is the largest retired key's `until` (0 if none): below it, nothing is taken (§7.8), since a chain below it may be a retired key's fork. `check` runs the table
/// rules (5.) against the server's tables, after 4. and before the rate limit.
pub fn create(
    c: &mut Connection,
    now_ms: u64,
    floor: u64,
    checked: &Checked,
    check: impl FnOnce(&Connection) -> Result<std::result::Result<(), String>>,
) -> Result<Outcome<(u16, Request)>> {
    let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    // 1. A statement it already has (expired, cancelled and superseded ones don't count).
    let mut q = tx.prepare(&format!("SELECT {COLS} FROM mesh_requests WHERE statement_sha256 = ?1 ORDER BY id DESC"))?;
    let same: Vec<Request> = q.query_map([&checked.statement_sha256], |r| row_to_request(r, now_ms))?.collect::<std::result::Result<_, _>>()?;
    drop(q);
    for r in same {
        match r.state.as_str() {
            "waiting_approval" | "approved" => return Ok(Ok((200, r))),
            "rejected" => return Ok(Err(refuse(409, "rejected by the approver"))),
            _ => {}
        }
    }
    // 2. The hold.
    if hold(&tx)? {
        return Ok(Err(refuse(423, "mesh requests are on hold after a restore")));
    }
    if latest(&tx)?.0 < floor {
        return Ok(Err(refuse(423, format!("the server must hold the chain up to seq {floor} (a retired key's last) before it takes a request"))));
    }
    // 3. One at a time.
    if let Some(w) = waiting(&tx, now_ms)? {
        return Ok(Err(Refusal { status: 409, body: json!({ "error": "another request is waiting", "id": w.id, "short_code": w.short_code }) }));
    }
    // 4. It must follow on.
    let (at, _) = latest(&tx)?;
    let prev = latest_table_sha(&tx)?;
    if checked.seq != at + 1 || checked.prev != prev {
        let msg = if at == 0 { "the server holds no table: only seq 1 with prev all zeros".to_string() } else { format!("server is at seq {at}; send /v1/mesh/chain first") };
        return Ok(Err(refuse(400, msg)));
    }
    // 5. The table rules.
    if let Err(e) = check(&tx)? {
        return Ok(Err(refuse(400, e)));
    }
    // 6. The rate limit.
    let hour_ago = now_ms as i64 - 60 * 60 * 1000;
    let recent: i64 = tx.query_row("SELECT count(*) FROM mesh_requests WHERE created_ms > ?1", [hour_ago], |r| r.get(0))?;
    if recent >= RATE_PER_HOUR {
        drop(tx);
        bump(c, "rate_limited_total")?;
        return Ok(Err(refuse(429, format!("at most {RATE_PER_HOUR} new requests an hour"))));
    }
    tx.execute(
        "INSERT INTO mesh_requests (seq, prev, statement, statement_sha256, table_sha256, table_bytes, short_code, state, created_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'waiting_approval', ?8)",
        params![checked.seq as i64, checked.prev, checked.statement, checked.statement_sha256, checked.table_sha256, checked.table_bytes, checked.short_code, now_ms as i64],
    )?;
    let id = tx.last_insert_rowid();
    let r = request(&tx, id, now_ms)?.expect("just inserted");
    tx.commit()?;
    Ok(Ok((201, r)))
}

/// `POST /v1/mesh/requests/{id}/cancel` (§4).
pub fn cancel(c: &mut Connection, id: i64, now_ms: u64) -> Result<Outcome<Request>> {
    let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let Some(r) = request(&tx, id, now_ms)? else { return Ok(Err(refuse(404, "no such request"))) };
    let out = match r.state.as_str() {
        "waiting_approval" => {
            tx.execute("UPDATE mesh_requests SET state = 'cancelled' WHERE id = ?1", [id])?;
            Ok(request(&tx, id, now_ms)?.expect("held"))
        }
        "cancelled" => Ok(r),
        "approved" => {
            Err(Refusal { status: 409, body: json!({ "state": "approved", "assertion": r.assertion.as_deref().and_then(|a| serde_json::from_str::<serde_json::Value>(a).ok()) }) })
        }
        other => Err(Refusal { status: 409, body: json!({ "state": other }) }),
    };
    tx.commit()?;
    Ok(out)
}

/// Approve on the page (§5), in one `BEGIN IMMEDIATE` transaction. `assertion` has already
/// verified against `[mesh] keys` and `origin` over this request's statement; `prev_shown` is
/// the prev the page showed. Raises the server's latest with the approved entry.
pub fn approve(c: &mut Connection, id: i64, now_ms: u64, floor: u64, prev_shown: &str, assertion: &str, by: &str) -> Result<Outcome<Request>> {
    let changed = || refuse(409, "this request changed while you were approving");
    let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if hold(&tx)? {
        return Ok(Err(refuse(423, "on hold after a restore")));
    }
    let Some(r) = request(&tx, id, now_ms)? else { return Ok(Err(refuse(404, "no such request"))) };
    let (at, _) = latest(&tx)?;
    if at < floor {
        return Ok(Err(refuse(423, format!("the server must hold the chain up to seq {floor} first"))));
    }
    if r.state != "waiting_approval" || r.prev != prev_shown || r.seq != at + 1 || r.prev != latest_table_sha(&tx)? {
        return Ok(Err(changed()));
    }
    tx.execute(
        "UPDATE mesh_requests SET state = 'approved', assertion = ?2, decided_by = ?3, decided_ms = ?4 WHERE id = ?1 AND state = 'waiting_approval'",
        params![id, assertion, by, now_ms as i64],
    )?;
    tx.execute(
        "INSERT INTO mesh_entries (seq, statement, statement_sha256, prev, table_sha256, table_bytes, assertion, added_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![r.seq as i64, r.statement, r.statement_sha256, r.prev, r.table_sha256, r.table_bytes, assertion, now_ms as i64],
    )?;
    let out = request(&tx, id, now_ms)?.expect("held");
    tx.commit()?;
    Ok(Ok(out))
}

/// Reject on the page (§5): the passkey touch over the reject text was checked by the caller.
pub fn reject(c: &mut Connection, id: i64, now_ms: u64, by: &str) -> Result<Outcome<Request>> {
    let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let Some(r) = request(&tx, id, now_ms)? else { return Ok(Err(refuse(404, "no such request"))) };
    if r.state != "waiting_approval" {
        return Ok(Err(refuse(409, "this request changed while you were approving")));
    }
    tx.execute("UPDATE mesh_requests SET state = 'rejected', decided_by = ?2, decided_ms = ?3 WHERE id = ?1", params![id, by, now_ms as i64])?;
    let out = request(&tx, id, now_ms)?.expect("held");
    tx.commit()?;
    Ok(Ok(out))
}

/// The reject text the approver's passkey signs (§5): names the request, so it can't be replayed.
pub fn reject_text(id: i64, statement_sha256: &str) -> String {
    format!("hirgoes-table-reject/1\nrequest {id}\nstatement {statement_sha256}\n")
}

/// One `[mesh] keys` entry (§7.8): a pinned passkey, optionally retired after
/// statement `until`, whose sha256 must be `at`.
#[derive(Debug, Clone)]
pub struct MeshKey {
    /// The `es256:…` text `gshank_passkey::verify` takes.
    pub text: String,
    pub bound: Option<(u64, [u8; 32])>,
}

/// The parsed `[mesh] keys`, checked once at start.
#[derive(Debug, Clone)]
pub struct MeshKeys(Vec<MeshKey>);

impl MeshKeys {
    pub fn parse(entries: &[String]) -> std::result::Result<MeshKeys, String> {
        let mut out: Vec<(MeshKey, p256::ecdsa::VerifyingKey)> = Vec::new();
        for e in entries {
            let (text, rest) = match e.split_once(';') {
                None => (e.as_str(), None),
                Some((t, r)) => (t, Some(r)),
            };
            let point = gshank_passkey::parse_pinned_key(text).map_err(|r| format!("[mesh] keys: {r}"))?;
            let bound = match rest {
                None => None,
                Some(r) => {
                    let bad = || format!("[mesh] keys: {e:?}: a retired key ends ;until=<n>;at=<64 lowercase hex>, nothing else");
                    let (u, a) = r.split_once(';').ok_or_else(bad)?;
                    let n = u.strip_prefix("until=").ok_or_else(bad)?;
                    let h = a.strip_prefix("at=").ok_or_else(bad)?;
                    if n.is_empty() || n.starts_with('0') || !n.bytes().all(|b| b.is_ascii_digit()) {
                        return Err(bad());
                    }
                    let n: u64 = n.parse().map_err(|_| bad())?;
                    let h = gshank_table::statement::unhex(h).ok_or_else(bad)?;
                    Some((n, h))
                }
            };
            if out.iter().any(|(_, p)| *p == point) {
                return Err(format!("[mesh] keys: {text:?} is pinned twice"));
            }
            if let Some((n, h)) = bound
                && out.iter().any(|(k, _)| k.bound.is_some_and(|(m, g)| m == n && g != h))
            {
                return Err(format!("[mesh] keys: two keys retired at {n} name different statements"));
            }
            out.push((MeshKey { text: text.to_string(), bound }, point));
        }
        if !out.iter().any(|(k, _)| k.bound.is_none()) {
            return Err("[mesh] keys: at least one key must have no until (every key is retired)".into());
        }
        Ok(MeshKeys(out.into_iter().map(|(k, _)| k).collect()))
    }

    /// The keys that may sign statement `seq`.
    pub fn for_seq(&self, seq: u64) -> Vec<String> {
        self.0.iter().filter(|k| k.bound.is_none_or(|(n, _)| seq <= n)).map(|k| k.text.clone()).collect()
    }

    /// The statement sha256 every retired key pins at its `until`, if one is at `seq`.
    pub fn pin_at(&self, seq: u64) -> Option<[u8; 32]> {
        self.0.iter().find_map(|k| k.bound.filter(|(n, _)| *n == seq).map(|(_, h)| h))
    }

    /// Every retired key's (until, statement sha256).
    pub fn bounds(&self) -> Vec<(u64, [u8; 32])> {
        self.0.iter().filter_map(|k| k.bound).collect()
    }

    /// The keys still in use (no `until`): the only ones that may clear the hold.
    pub fn active(&self) -> Vec<String> {
        self.0.iter().filter(|k| k.bound.is_none()).map(|k| k.text.clone()).collect()
    }

    /// The largest `until` of a retired key, 0 if none.
    pub fn floor(&self) -> u64 {
        self.0.iter().filter_map(|k| k.bound.map(|(n, _)| n)).max().unwrap_or(0)
    }

    /// Whether `pinned` (a registered passkey's `es256:` text, either form) is one of `among`
    /// (texts from `for_seq` or `active`).
    pub fn contains(among: &[String], pinned: &str) -> bool {
        let Ok(p) = gshank_passkey::parse_pinned_key(pinned) else { return false };
        among.iter().any(|k| gshank_passkey::parse_pinned_key(k).is_ok_and(|q| q == p))
    }
}

/// The settings a mesh check needs: the keys, origin and range of `[mesh]`.
pub struct MeshSettings {
    pub keys: MeshKeys,
    pub origin: String,
    pub mesh: gshank_table::table::Mesh,
    pub seq_file: std::path::PathBuf,
}

impl MeshSettings {
    pub fn from_config(m: &crate::config::MeshConfig) -> std::result::Result<MeshSettings, String> {
        let keys = MeshKeys::parse(&m.keys)?;
        gshank_passkey::rp_id(&m.origin).map_err(|r| format!("[mesh] origin: {r}"))?;
        let (net, prefix) = m.network.split_once('/').ok_or("[mesh] network must be <net>/<prefix>")?;
        let net: std::net::Ipv4Addr = net.parse().map_err(|_| "[mesh] network: not an IPv4 address")?;
        let prefix: u8 = prefix.parse().map_err(|_| "[mesh] network: bad prefix")?;
        let mesh = gshank_table::table::Mesh::new(net, prefix).map_err(|r| format!("[mesh] network: {r}"))?;
        Ok(MeshSettings { keys, origin: m.origin.clone(), mesh, seq_file: m.seq_file.clone() })
    }
}

/// Check one statement and its table bytes, the part common to `/chain` and `/requests`: the
/// statement is canonical, the table bytes hash to its `table`, and the table parses with the
/// mesh range. Returns the checked values and the parsed table.
pub fn check_pair(s: &MeshSettings, statement: &[u8], table: &[u8]) -> std::result::Result<(Checked, gshank_table::table::Table), String> {
    let k = check_statement(statement, table)?;
    let parsed = gshank_table::table::parse(table, &s.mesh).map_err(|r| r.0)?;
    Ok((k, parsed))
}

/// The largest table (§3).
pub const TABLE_MAX: usize = 80 * 1024;

/// What `/chain` checks before storing (§3): the statement is canonical and the table, at most
/// 80 KiB, hashes to it. The table isn't parsed: a signed table in a newer grammar is stored,
/// and the page and new requests refuse it until the mesh crate is updated here.
pub fn check_statement(statement: &[u8], table: &[u8]) -> std::result::Result<Checked, String> {
    use gshank_table::statement::{Statement, hex, sha256};
    if table.len() > TABLE_MAX {
        return Err(format!("the table is over {} KiB", TABLE_MAX / 1024));
    }
    let st = Statement::parse(statement).map_err(|r| r.0)?;
    if sha256(table) != st.table {
        return Err("the table's sha256 isn't the statement's table".into());
    }
    let sha = sha256(statement);
    Ok(Checked {
        seq: st.seq,
        prev: hex(&st.prev),
        statement: statement.to_vec(),
        statement_sha256: hex(&sha),
        table_sha256: hex(&st.table),
        table_bytes: table.to_vec(),
        short_code: gshank_table::show::short_code_of(&sha),
    })
}

/// A retired key's pin that the held chain contradicts (a statement held at its `until` that
/// isn't the one it names): every host would refuse what follows, so nothing is asked or
/// approved on top of it.
pub fn pin_broken(c: &Connection, keys: &MeshKeys) -> Result<Option<String>> {
    for (n, h) in keys.bounds() {
        let held: Option<String> = c.query_row("SELECT statement_sha256 FROM mesh_entries WHERE seq = ?1", [n as i64], |r| r.get(0)).optional()?;
        if let Some(held) = held
            && held != gshank_table::statement::hex(&h)
        {
            return Ok(Some(format!("the statement held at seq {n} is {held}, but [mesh] keys pins {}: update the mesh client's crate", gshank_table::statement::hex(&h))));
        }
    }
    Ok(None)
}

/// The approval check for statement `k`: it verifies against the keys allowed at its seq, and a
/// retired key's pin at this seq names it.
pub fn check_approval(s: &MeshSettings, k: &Checked, a: &gshank_passkey::Assertion) -> std::result::Result<(), String> {
    if let Some(h) = s.keys.pin_at(k.seq)
        && gshank_table::statement::hex(&h) != k.statement_sha256
    {
        return Err(format!("statement {} isn't the one a retired key pins there", k.seq));
    }
    let text = std::str::from_utf8(&k.statement).map_err(|_| "statement is not UTF-8".to_string())?;
    gshank_passkey::verify(text, a, &s.origin, &s.keys.for_seq(k.seq)).map_err(|r| r.0)
}

/// The history rules a host applies (§3): the new table against the latest, with `used` built
/// from every table the server holds.
pub fn check_history(c: &Connection, s: &MeshSettings, next: &gshank_table::table::Table) -> Result<std::result::Result<(), String>> {
    use gshank_table::table::{Table, Used, parse};
    let mut used = Used::default();
    let mut prev = Table::empty();
    let mut q = c.prepare("SELECT table_bytes FROM mesh_entries ORDER BY seq")?;
    let rows = q.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
    for b in rows {
        let t = match parse(&b?, &s.mesh) {
            Ok(t) => t,
            Err(r) => return Ok(Err(format!("a held table no longer parses: {}", r.0))),
        };
        used.add(&t);
        prev = t;
    }
    Ok(gshank_table::table::check_history(&prev, next, &used).map_err(|r| r.0))
}

/// Which screen the page sends the approver to (§5), from the diff.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Screen {
    /// Exactly one host added, nothing else changed.
    Enrol(String),
    /// Exactly one key replaced, nothing else changed.
    Rotate(String),
    Review,
}

pub fn screen(changes: &[gshank_table::show::Change]) -> Screen {
    use gshank_table::show::Change;
    match changes {
        [Change::Added { name, .. }] => Screen::Enrol(name.clone()),
        [Change::Changed { name, fields }] if fields.len() == 1 && fields[0].0 == "key" => Screen::Rotate(name.clone()),
        _ => Screen::Review,
    }
}

/// The table rules a new request must pass (§3, §4 step 5, and the approval page's): the diff from the
/// latest is not empty, the history rules hold, and an enrol or a rotation leaves the access
/// (policy and grants) exactly as it was.
pub fn check_next(c: &Connection, s: &MeshSettings, next: &gshank_table::table::Table) -> Result<std::result::Result<(), String>> {
    if let Some(why) = pin_broken(c, &s.keys)? {
        return Ok(Err(why));
    }
    let prev = match latest(c)?.0 {
        0 => gshank_table::table::Table::empty(),
        n => match table_of(c, n)?.map(|b| gshank_table::table::parse(&b, &s.mesh)) {
            Some(Ok(t)) => t,
            _ => return Ok(Err("the server's latest table doesn't parse".into())),
        },
    };
    let changes = gshank_table::show::diff(&prev, next);
    let access_changed = prev.access() != next.access();
    if changes.is_empty() && !access_changed {
        return Ok(Err("the table is the same as the latest: nothing to approve".into()));
    }
    if let Err(e) = check_history(c, s, next)? {
        return Ok(Err(e));
    }
    if access_changed && matches!(screen(&changes), Screen::Enrol(_) | Screen::Rotate(_)) {
        return Ok(Err("an enrol or a key rotation must leave the policy and grants byte for byte".into()));
    }
    Ok(Ok(()))
}

/// Write the latest seq to `[mesh] seq_file`, whole (§6).
pub fn write_seq_file(path: &std::path::Path, seq: u64) -> Result<()> {
    use std::io::Write;
    let tmp = path.with_extension("new");
    let mut f = std::fs::File::create(&tmp)?;
    writeln!(f, "{seq}")?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// At start: the hold goes on if the seq file is missing, unreadable or disagrees with the
/// database (§6). Returns whether it set the hold.
pub fn hold_if_seq_file_disagrees(c: &mut Connection, path: &std::path::Path) -> Result<bool> {
    let (at, _) = latest(c)?;
    let file = std::fs::read_to_string(path).ok().and_then(|t| t.strip_suffix('\n').and_then(|t| t.parse::<u64>().ok()));
    if file == Some(at) {
        return Ok(false);
    }
    set_hold(c)?;
    Ok(true)
}

/// The metrics (§4 and §6), appended to Greenshank's one textfile.
pub fn render_metrics(c: &Connection, now_ms: u64) -> Result<String> {
    use crate::metrics::esc;
    let mut o = String::new();
    let (seq, sha) = latest(c)?;
    o.push_str("# HELP gshank_mesh_approved_seq The latest approved mesh table seq (0 when none).\n# TYPE gshank_mesh_approved_seq gauge\n");
    o.push_str(&format!("gshank_mesh_approved_seq {seq}\n"));
    o.push_str("# HELP greenshank_mesh_latest_seq The same, in Greenshank's own names.\n# TYPE greenshank_mesh_latest_seq gauge\n");
    o.push_str(&format!("greenshank_mesh_latest_seq {seq}\n"));
    if let Some(sha) = &sha {
        let code = gshank_table::statement::unhex(sha).map(|h| gshank_table::show::short_code_of(&h)).unwrap_or_default();
        o.push_str("# HELP gshank_mesh_approved_statement The latest approved statement.\n# TYPE gshank_mesh_approved_statement gauge\n");
        o.push_str(&format!("gshank_mesh_approved_statement{{seq=\"{seq}\",sha256=\"{}\",short_code=\"{}\"}} 1\n", esc(sha), esc(&code)));
        o.push_str("# HELP greenshank_mesh_latest_info The latest approved statement's sha256.\n# TYPE greenshank_mesh_latest_info gauge\n");
        o.push_str(&format!("greenshank_mesh_latest_info{{statement_sha256=\"{}\"}} 1\n", esc(sha)));
    }
    let w = waiting(c, now_ms)?;
    o.push_str("# HELP greenshank_mesh_waiting 1 while a mesh table waits for the approver.\n# TYPE greenshank_mesh_waiting gauge\n");
    o.push_str(&format!("greenshank_mesh_waiting {}\n", u8::from(w.is_some())));
    o.push_str("# HELP greenshank_mesh_waiting_age_seconds How long it has waited.\n# TYPE greenshank_mesh_waiting_age_seconds gauge\n");
    o.push_str(&format!("greenshank_mesh_waiting_age_seconds {}\n", w.map_or(0, |r| now_ms.saturating_sub(r.created_ms) / 1000)));
    let (fork, refused, limited) = counters(c)?;
    for (name, v, help) in [
        ("greenshank_mesh_fork_total", fork, "Chain entries that differ from the held statement at their seq."),
        ("greenshank_mesh_chain_refused_total", refused, "Chain batches refused."),
        ("greenshank_mesh_rate_limited_total", limited, "Mesh requests refused by the hourly limit."),
    ] {
        o.push_str(&format!("# HELP {name} {help}\n# TYPE {name} counter\n{name} {v}\n"));
    }
    o.push_str("# HELP greenshank_mesh_hold 1 while mesh requests are on hold after a restore.\n# TYPE greenshank_mesh_hold gauge\n");
    o.push_str(&format!("greenshank_mesh_hold {}\n", u8::from(hold(c)?)));
    Ok(o)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn checked(seq: u64, prev: &str, n: u8) -> Checked {
        let statement = format!("st {seq} {n}").into_bytes();
        Checked {
            seq,
            prev: prev.into(),
            statement_sha256: gshank_table::statement::hex(&gshank_table::statement::sha256(&statement)),
            statement,
            table_sha256: format!("{n:064x}"),
            table_bytes: vec![n],
            short_code: "c".into(),
        }
    }

    /// A database in a temp folder; keep the folder alive as long as the connection.
    fn db() -> (tempfile::TempDir, Connection) {
        let d = tempfile::tempdir().unwrap();
        let c = crate::db::open(&d.path().join("g.db")).unwrap();
        (d, c)
    }

    const H: u64 = 60 * 60 * 1000;

    #[test]
    fn a_request_expires_after_24_hours_and_can_be_asked_again() {
        let (_d, mut c) = db();
        let k = checked(1, ZERO, 1);
        let (code, r) = create(&mut c, 0, 0, &k, |_| Ok(Ok(()))).unwrap().unwrap();
        assert_eq!((code, r.state.as_str()), (201, "waiting_approval"));
        assert_eq!(request(&c, r.id, EXPIRY_MS - 1).unwrap().unwrap().state, "waiting_approval");
        assert_eq!(request(&c, r.id, EXPIRY_MS).unwrap().unwrap().state, "expired");
        // Expired: not "one at a time", and the same statement makes a new request.
        let (code, r2) = create(&mut c, EXPIRY_MS, 0, &k, |_| Ok(Ok(()))).unwrap().unwrap();
        assert_eq!(code, 201);
        assert_ne!(r2.id, r.id);
        // An expired request can't be approved or cancelled.
        assert_eq!(approve(&mut c, r.id, EXPIRY_MS, 0, ZERO, "{}", "r").unwrap().unwrap_err().status, 409);
        assert_eq!(cancel(&mut c, r.id, EXPIRY_MS).unwrap().unwrap_err().body["state"], "expired");
        // Nor can the new one once it, too, is past 24 h.
        assert_eq!(approve(&mut c, r2.id, 2 * EXPIRY_MS, 0, ZERO, "{}", "r").unwrap().unwrap_err().status, 409);
        assert_eq!(latest(&c).unwrap().0, 0);
    }

    #[test]
    fn approve_raises_latest_once_and_a_second_approval_is_refused() {
        let (_d, mut c) = db();
        let (_, r) = create(&mut c, 0, 0, &checked(1, ZERO, 1), |_| Ok(Ok(()))).unwrap().unwrap();
        let a = approve(&mut c, r.id, H, 0, ZERO, "{\"x\":1}", "r").unwrap().unwrap();
        assert_eq!((a.state.as_str(), a.assertion.as_deref()), ("approved", Some("{\"x\":1}")));
        assert_eq!(latest(&c).unwrap(), (1, Some(r.statement_sha256.clone())));
        assert_eq!(approve(&mut c, r.id, H, 0, ZERO, "{}", "r").unwrap().unwrap_err().status, 409);
        // Cancelling an approved request gives its assertion back.
        let e = cancel(&mut c, r.id, H).unwrap().unwrap_err();
        assert_eq!((e.status, &e.body["assertion"]), (409, &json!({ "x": 1 })), "an object, as GET gives it");
        // The same statement again: the approved request comes back.
        assert_eq!(create(&mut c, H, 0, &checked(1, ZERO, 1), |_| Ok(Ok(()))).unwrap().unwrap().0, 200);
    }

    #[test]
    fn the_hold_supersedes_what_waits_and_refuses_approval() {
        let (_d, mut c) = db();
        let (_, r) = create(&mut c, 0, 0, &checked(1, ZERO, 1), |_| Ok(Ok(()))).unwrap().unwrap();
        set_hold(&mut c).unwrap();
        assert_eq!(request(&c, r.id, 1).unwrap().unwrap().state, "superseded");
        assert_eq!(create(&mut c, 1, 0, &checked(1, ZERO, 2), |_| Ok(Ok(()))).unwrap().unwrap_err().status, 423);
        clear_hold(&c).unwrap();
        let (_, r) = create(&mut c, 1, 0, &checked(1, ZERO, 2), |_| Ok(Ok(()))).unwrap().unwrap();
        set_hold(&mut c).unwrap();
        clear_hold(&c).unwrap();
        assert_eq!(approve(&mut c, r.id, 2, 0, ZERO, "{}", "r").unwrap().unwrap_err().status, 409);
    }

    #[test]
    fn the_table_rules_refuse_with_400_and_the_rate_limit_counts() {
        let (_d, mut c) = db();
        let e = create(&mut c, 0, 0, &checked(1, ZERO, 1), |_| Ok(Err("bad table".into()))).unwrap().unwrap_err();
        assert_eq!((e.status, e.body["error"].as_str()), (400, Some("bad table")));
        for i in 0..RATE_PER_HOUR {
            let (_, r) = create(&mut c, i as u64, 0, &checked(1, ZERO, i as u8 + 1), |_| Ok(Ok(()))).unwrap().unwrap();
            cancel(&mut c, r.id, i as u64).unwrap().unwrap();
        }
        assert_eq!(create(&mut c, 10, 0, &checked(1, ZERO, 99), |_| Ok(Ok(()))).unwrap().unwrap_err().status, 429);
        assert_eq!(counters(&c).unwrap().2, 1);
        // An hour after the first, one more is allowed.
        assert_eq!(create(&mut c, H + 1, 0, &checked(1, ZERO, 99), |_| Ok(Ok(()))).unwrap().unwrap().0, 201);
    }
}
