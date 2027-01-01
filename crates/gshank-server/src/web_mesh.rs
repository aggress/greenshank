//! The mesh table's approval page `/m/{id}` and the hold page `/mesh`
//! (docs/mesh-table-approval.md §5, §6). A child of web.rs: the same shell, guard and passkey
//! ceremony. Everything shown is worked out here from the table bytes the server holds, never
//! from a label meshd sent, and every piece of table text is escaped.

use std::fmt::Write as _;

use axum::Json;
use axum::extract::{Path as UrlPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use gshank_core::time::now_ms;
use gshank_table::show::{self, Change};
use gshank_table::table::{Table, parse};
use serde::Deserialize;
use serde_json::json;

use super::{Nav, Touch, Web, esc, jerr, keys_for, mesh_nav, mono, noted, page, passkey, plain, plain_reason, status, time, who};
use crate::mesh::{self, MeshKeys, MeshSettings, Screen};

/// The text the approver's passkey signs to clear the hold: names the latest the server holds, so a
/// touch for one restore can't clear a later one.
pub(super) fn clear_hold_text(seq: u64, sha: Option<&str>) -> String {
    format!("greenshank-mesh-clear-hold/1\nlatest {seq}\nstatement {}\n", sha.unwrap_or(mesh::ZERO))
}

fn settings(w: &Web) -> Option<std::sync::Arc<MeshSettings>> {
    w.app.mesh.clone()
}

/// What the page shows of one request, worked out from the held tables.
struct View {
    r: mesh::Request,
    /// None: the server doesn't hold the statement's prev, or a table doesn't parse.
    tables: Option<(Table, Table)>,
    hold: bool,
    floor_ok: bool,
    creds: Vec<String>,
}

async fn load(w: &Web, id: i64) -> anyhow::Result<Option<View>> {
    let Some(m) = settings(w) else { return Ok(None) };
    w.app
        .blocking(move |c| {
            let Some(r) = mesh::request(c, id, now_ms())? else { return Ok(None) };
            let prev = if r.seq == 1 && r.prev == mesh::ZERO { Some(b"[peer]\n".to_vec()) } else { mesh::table_by_sha(c, &r.prev)? };
            let tables = match prev {
                Some(p) => match (parse(&p, &m.mesh), parse(&r.table_bytes, &m.mesh)) {
                    (Ok(a), Ok(b)) => Some((a, b)),
                    _ => None,
                },
                None => None,
            };
            let creds = mesh_creds(c, &m.keys.for_seq(r.seq))?;
            Ok(Some(View { hold: mesh::hold(c)?, floor_ok: mesh::latest(c)?.0 >= m.keys.floor(), r, tables, creds }))
        })
        .await
}

/// The registered passkeys that are also `[mesh]` keys: only these are offered.
fn mesh_creds(c: &rusqlite::Connection, among: &[String]) -> anyhow::Result<Vec<String>> {
    Ok(crate::db::passkeys(c)?.into_iter().filter(|k| MeshKeys::contains(among, &k.public_key)).map(|k| k.credential_id).collect())
}

/// The rows' changes, in plain words (§5), every value escaped.
fn rows_html(changes: &[Change]) -> String {
    if changes.is_empty() {
        return "<p class=\"muted\">No host changes.</p>".into();
    }
    let mut o = String::from("<ul class=\"facts mesh-rows\">");
    for ch in changes {
        let li = |k: &str, v: String| format!("<li><span class=\"muted\">{k}</span><span>{v}</span></li>");
        match ch {
            Change::Added { name, peer } => o.push_str(&li(
                "Added",
                format!(
                    "{} key {} address {} endpoint {} kind {}",
                    mono(name),
                    mono(&show::fingerprint(peer.public_key())),
                    mono(&peer.address().to_string()),
                    mono(&peer.endpoint().to_string()),
                    mono(peer.kind().as_str())
                ),
            )),
            Change::Removed { name } => o.push_str(&li("Removed", mono(name))),
            Change::Changed { name, fields } => {
                for (f, old, new) in fields {
                    let (old, new) = if *f == "key" { (show::fingerprint(old), show::fingerprint(new)) } else { (old.clone(), new.clone()) };
                    let what = if *f == "key" { "Key replaced" } else { "Changed" };
                    o.push_str(&li(what, format!("{} {} {} → {}", mono(name), esc(f), mono(&old), mono(&new))));
                }
            }
        }
    }
    o.push_str("</ul>");
    o
}

/// The policy and grant changes first, then what a new or re-keyed row turns on (these must
/// never read as routine).
fn access_html(own: &Table, next: &Table) -> String {
    let lines = show::access_diff(own, next);
    let on = show::switched_on(own, next);
    if lines.is_empty() && on.is_empty() {
        return String::new();
    }
    let mut o =
        String::from("<section class=\"panel\" aria-labelledby=\"acc-h\"><div class=\"panel-head\"><h2 id=\"acc-h\">Who may reach what</h2></div><div class=\"panel-body\">");
    if !lines.is_empty() {
        let _ = write!(
            o,
            "<p>This changes the mesh's policy or grants:</p><pre class=\"mesh-diff\">{}</pre>",
            lines.iter().map(|l| format!("<span class=\"dl\">{}</span>", esc(l))).collect::<Vec<_>>().join("\n")
        );
    }
    if !on.is_empty() {
        let _ = write!(
            o,
            "<div class=\"warn-box\"><strong>This turns on:</strong><pre class=\"mesh-diff\">{}</pre></div>",
            on.iter().map(|l| format!("<span class=\"dl\">{}</span>", esc(l))).collect::<Vec<_>>().join("\n")
        );
    }
    o.push_str("</div></section>");
    o
}

fn screen_words(s: &Screen) -> String {
    match s {
        Screen::Enrol(h) => format!("Compare with the mesh tool's <span class=\"mono\">enrol</span> on {}.", mono(h)),
        Screen::Rotate(h) => format!("Compare with the mesh tool's <span class=\"mono\">enrol --next</span> on {}.", mono(h)),
        Screen::Review => "Run the mesh tool's <span class=\"mono\">review</span>, as root, on a mesh host and compare.".into(),
    }
}

fn state_status(state: &str) -> String {
    match state {
        "waiting_approval" => status("warn", "wait", "Waiting for you"),
        "approved" => status("good", "good", "Approved"),
        "rejected" => status("quiet", "bad", "Rejected"),
        "expired" => status("quiet", "wait", "Expired"),
        "cancelled" => status("quiet", "bad", "Cancelled by the mesh service"),
        _ => status("quiet", "wait", "Overtaken by a newer table"),
    }
}

pub(super) async fn mesh_page(State(w): State<Web>, h: HeaderMap, UrlPath(id): UrlPath<i64>) -> Response {
    let v = match load(&w, id).await {
        Ok(Some(v)) => v,
        Ok(None) => {
            let body = "<main><div class=\"house-head\"><div><h1 class=\"house-title\">No such mesh table</h1></div></div><p class=\"intro house-sub\">The link may be old. <a href=\"/mesh\">See the mesh</a>.</p></main>";
            let wait = waiting(&w).await;
            return (StatusCode::NOT_FOUND, page(mesh_nav(&w).await, "Mesh table", "mesh", wait, &who(&h), body)).into_response();
        }
        Err(e) => return plain(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
    };
    let wait = waiting(&w).await;
    let r = &v.r;
    let mut body = format!("<main>{}", super::crumbs("/mesh", "Mesh", &format!("Table {}", r.seq)));
    let Some((own, next)) = &v.tables else {
        let _ = write!(
            body,
            "<div class=\"ap-head\"><h1>Mesh table {}</h1>{}<div class=\"warn-box\">Greenshank doesn't hold the table this one follows, so it can't show what changes. Don't approve it from here: it can't be approved until the server has caught up.</div></div></main>",
            r.seq,
            state_status(&r.state)
        );
        return page(mesh_nav(&w).await, &format!("Mesh table {id}"), "mesh", wait, &who(&h), &body).into_response();
    };
    let changes = show::diff(own, next);
    let _ = write!(
        body,
        "<div class=\"ap-head\"><h1>Mesh peer table {}</h1>{}<p>The mesh service asked for this at {}. Request #{id}.</p></div>",
        r.seq,
        state_status(&r.state),
        time(r.created_ms as i64)
    );
    body.push_str("<div class=\"ap-grid\"><div class=\"ap-main\">");
    body.push_str(&access_html(own, next));
    let _ = write!(
        body,
        "<section class=\"panel\" aria-labelledby=\"rows-h\"><div class=\"panel-head\"><h2 id=\"rows-h\">Hosts</h2></div><div class=\"panel-body\">{}</div></section>",
        rows_html(&changes)
    );
    let _ = write!(
        body,
        "<div class=\"panel folds\"><details class=\"stmt\"><summary><svg class=\"i chev\" aria-hidden=\"true\"><use href=\"#i-chev\"/></svg>Show the exact statement and table</summary><p>Your passkey signs exactly the statement. Each mesh host checks it, and the table's hash in it, before using the table.</p><pre>{}</pre><pre>{}</pre></details></div>",
        esc(&String::from_utf8_lossy(&r.statement)),
        esc(&String::from_utf8_lossy(&r.table_bytes))
    );
    body.push_str("</div><aside class=\"ap-side\" aria-label=\"Decision\">");
    let _ = write!(
        body,
        "<section class=\"panel side-panel\"><section class=\"sum-sec\"><h2>Short code</h2><p class=\"mono mesh-code\">{}</p><p><strong>Approve only if every group matches.</strong> {}</p></section></section>",
        esc(&r.short_code),
        screen_words(&mesh::screen(&changes))
    );
    if r.state == "waiting_approval" {
        if v.hold {
            body.push_str("<div class=\"warn-box\">On hold after a restore. <a href=\"/mesh\">Clear the hold</a> first.</div>");
        } else if !v.floor_ok {
            body.push_str("<div class=\"warn-box\">The server hasn't caught up to the last statement a retired key signed, so nothing can be approved yet.</div>");
        } else if v.creds.is_empty() {
            body.push_str("<div class=\"warn-box\">None of your passkeys is pinned on the mesh hosts ([mesh] keys), so this can't be approved here.</div>");
        } else {
            let _ = write!(
                body,
                "<div class=\"actions panel\" id=\"actions\" data-challenge=\"{}\" data-reject-challenge=\"{}\" data-rpid=\"{}\" data-host=\"Greenshank\" data-creds=\"{}\" data-approve-url=\"/m/{id}/approve?prev={}\" data-reject-url=\"/m/{id}/reject\" data-state-url=\"/m/{id}/state\" data-ok-outcome=\"approved\"><div id=\"actBody\" tabindex=\"-1\"><button class=\"house-btn house-btn-primary w-full\" id=\"approveBtn\"><svg class=\"i\" aria-hidden=\"true\"><use href=\"#i-token\"/></svg><span id=\"approveLabel\">Approve table with passkey</span></button></div><div class=\"row\"><button class=\"house-btn\" id=\"rejectBtn\">Reject</button></div><noscript><p class=\"warn-box\">Approving needs JavaScript and your passkey.</p></noscript><div class=\"expires\" id=\"expires\" aria-live=\"polite\">It expires 24 hours after it was asked for.</div></div>",
                passkey::challenge_for(&String::from_utf8_lossy(&r.statement)),
                passkey::challenge_for(&mesh::reject_text(id, &r.statement_sha256)),
                esc(&w.rp_id),
                esc(&v.creds.join(",")),
                esc(&r.prev)
            );
        }
    }
    body.push_str("</aside></div></main>");
    page(mesh_nav(&w).await, &format!("Approve mesh table {id}"), "mesh", wait, &who(&h), &body).into_response()
}

pub(super) async fn mesh_state(State(w): State<Web>, UrlPath(id): UrlPath<i64>) -> Response {
    match w.app.blocking(move |c| mesh::request(c, id, now_ms())).await {
        Ok(Some(r)) => {
            let (state, words) = match r.state.as_str() {
                "waiting_approval" => ("waiting", String::new()),
                "approved" => ("finished", format!("Approved. The mesh service picks it up and sends table {} to the hosts.", r.seq)),
                other => ("finished", format!("Not approved: {other}.")),
            };
            noted(Json(json!({ "state": state, "outcome": r.state, "words": words })).into_response(), "")
        }
        Ok(None) => jerr(StatusCode::NOT_FOUND, "no such mesh request"),
        Err(e) => jerr(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}")),
    }
}

#[derive(Deserialize)]
pub(super) struct Prev {
    prev: String,
}

/// The key of the passkey a touch names, if Greenshank still has it and it is one of
/// `[mesh] keys` (§2: refused before anything is stored otherwise). The touch must then verify
/// against this key itself, not against any mesh key: a key removed from Greenshank but still
/// in `[mesh] keys` could otherwise sign while naming another key's credential.
fn mesh_key_of(c: &rusqlite::Connection, among: &[String], cred: &str) -> anyhow::Result<Vec<String>> {
    let keys: Vec<String> = keys_for(c, cred)?.into_iter().filter(|k| MeshKeys::contains(among, k)).collect();
    if keys.is_empty() {
        anyhow::bail!("this passkey isn't pinned on the mesh hosts");
    }
    Ok(keys)
}

pub(super) async fn approve_mesh(State(w): State<Web>, h: HeaderMap, UrlPath(id): UrlPath<i64>, Query(p): Query<Prev>, Json(t): Json<Touch>) -> Response {
    let Some(m) = settings(&w) else { return jerr(StatusCode::NOT_FOUND, "this server has no [mesh]") };
    let by = format!("web:{}", who(&h));
    let cred = t.credential_id.clone();
    let done = w
        .app
        .blocking_mut(move |c| {
            let r = mesh::request(c, id, now_ms())?.ok_or_else(|| anyhow::anyhow!("no mesh request {id}"))?;
            let mine = mesh_key_of(c, &m.keys.for_seq(r.seq), &t.credential_id)?;
            if let Some(why) = mesh::pin_broken(c, &m.keys)? {
                anyhow::bail!("{why} (statement {})", r.statement_sha256);
            }
            let checked = mesh::Checked {
                seq: r.seq,
                prev: r.prev.clone(),
                statement: r.statement.clone(),
                statement_sha256: r.statement_sha256.clone(),
                table_sha256: r.table_sha256.clone(),
                table_bytes: r.table_bytes.clone(),
                short_code: r.short_code.clone(),
            };
            mesh::check_approval(&m, &checked, &t.assertion()).map_err(|e| anyhow::anyhow!("{}", plain_reason(&e)))?;
            let text = std::str::from_utf8(&r.statement).map_err(|_| anyhow::anyhow!("statement is not UTF-8"))?;
            passkey::verify(text, &t.assertion(), &m.origin, &mine).map_err(|e| anyhow::anyhow!("{}", plain_reason(&e.0)))?;
            let a = serde_json::to_string(&t.assertion())?;
            match mesh::approve(c, id, now_ms(), m.keys.floor(), &p.prev, &a, &by)? {
                Ok(r) => {
                    if let Err(e) = mesh::write_seq_file(&m.seq_file, r.seq) {
                        eprintln!("gshank-server: cannot write {}: {e:#}", m.seq_file.display());
                    }
                    Ok(r.statement_sha256)
                }
                // A refused late approval is never stored or logged beyond its sha256 (§5).
                Err(refused) => anyhow::bail!("{} (statement {})", refused.body["error"].as_str().unwrap_or("refused"), r.statement_sha256),
            }
        })
        .await;
    match done {
        Ok(sha) => noted(
            Json(json!({ "message": "Approved. The mesh service sends it to the machines." })).into_response(),
            format!("mesh request {id} approved with passkey {cred}: statement {sha}"),
        ),
        Err(e) => noted(jerr(StatusCode::BAD_REQUEST, format!("{e:#}")), format!("mesh request {id} approve refused: {e:#}")),
    }
}

pub(super) async fn reject_mesh(State(w): State<Web>, h: HeaderMap, UrlPath(id): UrlPath<i64>, Json(t): Json<Touch>) -> Response {
    if settings(&w).is_none() {
        return jerr(StatusCode::NOT_FOUND, "this server has no [mesh]");
    }
    let by = format!("web:{}", who(&h));
    let origin = w.cfg.origin.clone();
    let done = w
        .app
        .blocking_mut(move |c| {
            let r = mesh::request(c, id, now_ms())?.ok_or_else(|| anyhow::anyhow!("no mesh request {id}"))?;
            passkey::verify(&mesh::reject_text(id, &r.statement_sha256), &t.assertion(), &origin, &keys_for(c, &t.credential_id)?)
                .map_err(|e| anyhow::anyhow!("{}", plain_reason(&e.0)))?;
            match mesh::reject(c, id, now_ms(), &by)? {
                Ok(_) => Ok(()),
                Err(_) => anyhow::bail!("this request is no longer waiting"),
            }
        })
        .await;
    match done {
        Ok(()) => noted(Json(json!({ "message": format!("Rejected. The mesh service drops table request {id}.") })).into_response(), format!("mesh request {id} rejected")),
        Err(e) => noted(jerr(StatusCode::BAD_REQUEST, format!("{e:#}")), format!("mesh request {id} reject refused")),
    }
}

/// `/mesh`: the latest approved table, the waiting request, and the hold with its clear button.
/// Everything waiting for the approver, for the menu's badge.
async fn waiting(w: &Web) -> usize {
    w.app.blocking(crate::db::waiting_count).await.unwrap_or(0) as usize
}

pub(super) async fn mesh_home(State(w): State<Web>, h: HeaderMap) -> Response {
    let wait = waiting(&w).await;
    let Some(m) = settings(&w) else {
        let body = "<main><div class=\"house-head\"><div><h1 class=\"house-title\">Mesh</h1></div></div><p class=\"intro house-sub\">This server has no mesh peer table. It is set in the server's settings (<span class=\"mono\">[mesh]</span>), not from this page. <a href=\"/\">Back to the overview</a>.</p></main>";
        return (StatusCode::NOT_FOUND, page(Nav { mesh: None, apps: w.cfg.house_apps.is_some(), kit: w.kit(), demo: w.demo }, "Mesh", "mesh", wait, &who(&h), body))
            .into_response();
    };
    let found = w.app.blocking(move |c| Ok((mesh::latest(c)?, mesh::hold(c)?, mesh::waiting(c, now_ms())?, mesh_creds(c, &m.keys.active())?))).await;
    let ((seq, sha), hold, waiting, creds) = match found {
        Ok(x) => x,
        Err(e) => return plain(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
    };
    let code = sha.as_deref().and_then(gshank_table::statement::unhex).map(|h| show::short_code_of(&h)).unwrap_or_default();
    // While a table waits, it leads the page with its own number, code and button, and
    // the live table is named with no code beside it, so the only code shown is the one to check.
    // A hold supersedes every waiting request, so with one the page is the hold's (below).
    // Everything the card shows and signs comes from one read of the request, still waiting.
    let lead = match waiting.filter(|_| !hold) {
        Some(r) => match load(&w, r.id).await {
            Ok(Some(v)) if v.r.state == "waiting_approval" => Some(v),
            Ok(_) => None,
            Err(e) => return plain(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
        },
        None => None,
    };
    if let Some(v) = lead {
        let r = &v.r;
        let id = r.id;
        let mut body = format!(
            "<main><div class=\"house-head\"><div><h1 class=\"house-title\">Mesh peer table</h1></div></div><section class=\"panel mesh-lead\" id=\"meshLead\" aria-labelledby=\"lead-h\"><div class=\"panel-body\"><h2 id=\"lead-h\">Table {} waits for your passkey</h2><p class=\"muted\">The mesh service asked for it at {}. It expires on {} at {}, 24 hours after.</p><p class=\"muted lead-code-l\">Table {}'s short code</p><p class=\"mono lead-code\">{}</p><p>Check this code matches the host's review screen before you approve.</p><p><a href=\"/m/{id}\">What changes from {}</a></p></div>",
            r.seq,
            time(r.created_ms as i64),
            super::date(r.created_ms.saturating_add(mesh::EXPIRY_MS) as i64),
            time(r.created_ms.saturating_add(mesh::EXPIRY_MS) as i64),
            r.seq,
            lead_code(&r.short_code),
            if seq == 0 { "no table".to_string() } else { format!("table {seq}") }
        );
        if !v.floor_ok {
            body.push_str("<div class=\"warn-box\">The server hasn't caught up to the last statement a retired key signed, so nothing can be approved yet.</div>");
        } else if v.creds.is_empty() {
            body.push_str("<div class=\"warn-box\">None of your passkeys is pinned on the mesh hosts ([mesh] keys), so this can't be approved here.</div>");
        } else {
            // The touch signs this request's statement, and the approval names this request and
            // the table it follows: a newer request can't be approved from here (it is refused,
            // and the page reloads). data-watch: an expired or cancelled one takes the card away.
            let _ = write!(
                body,
                "<div class=\"actions panel\" id=\"actions\" data-watch=\"1\" data-challenge=\"{}\" data-reject-challenge=\"{}\" data-rpid=\"{}\" data-host=\"Greenshank\" data-creds=\"{}\" data-approve-url=\"/m/{id}/approve?prev={}\" data-reject-url=\"/m/{id}/reject\" data-state-url=\"/m/{id}/state\" data-ok-outcome=\"approved\"><div id=\"actBody\" tabindex=\"-1\"><button class=\"house-btn house-btn-primary w-full\" id=\"approveBtn\"><svg class=\"i\" aria-hidden=\"true\"><use href=\"#i-token\"/></svg><span id=\"approveLabel\">Approve table {} with passkey</span></button></div><div class=\"row\"><button class=\"house-btn\" id=\"rejectBtn\">Reject</button></div><noscript><p class=\"warn-box\">Approving needs JavaScript and your passkey.</p></noscript><div class=\"expires\" id=\"expires\" aria-live=\"polite\"></div></div>",
                passkey::challenge_for(&String::from_utf8_lossy(&v.r.statement)),
                passkey::challenge_for(&mesh::reject_text(id, &v.r.statement_sha256)),
                esc(&w.rp_id),
                esc(&v.creds.join(",")),
                esc(&v.r.prev),
                r.seq
            );
        }
        body.push_str("</section>");
        let _ = write!(
            body,
            "<p class=\"muted lead-after\">{}</p>",
            if seq == 0 { "The machines have no approved table yet.".to_string() } else { format!("The machines run table {seq} now.") }
        );
        body.push_str("</main>");
        return page(mesh_nav(&w).await, "Mesh", "mesh", wait, &who(&h), &body).into_response();
    }
    let mut body = format!(
        "<main><div class=\"house-head\"><div><h1 class=\"house-title\">Mesh peer table</h1></div></div><p class=\"intro house-sub\">The list of machines on the private mesh and the addresses each may use. Every new version of it waits here for your passkey; the machines take only versions you approved.</p><section class=\"panel\"><div class=\"panel-body\"><ul class=\"facts\"><li><span class=\"muted\">Latest you approved</span><span>{}</span></li><li><span class=\"muted\">Its short code, as the machines show it</span><span>{}</span></li></ul></div></section>",
        if seq == 0 { "None yet".to_string() } else { format!("Table {seq}") },
        if code.is_empty() { "<span class=\"muted\">None</span>".to_string() } else { mono(&code) }
    );
    if hold {
        hold_box(&mut body, &w, seq, sha.as_deref(), &creds);
    }
    body.push_str("</main>");
    page(mesh_nav(&w).await, "Mesh", "mesh", wait, &who(&h), &body).into_response()
}

/// A short code as two lines of four groups, so it never breaks mid-group.
fn lead_code(code: &str) -> String {
    let g: Vec<&str> = code.split('-').collect();
    if g.len() == 8 { format!("{}-<br>{}", esc(&g[..4].join("-")), esc(&g[4..].join("-"))) } else { esc(code) }
}

/// The hold after a restore, and its clear button.
fn hold_box(body: &mut String, w: &Web, seq: u64, sha: Option<&str>, creds: &[String]) {
    let _ = write!(
        body,
        "<div class=\"warn-box\">Mesh requests are on hold after a restore. Before clearing it, check that every host's exported seq and statement match table {seq} above (your monitoring's mesh panel, or the mesh tool's <span class=\"mono\">status</span> on a host).</div>"
    );
    if !creds.is_empty() {
        let _ = write!(
            body,
            "<div class=\"actions panel\" id=\"actions\" data-challenge=\"{}\" data-rpid=\"{}\" data-host=\"Greenshank\" data-creds=\"{}\" data-approve-url=\"/mesh/clear-hold?seq={seq}\" data-reject-url=\"\" data-state-url=\"/mesh/state\" data-ok-outcome=\"clear\"><div id=\"actBody\" tabindex=\"-1\"><button class=\"house-btn house-btn-primary w-full\" id=\"approveBtn\"><svg class=\"i\" aria-hidden=\"true\"><use href=\"#i-token\"/></svg><span id=\"approveLabel\">Clear the hold with passkey</span></button></div><div class=\"row\"><button class=\"house-btn\" id=\"rejectBtn\" hidden>Reject</button></div><div class=\"expires\" id=\"expires\" aria-live=\"polite\"></div></div>",
            passkey::challenge_for(&clear_hold_text(seq, sha)),
            esc(&w.rp_id),
            esc(&creds.join(","))
        );
    }
}

pub(super) async fn mesh_hold_state(State(w): State<Web>) -> Response {
    match w.app.blocking(mesh::hold).await {
        Ok(true) => Json(json!({ "state": "waiting" })).into_response(),
        Ok(false) => Json(json!({ "state": "finished", "outcome": "clear", "words": "The hold is cleared. The mesh service can ask again." })).into_response(),
        Err(e) => jerr(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}")),
    }
}

#[derive(Deserialize)]
pub(super) struct Seq {
    seq: u64,
}

pub(super) async fn clear_hold(State(w): State<Web>, Query(q): Query<Seq>, Json(t): Json<Touch>) -> Response {
    let Some(m) = settings(&w) else { return jerr(StatusCode::NOT_FOUND, "this server has no [mesh]") };
    let origin = w.cfg.origin.clone();
    let done = w
        .app
        .blocking_mut(move |c| {
            let active = m.keys.active();
            let mine = mesh_key_of(c, &active, &t.credential_id)?;
            let (seq, sha) = mesh::latest(c)?;
            if seq != q.seq {
                anyhow::bail!("the mesh changed while you were looking; reload the page");
            }
            passkey::verify(&clear_hold_text(seq, sha.as_deref()), &t.assertion(), &origin, &mine).map_err(|e| anyhow::anyhow!("{}", plain_reason(&e.0)))?;
            mesh::write_seq_file(&m.seq_file, seq)?;
            mesh::clear_hold(c)?;
            Ok(seq)
        })
        .await;
    match done {
        Ok(seq) => noted(Json(json!({ "message": "Hold cleared." })).into_response(), format!("mesh hold cleared at seq {seq}")),
        Err(e) => noted(jerr(StatusCode::BAD_REQUEST, format!("{e:#}")), format!("mesh hold clear refused: {e:#}")),
    }
}
