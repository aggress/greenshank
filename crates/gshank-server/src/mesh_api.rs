//! The `/v1/mesh/*` routes on the CLI socket (docs/mesh-table-approval.md §4), for
//! meshd. Who may call them is decided in api.rs's middleware; the rules are in mesh.rs.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path as UrlPath, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use gshank_core::time::now_ms;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::api::{AppState, err, internal, noted};
use crate::mesh::{self, Checked, MeshSettings, Refusal, Request};

#[allow(clippy::result_large_err)]
fn settings(s: &AppState) -> Result<Arc<MeshSettings>, Response> {
    s.mesh.clone().ok_or_else(|| err(StatusCode::NOT_FOUND, "this server has no [mesh]"))
}

fn refusal(r: Refusal) -> Response {
    (StatusCode::from_u16(r.status).unwrap_or(StatusCode::BAD_REQUEST), Json(r.body)).into_response()
}

fn shown(r: &Request) -> Value {
    let mut v = json!({ "id": r.id, "state": r.state, "short_code": r.short_code, "statement": STANDARD.encode(&r.statement) });
    if r.state == "approved"
        && let Some(a) = r.assertion.as_deref().and_then(|a| serde_json::from_str::<Value>(a).ok())
    {
        v["assertion"] = a;
    }
    v
}

#[allow(clippy::result_large_err)]
fn decode(what: &str, b64: &str) -> Result<Vec<u8>, Response> {
    STANDARD.decode(b64).map_err(|_| err(StatusCode::BAD_REQUEST, format!("{what} is not base64")))
}

/// After a raise: the seq file follows the database (§6). A failure is logged, and the next
/// start then holds, which fails closed.
fn note_raise(m: &MeshSettings, seq: u64) {
    if let Err(e) = mesh::write_seq_file(&m.seq_file, seq) {
        eprintln!("gshank-server: cannot write {}: {e:#}", m.seq_file.display());
    }
}

pub(crate) async fn latest(State(s): State<AppState>) -> Response {
    if let Err(r) = settings(&s) {
        return r;
    }
    match s.blocking(mesh::latest).await {
        Ok((0, _)) => Json(json!({ "seq": 0 })).into_response(),
        Ok((n, sha)) => Json(json!({ "seq": n, "statement_sha256": sha })).into_response(),
        Err(e) => internal(e),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ChainBody {
    chain: Vec<ChainItem>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ChainItem {
    statement: String,
    assertion: gshank_passkey::Assertion,
    table: String,
}

pub(crate) async fn chain(State(s): State<AppState>, body: axum::body::Bytes) -> Response {
    let m = match settings(&s) {
        Ok(m) => m,
        Err(r) => return r,
    };
    let bump_refused = |s: &AppState, msg: String| {
        let s = s.clone();
        async move {
            let _ = s.blocking(|c| Ok(c.execute("UPDATE mesh_state SET chain_refused_total = chain_refused_total + 1 WHERE id = 1", [])?)).await;
            err(StatusCode::BAD_REQUEST, msg)
        }
    };
    let b: ChainBody = match serde_json::from_slice(&body) {
        Ok(b) => b,
        Err(e) => return bump_refused(&s, format!("the body isn't a chain: {e}")).await,
    };
    if b.chain.is_empty() || b.chain.len() > mesh::BATCH {
        return bump_refused(&s, format!("a batch holds 1 to {} entries", mesh::BATCH)).await;
    }
    // Every entry passes the canonical, signature and table-hash checks before the store sees
    // any of it, so junk never counts as a fork (§4).
    let mut batch = Vec::with_capacity(b.chain.len());
    for e in &b.chain {
        let (st, tb) = match (decode("statement", &e.statement), decode("table", &e.table)) {
            (Ok(st), Ok(tb)) => (st, tb),
            (Err(r), _) | (_, Err(r)) => {
                let _ = s.blocking(|c| Ok(c.execute("UPDATE mesh_state SET chain_refused_total = chain_refused_total + 1 WHERE id = 1", [])?)).await;
                return r;
            }
        };
        let checked = match mesh::check_statement(&st, &tb) {
            Ok(k) => k,
            Err(why) => return bump_refused(&s, why).await,
        };
        if let Err(why) = mesh::check_approval(&m, &checked, &e.assertion) {
            return bump_refused(&s, format!("seq {}: {why}", checked.seq)).await;
        }
        let assertion = serde_json::to_string(&e.assertion).expect("an assertion serialises");
        batch.push(mesh::ChainEntry { checked, assertion });
    }
    let last_sha = batch.last().map(|e| e.checked.statement_sha256.clone()).unwrap_or_default();
    let m2 = m.clone();
    match s
        .blocking_mut(move |c| {
            let out = mesh::chain(c, now_ms(), &batch)?;
            if let Ok(n) = &out {
                note_raise(&m2, *n);
            }
            Ok(out)
        })
        .await
    {
        Ok(Ok(n)) => noted(Json(json!({ "seq": n })).into_response(), format!("last statement {last_sha}")),
        Ok(Err(r)) => refusal(r),
        Err(e) => internal(e),
    }
}

#[derive(Deserialize)]
pub(crate) struct After {
    after: u64,
}

pub(crate) async fn entries(State(s): State<AppState>, Query(q): Query<After>) -> Response {
    if let Err(r) = settings(&s) {
        return r;
    }
    match s.blocking(move |c| mesh::entries_after(c, q.after)).await {
        Ok(rows) => {
            let chain: Vec<Value> = rows
                .into_iter()
                .map(|(st, a, tb)| json!({ "statement": STANDARD.encode(st), "assertion": serde_json::from_str::<Value>(&a).unwrap_or(Value::Null), "table": STANDARD.encode(tb) }))
                .collect();
            Json(json!({ "chain": chain })).into_response()
        }
        Err(e) => internal(e),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NewRequest {
    statement: String,
    table: String,
}

pub(crate) async fn create(State(s): State<AppState>, Json(b): Json<NewRequest>) -> Response {
    let m = match settings(&s) {
        Ok(m) => m,
        Err(r) => return r,
    };
    let (st, tb) = match (decode("statement", &b.statement), decode("table", &b.table)) {
        (Ok(st), Ok(tb)) => (st, tb),
        (Err(r), _) | (_, Err(r)) => return r,
    };
    let (checked, table): (Checked, _) = match mesh::check_pair(&m, &st, &tb) {
        Ok(x) => x,
        Err(why) => return err(StatusCode::BAD_REQUEST, why),
    };
    let sha = checked.statement_sha256.clone();
    let floor = m.keys.floor();
    match s.blocking_mut(move |c| mesh::create(c, now_ms(), floor, &checked, |c| mesh::check_next(c, &m, &table))).await {
        Ok(Ok((code, r))) => {
            let code = StatusCode::from_u16(code).unwrap_or(StatusCode::OK);
            let body = if code == StatusCode::CREATED { json!({ "id": r.id, "short_code": r.short_code, "state": r.state }) } else { shown(&r) };
            noted((code, Json(body)).into_response(), format!("request {} statement {sha}", r.id))
        }
        Ok(Err(r)) => noted(refusal(r), format!("statement {sha}")),
        Err(e) => internal(e),
    }
}

#[derive(Deserialize)]
pub(crate) struct Wait {
    wait: Option<u64>,
}

pub(crate) async fn one(State(s): State<AppState>, UrlPath(id): UrlPath<i64>, Query(q): Query<Wait>) -> Response {
    if let Err(r) = settings(&s) {
        return r;
    }
    let until = std::time::Instant::now() + std::time::Duration::from_secs(q.wait.unwrap_or(0).min(60));
    loop {
        match s.blocking(move |c| mesh::request(c, id, now_ms())).await {
            Ok(None) => return err(StatusCode::NOT_FOUND, format!("no mesh request {id}")),
            Ok(Some(r)) if r.state != "waiting_approval" || std::time::Instant::now() >= until => {
                let note = format!("request {id} statement {}", r.statement_sha256);
                return noted(Json(shown(&r)).into_response(), note);
            }
            Ok(Some(_)) => tokio::time::sleep(std::time::Duration::from_millis(500)).await,
            Err(e) => return internal(e),
        }
    }
}

pub(crate) async fn cancel(State(s): State<AppState>, UrlPath(id): UrlPath<i64>) -> Response {
    if let Err(r) = settings(&s) {
        return r;
    }
    match s.blocking_mut(move |c| mesh::cancel(c, id, now_ms())).await {
        Ok(Ok(r)) => noted(Json(shown(&r)).into_response(), format!("request {id} statement {}", r.statement_sha256)),
        Ok(Err(r)) => noted(refusal(r), format!("request {id}")),
        Err(e) => internal(e),
    }
}
