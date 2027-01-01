//! The CLI socket's HTTP API. Every request is tied to a Linux user by the kernel, mapped
//! to a role by server.toml, and written to the audit log with what was asked and what
//! came of it. A request runs to the end and is audited even if the caller hangs up.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use axum::body::Body;
use axum::extract::Path as UrlPath;
use axum::extract::{ConnectInfo, Query, Request, State};
use axum::http::{Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json, Router};
use gshank_core::time::now_ms;
use rusqlite::Connection;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::build::Runner;
use crate::config::{Config, Role, User, WebConfig};
use crate::db;
use crate::deploy::{self, Transport};
use crate::peer::Peer;
use crate::worker::{Polled, Queued, Workers, poll_deployment};

/// Request bodies are small JSON; anything bigger is refused (and audited).
const MAX_BODY: usize = 64 * 1024;

#[derive(Clone)]
pub struct AppState {
    pub(crate) db: Arc<Mutex<Connection>>,
    pub(crate) users: Arc<HashMap<u32, String>>,
    pub(crate) roles: Arc<BTreeMap<String, User>>,
    /// `[root_steps]`: account → project → hosts it may ask for root steps on.
    pub(crate) root_grants: Arc<BTreeMap<String, BTreeMap<String, Vec<String>>>>,
    /// `[build_reads]`: the one account that may save these projects' release builds.
    pub(crate) build_reads: Arc<Option<crate::config::BuildReads>>,
    pub(crate) artifacts: Arc<std::path::PathBuf>,
    pub(crate) workers: Workers,
    pub(crate) transport: Arc<dyn Transport>,
    /// Where releases are built (and their changes read); none without `[build]` or `[build_host]`.
    pub(crate) host: Option<Arc<dyn crate::buildhost::BuildHost>>,
    /// The web UI's config, or None when the server has no approval page.
    pub(crate) web: Option<WebConfig>,
    /// The one-time code that lets the *first* passkey be registered on the web page, made
    /// with `gshank passkey-code` (so only someone who can use the CLI on the build host can do it).
    pub(crate) first_key_code: Arc<Mutex<Option<(String, std::time::Instant)>>>,
    /// The identity mesh's settings, or None without `[mesh]`.
    pub(crate) mesh: Option<Arc<crate::mesh::MeshSettings>>,
    /// Artifact downloads running now.
    pub(crate) downloads: crate::download::Slots,
}

/// How long a first-passkey code lasts.
pub(crate) const FIRST_KEY_CODE_TTL: std::time::Duration = std::time::Duration::from_secs(600);

impl AppState {
    /// Run blocking work (database, hashing) off the async threads.
    pub(crate) async fn blocking<T: Send + 'static>(&self, f: impl FnOnce(&Connection) -> Result<T> + Send + 'static) -> Result<T> {
        let db = self.db.clone();
        tokio::task::spawn_blocking(move || f(&db.lock().unwrap_or_else(|e| e.into_inner()))).await?
    }

    /// The same, for work that needs its own transaction.
    pub(crate) async fn blocking_mut<T: Send + 'static>(&self, f: impl FnOnce(&mut Connection) -> Result<T> + Send + 'static) -> Result<T> {
        let db = self.db.clone();
        tokio::task::spawn_blocking(move || f(&mut db.lock().unwrap_or_else(|e| e.into_inner()))).await?
    }
}

/// The identified caller, available to every handler.
#[derive(Clone, Debug)]
pub struct Caller {
    pub name: String,
    pub role: Role,
    /// `Some` for a user limited to these projects' builds and deploys.
    pub projects: Option<BTreeSet<String>>,
    /// Its `[root_steps]` grant: project → hosts (only an account limited to projects has one).
    pub root_steps: BTreeMap<String, Vec<String>>,
    /// The projects whose release builds it may save by `[build_reads]`: empty for all
    /// but that section's one reader.
    pub build_reads: BTreeSet<String>,
}

impl Caller {
    /// Why this caller may not ask for `project`'s root step on `host`, if it may not. An
    /// account limited to projects needs a grant for exactly that pair; others ask for any
    /// (the host's own `[root] projects` decides what root takes).
    fn root_step_refusal(&self, project: &str, host: &str) -> Option<String> {
        self.projects.as_ref()?;
        if self.root_steps.get(project).is_some_and(|hs| hs.iter().any(|h| h == host)) {
            return None;
        }
        Some(format!("{} may not ask for {project}'s root steps on {host} ([root_steps] in server.toml)", self.name))
    }

    /// Whether this caller may see and act on `project`'s builds, envs and deploys.
    pub(crate) fn may(&self, project: &str) -> bool {
        self.projects.as_ref().is_none_or(|p| p.contains(project))
    }

    /// Whether this caller may download `project`'s artifacts: the owner, or an account
    /// limited to projects that names it. Unlike `may`, an unscoped agent may not: it reads every
    /// build's record, but gets no artifact it couldn't read before.
    fn may_fetch(&self, project: &str) -> bool {
        self.role == Role::Owner || self.projects.as_ref().is_some_and(|p| p.contains(project))
    }
}

/// What a user limited to projects may call at all: its projects' builds and deploys,
/// and reading back projects, envs, builds and deploys. Each of those handlers checks the
/// project (and lists show only the caller's); every other call is refused here, so a new
/// route is closed to such a user until it is added on purpose.
pub(crate) fn scoped_route_ok(method: &Method, path: &str) -> bool {
    let seg: Vec<&str> = path.strip_prefix('/').unwrap_or("").split('/').collect();
    let (get, post) = (method == Method::GET, method == Method::POST);
    match seg.as_slice() {
        ["v1", "whoami" | "health" | "projects" | "envs"] => get,
        ["v1", "envs", _, "status"] => get,
        ["v1", "builds" | "deployments"] => get || post,
        ["v1", "builds" | "deployments", _] => get,
        ["v1", "builds", _, "artifact"] => get,
        ["v1", "builds", _, "cancel"] => post,
        ["v1", "deployments", _, "poll" | "cancel" | "withdraw"] => post,
        // Its pre-push hook's records, only for its projects' repos (the handlers check).
        ["v1", "push-checks"] => get || post,
        // Root steps: asked for only on a [root_steps] grant, seen only for its projects (the
        // handlers check).
        ["v1", "root-steps"] => get || post,
        ["v1", "root-steps", _] => get,
        ["v1", "root-steps", _, "withdraw"] => post,
        #[cfg(gshank_reader)]
        _ if crate::reader::scoped_route_ok(method, path) => true,
        _ => false,
    }
}

/// What the `mesh` role (meshd) may call: only the mesh routes, closed by default
/// (mesh-table-approval.md §1).
fn mesh_route_ok(method: &Method, path: &str) -> bool {
    let seg: Vec<&str> = path.strip_prefix('/').unwrap_or("").split('/').collect();
    let (get, post) = (method == Method::GET, method == Method::POST);
    match seg.as_slice() {
        ["v1", "mesh", "latest" | "entries"] => get,
        ["v1", "mesh", "chain"] => post,
        ["v1", "mesh", "requests"] => post,
        ["v1", "mesh", "requests", _] => get,
        ["v1", "mesh", "requests", _, "cancel"] => post,
        _ => false,
    }
}

/// Who may call a `/v1/mesh/*` route at all: `mesh` for all of them, an owner only to read,
/// never an agent.
fn mesh_caller_ok(role: Role, method: &Method) -> bool {
    match role {
        Role::Mesh => true,
        Role::Owner => method == Method::GET,
        Role::Agent => false,
    }
}

/// The largest body a caller may send: 64 KiB, but more for `mesh` on the two routes that
/// carry tables (§1).
fn body_limit(role: Option<Role>, method: &Method, path: &str) -> usize {
    match (role, method == Method::POST, path) {
        (Some(Role::Mesh), true, "/v1/mesh/chain") => 4 * 1024 * 1024,
        (Some(Role::Mesh), true, "/v1/mesh/requests") => 128 * 1024,
        _ => MAX_BODY,
    }
}

/// A handler's note for the audit row, such as the id of what it created.
#[derive(Clone, Debug)]
struct AuditNote(String);

pub fn router(state: AppState) -> Router {
    let r = Router::new()
        .route("/v1/whoami", get(whoami))
        .route("/v1/health", get(health))
        .route("/v1/projects", get(list_projects).post(add_project))
        .route("/v1/audit", get(audit_log))
        .route("/v1/envs", get(list_envs).post(add_env))
        .route("/v1/envs/{name}/needs", axum::routing::post(set_env_needs))
        .route("/v1/envs/{name}/status", axum::routing::get(env_status))
        .route("/v1/builds", get(list_builds).post(request_build))
        .route("/v1/builds/{id}", get(one_build))
        .route("/v1/builds/{id}/artifact", get(build_artifact))
        .route("/v1/builds/{id}/cancel", axum::routing::post(cancel_build))
        .route("/v1/deployments", get(list_deployments).post(request_deployment))
        .route("/v1/deployments/{id}", get(one_deployment))
        .route("/v1/deployments/{id}/poll", axum::routing::post(poll_deployment_api))
        .route("/v1/deployments/{id}/cancel", axum::routing::post(cancel_deployment_api))
        .route("/v1/deployments/{id}/withdraw", axum::routing::post(withdraw_deployment_api))
        .route("/v1/root-steps", get(list_root_steps).post(request_root_step))
        .route("/v1/root-steps/{id}", get(one_root_step))
        .route("/v1/root-steps/{id}/lift-hold", axum::routing::post(lift_root_step_hold))
        .route("/v1/root-steps/{id}/done", axum::routing::post(close_root_step))
        .route("/v1/root-steps/{id}/withdraw", axum::routing::post(withdraw_root_step))
        .route("/v1/passkey-code", axum::routing::post(passkey_code))
        .route("/v1/push-checks", get(list_push_checks).post(add_push_check))
        .route("/v1/projects/{name}/release-tags", axum::routing::post(set_release_tags))
        .route("/v1/projects/{name}/tests", axum::routing::post(set_tests))
        .route("/v1/projects/{name}/repo", axum::routing::post(set_project_repo))
        .route("/v1/poll", axum::routing::post(poll_now))
        .route("/v1/mesh/latest", get(crate::mesh_api::latest))
        .route("/v1/mesh/chain", axum::routing::post(crate::mesh_api::chain).layer(axum::extract::DefaultBodyLimit::max(4 * 1024 * 1024)))
        .route("/v1/mesh/entries", get(crate::mesh_api::entries))
        .route("/v1/mesh/requests", axum::routing::post(crate::mesh_api::create))
        .route("/v1/mesh/requests/{id}", get(crate::mesh_api::one))
        .route("/v1/mesh/requests/{id}/cancel", axum::routing::post(crate::mesh_api::cancel));
    #[cfg(gshank_reader)]
    let r = crate::reader::routes(r);
    r.layer(middleware::from_fn_with_state(state.clone(), identify_and_audit)).with_state(state)
}

/// The fields of a request body worth keeping in the audit log.
fn body_summary(bytes: &[u8]) -> String {
    let Ok(serde_json::Value::Object(m)) = serde_json::from_slice::<serde_json::Value>(bytes) else {
        return if bytes.is_empty() { String::new() } else { "(body is not a JSON object)".into() };
    };
    let keep = ["name", "project", "env", "host", "app", "gated", "build", "commit", "release", "hotfix", "repo", "same_build_on", "at_least", "script", "args"];
    m.iter()
        .filter(|(k, _)| keep.contains(&k.as_str()))
        .map(|(k, v)| {
            // Kept for good, refused request or not: never a token. A repo is kept only in a
            // spelling the server understands, and every other kept string only when it is a
            // plain name (every legitimate name, env, host, commit and release is one).
            let plain = |s: &str| s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b));
            let v = match (k.as_str(), v.as_str()) {
                ("repo", Some(url)) if gshank_core::remote::is_plain_remote(url) => serde_json::Value::from(url).to_string(),
                ("repo", Some(_)) => "(refused spelling)".to_string(),
                ("repo", None) => "(not a string)".to_string(),
                // A root step's script and arguments are kept in full when they are what a
                // statement could hold (docs/root-step.md).
                ("script", Some(p)) if gshank_statement::script_path_ok(p) => serde_json::Value::from(p).to_string(),
                ("args", None) if v.as_array().is_some_and(|a| a.iter().all(|x| x.as_str().is_some_and(gshank_statement::root_arg_ok))) => v.to_string(),
                (_, Some(s)) if plain(s) => serde_json::Value::from(s).to_string(),
                (_, Some(_)) => "(not a plain name)".to_string(),
                ("at_least", None) if v.is_object() => serde_json::json!({
                    "env": v.get("env").and_then(|e| e.as_str()).filter(|s| plain(s)),
                    "build": v.get("build").and_then(|b| b.as_i64()),
                })
                .to_string(),
                (_, None) if v.is_array() || v.is_object() => "(not a plain value)".to_string(),
                _ => v.to_string(),
            };
            let v: String = v.chars().filter(|c| !c.is_control()).take(100).collect();
            format!("{k}={v}")
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Who is calling (from the kernel), are they allowed at all, and one audit row for every
/// request, refusals included. The request runs in its own task, so a caller that hangs
/// up can't cut it off between doing something and recording it.
async fn identify_and_audit(State(s): State<AppState>, ConnectInfo(peer): ConnectInfo<Peer>, req: Request, next: Next) -> Response {
    let task = tokio::spawn(async move {
        let actor = s.users.get(&peer.uid).cloned().unwrap_or_else(|| format!("uid:{}", peer.uid));
        let action = format!("{} {}", req.method(), req.uri().path());
        // Only the query keys routes read, so a stray `?remote=https://u:token@…` isn't kept.
        let query: String = req
            .uri()
            .query()
            .unwrap_or("")
            .split('&')
            .filter(|kv| kv.split_once('=').is_some_and(|(k, v)| matches!(k, "commit" | "limit") && v.bytes().all(|b| b.is_ascii_alphanumeric())))
            .collect::<Vec<_>>()
            .join("&")
            .chars()
            .filter(|c| !c.is_control())
            .take(300)
            .collect();
        let (parts, body) = req.into_parts();
        let limit = body_limit(s.roles.get(&actor).map(|u| u.role), &parts.method, parts.uri.path());
        let (resp, body_note) = match axum::body::to_bytes(body, limit).await {
            Err(_) => (err(StatusCode::PAYLOAD_TOO_LARGE, "request body too large"), "(body too large)".to_string()),
            Ok(bytes) => {
                let note = body_summary(&bytes);
                let mut req = Request::from_parts(parts, Body::from(bytes));
                let resp = match s.roles.get(&actor) {
                    Some(u) if u.role == Role::Mesh && !mesh_route_ok(req.method(), req.uri().path()) => {
                        err(StatusCode::FORBIDDEN, format!("{actor} may only call the mesh routes (server.toml)"))
                    }
                    Some(u) if req.uri().path().starts_with("/v1/mesh/") && !mesh_caller_ok(u.role, req.method()) => {
                        err(StatusCode::FORBIDDEN, format!("{actor} may not call the mesh routes"))
                    }
                    Some(u) if u.projects.is_some() && !scoped_route_ok(req.method(), req.uri().path()) => {
                        let ps = u.projects.iter().flatten().cloned().collect::<Vec<_>>().join(", ");
                        err(StatusCode::FORBIDDEN, format!("{actor} may only build and deploy {ps} (server.toml)"))
                    }
                    Some(u) => {
                        let root_steps = s.root_grants.get(&actor).cloned().unwrap_or_default();
                        let build_reads = s.build_reads.as_ref().as_ref().filter(|b| b.reader == actor).map(|b| b.projects.iter().cloned().collect()).unwrap_or_default();
                        req.extensions_mut().insert(Caller { name: actor.clone(), role: u.role, projects: u.projects.clone(), root_steps, build_reads });
                        next.run(req).await
                    }
                    None => err(StatusCode::FORBIDDEN, format!("{actor} is not a Greenshank user (see server.toml)")),
                };
                (resp, note)
            }
        };
        let status = resp.status().as_u16();
        let made = resp.extensions().get::<AuditNote>().map(|n| n.0.clone());
        let detail = [query, body_note, made.unwrap_or_default()].into_iter().filter(|x| !x.is_empty()).collect::<Vec<_>>().join(" | ");
        let must = resp.extensions().get::<MustAudit>().is_some();
        let said = format!("{actor} {action} | {detail}");
        let logged = s.blocking(move |c| db::audit(c, now_ms(), &actor, "cli", &action, &detail, status)).await;
        if let Err(e) = logged {
            // The action has happened (or been refused); saying otherwise would invite a
            // retry. The failure goes to the journal instead, with what it was.
            let said: String = said.chars().filter(|c| !c.is_control()).take(600).collect();
            let sent = if must { format!("{status} response, refused as 503: nothing sent") } else { format!("{status} response") };
            eprintln!("gshank-server: AUDIT WRITE FAILED for a {sent} ({said}): {e:#}");
            // A granted read hasn't happened yet (its body is still to be sent): without its
            // audit row, it doesn't happen at all.
            if must {
                return err(StatusCode::SERVICE_UNAVAILABLE, "this read could not be audited; nothing was sent");
            }
        }
        resp
    });
    task.await.unwrap_or_else(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "Greenshank failed internally"))
}

pub(crate) fn err(code: StatusCode, msg: impl Into<String>) -> Response {
    (code, Json(json!({ "error": msg.into() }))).into_response()
}

pub(crate) fn internal(e: anyhow::Error) -> Response {
    err(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}"))
}

/// `Some(refusal)` unless the caller is the owner.
fn not_owner(c: &Caller) -> Option<Response> {
    (c.role != Role::Owner).then(|| err(StatusCode::FORBIDDEN, "only the owner can do that"))
}

pub(crate) fn noted(mut r: Response, note: String) -> Response {
    r.extensions_mut().insert(AuditNote(note));
    r
}

pub(crate) fn is_name(s: &str, dots: bool) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes().next().is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_' || (dots && b == b'.'))
}

async fn whoami(Extension(c): Extension<Caller>) -> Response {
    Json(json!({ "user": c.name, "role": c.role, "projects": c.projects, "root_steps": c.root_steps })).into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewPushCheck {
    remote: String,
    commit: String,
    #[serde(default)]
    refs: Vec<String>,
    verdict: String,
    kind: String,
    dirty: bool,
    run_id: String,
    steps_hash: String,
    gshank_build: String,
}

/// Record a check of a pushed commit. The actor comes from the
/// socket, never from the body; `remote` is not kept in the audit summary.
async fn add_push_check(State(s): State<AppState>, Extension(c): Extension<Caller>, Json(p): Json<NewPushCheck>) -> Response {
    if p.remote.is_empty() || p.remote.len() > 300 || p.remote.chars().any(char::is_control) || p.remote.starts_with('-') {
        return err(StatusCode::BAD_REQUEST, "remote must be 1-300 printable characters, not starting with -");
    }
    if !gshank_core::remote::is_plain_remote(&p.remote) {
        return err(StatusCode::BAD_REQUEST, "remote must be a plain git URL or path with no credentials (strip user:password@ and any query)");
    }
    if !is_commit(&p.commit) {
        return err(StatusCode::BAD_REQUEST, "commit must be 40 lowercase hex characters");
    }
    if !gshank_core::time::is_valid_run_id(&p.run_id) {
        return err(StatusCode::BAD_REQUEST, "run_id must be a gshank check id");
    }
    if !db::PUSH_CHECK_VERDICTS.contains(&p.verdict.as_str()) {
        return err(StatusCode::BAD_REQUEST, "verdict is passed, failed or lost");
    }
    if !db::PUSH_CHECK_KINDS.contains(&p.kind.as_str()) {
        return err(StatusCode::BAD_REQUEST, "kind is push, advisory, cached or record");
    }
    if p.refs.len() > 32 || p.refs.iter().any(|r| r.is_empty() || r.len() > 300 || r.chars().any(char::is_control)) {
        return err(StatusCode::BAD_REQUEST, "refs: at most 32, each 1-300 printable characters");
    }
    if p.steps_hash.is_empty()
        || p.steps_hash.len() > 128
        || p.gshank_build.is_empty()
        || p.gshank_build.len() > 128
        || p.steps_hash.chars().any(char::is_control)
        || p.gshank_build.chars().any(char::is_control)
    {
        return err(StatusCode::BAD_REQUEST, "steps_hash and gshank_build are 1-128 printable characters");
    }
    match repo_keys(&s, &c).await {
        Ok(Some(keys)) if !keys.contains(&gshank_core::remote::display_key(&p.remote)) => {
            return err(StatusCode::FORBIDDEN, format!("{} may record checks only of its projects' repos (server.toml)", c.name));
        }
        Ok(_) => {}
        Err(e) => return internal(e),
    }
    let by = c.name.clone();
    let p = db::NewPushCheck {
        actor: by,
        remote: p.remote,
        commit: p.commit,
        refs: p.refs,
        verdict: p.verdict,
        kind: p.kind,
        dirty: p.dirty,
        run_id: p.run_id,
        steps_hash: p.steps_hash,
        gshank_build: p.gshank_build,
    };
    match s.blocking(move |db| db::add_push_check(db, now_ms(), &p)).await {
        Ok(id) => (StatusCode::CREATED, Json(json!({ "id": id }))).into_response(),
        Err(e) => internal(e),
    }
}

/// A full commit sha as git prints it, so one commit is never stored under two spellings.
fn is_commit(c: &str) -> bool {
    c.len() == 40 && c.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[derive(Deserialize)]
struct PushCheckQuery {
    commit: Option<String>,
}

/// The repos (as `display_key`s) of a caller limited to projects; `None` for everyone else.
async fn repo_keys(s: &AppState, c: &Caller) -> Result<Option<BTreeSet<String>>> {
    let Some(ps) = c.projects.clone() else { return Ok(None) };
    let all = s.blocking(db::projects).await?;
    Ok(Some(all.into_iter().filter(|p| ps.contains(&p.name)).map(|p| gshank_core::remote::display_key(&p.repo)).collect()))
}

/// The rows recorded for a commit, oldest first (the pre-push hook reads them). A caller
/// limited to projects sees only the rows for its projects' repos.
async fn list_push_checks(State(s): State<AppState>, Extension(c): Extension<Caller>, Query(q): Query<PushCheckQuery>) -> Response {
    let Some(commit) = q.commit.filter(|c| is_commit(c)) else {
        return err(StatusCode::BAD_REQUEST, "commit (40 lowercase hex characters) is required");
    };
    let keys = match repo_keys(&s, &c).await {
        Ok(k) => k,
        Err(e) => return internal(e),
    };
    match s.blocking(move |db| db::push_checks_for(db, &commit)).await {
        Ok(mut v) => {
            if let Some(keys) = keys {
                v.retain(|r| keys.contains(&gshank_core::remote::display_key(&r.remote)));
            }
            Json(v).into_response()
        }
        Err(e) => internal(e),
    }
}

async fn health(State(s): State<AppState>) -> Response {
    match s.blocking(db::schema_version).await {
        Ok(v) => Json(json!({ "ok": true, "schema": v })).into_response(),
        Err(e) => internal(e),
    }
}

async fn list_projects(State(s): State<AppState>, Extension(c): Extension<Caller>) -> Response {
    match s.blocking(db::projects).await {
        Ok(mut p) => {
            p.retain(|p| c.may(&p.name));
            Json(p).into_response()
        }
        Err(e) => internal(e),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewProject {
    name: String,
    repo: String,
}

async fn add_project(State(s): State<AppState>, Extension(c): Extension<Caller>, Json(p): Json<NewProject>) -> Response {
    if let Some(r) = not_owner(&c) {
        return r;
    }
    if !is_name(&p.name, false) || p.name == "known_hosts" {
        return err(StatusCode::BAD_REQUEST, "project names are 1-64 lowercase letters, digits, - or _ (and not known_hosts)");
    }
    if let Some(r) = bad_repo(&p.repo) {
        return r;
    }
    let by = c.name.clone();
    match s.blocking(move |db| db::add_project(db, &p.name, &p.repo, now_ms(), &by)).await {
        Ok(true) => (StatusCode::CREATED, Json(json!({ "added": true }))).into_response(),
        Ok(false) => err(StatusCode::CONFLICT, "that project already exists"),
        Err(e) => internal(e),
    }
}

/// A repo URL as add_project and set_project_repo take it, or the refusal.
fn bad_repo(repo: &str) -> Option<Response> {
    if repo.is_empty() || repo.len() > 300 || repo.chars().any(char::is_control) || repo.starts_with('-') {
        return Some(err(StatusCode::BAD_REQUEST, "repo must be 1-300 printable characters, not starting with -"));
    }
    // The repo goes into the permanent audit log: never with a token in it.
    if !gshank_core::remote::is_plain_remote(repo) {
        return Some(err(StatusCode::BAD_REQUEST, "repo must be a plain git URL or path with no credentials; use a deploy key"));
    }
    None
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RepoBody {
    repo: String,
}

/// Point a project at another git URL (owner only, a repo renamed to `-ops` with its
/// public code moved out). Builds from now on fetch from it, with the same deploy key
/// (repo_keys/<project>); the mirror keeps its objects and takes the new repo's branches and
/// tags at the next fetch. The audit log keeps the old and the new URL.
async fn set_project_repo(State(s): State<AppState>, Extension(c): Extension<Caller>, UrlPath(name): UrlPath<String>, Json(b): Json<RepoBody>) -> Response {
    if let Some(r) = not_owner(&c) {
        return r;
    }
    if let Some(r) = bad_repo(&b.repo) {
        return r;
    }
    let (n, repo) = (name.clone(), b.repo.clone());
    match s.blocking(move |c| db::set_project_repo(c, &n, &repo)).await {
        Ok(Some(old)) => {
            let mut r = Json(json!({ "project": name, "repo": b.repo, "was": old })).into_response();
            r.extensions_mut().insert(AuditNote(format!("repo {old} -> {}", b.repo)));
            r
        }
        Ok(None) => err(StatusCode::NOT_FOUND, format!("no project {name:?}")),
        Err(e) => internal(e),
    }
}

#[derive(Deserialize)]
struct ListQuery {
    limit: Option<u32>,
    /// Root steps only: one host's.
    host: Option<String>,
    /// Root steps only: those still open (waiting for the approver, being sent, or waiting on the host).
    open: Option<bool>,
}

async fn audit_log(State(s): State<AppState>, Extension(c): Extension<Caller>, Query(q): Query<ListQuery>) -> Response {
    if let Some(r) = not_owner(&c) {
        return r;
    }
    let limit = q.limit.unwrap_or(50).min(1000);
    match s.blocking(move |db| db::recent_audit(db, limit)).await {
        Ok(a) => Json(a).into_response(),
        Err(e) => internal(e),
    }
}

async fn list_envs(State(s): State<AppState>, Extension(c): Extension<Caller>) -> Response {
    match s.blocking(db::envs).await {
        Ok(mut e) => {
            e.retain(|e| c.may(&e.project));
            Json(e).into_response()
        }
        Err(e) => internal(e),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewEnv {
    name: String,
    host: String,
    project: String,
    app: String,
    gated: bool,
}

/// Registering an env only tells the server where to send; what a target accepts is
/// decided by that target's own root-owned settings.
async fn add_env(State(s): State<AppState>, Extension(c): Extension<Caller>, Json(e): Json<NewEnv>) -> Response {
    if let Some(r) = not_owner(&c) {
        return r;
    }
    if !is_name(&e.name, false) || !is_name(&e.host, true) || !is_name(&e.app, false) {
        return err(StatusCode::BAD_REQUEST, "env, host and app must be lowercase names");
    }
    let env = db::Env { name: e.name, host: e.host, project: e.project, app: e.app, gated: e.gated, needs_same_build: None, needs_at_least_env: None, needs_at_least_build: None };
    match s
        .blocking(move |c| {
            if db::project(c, &env.project)?.is_none() {
                anyhow::bail!("there is no project {:?} yet; add it first with: gshank project add {} --repo <git URL>", env.project, env.project);
            }
            db::add_env(c, &env)
        })
        .await
    {
        Ok(true) => (StatusCode::CREATED, Json(json!({ "added": true }))).into_response(),
        Ok(false) => err(StatusCode::CONFLICT, "that env already exists"),
        Err(e) => err(StatusCode::BAD_REQUEST, format!("{e:#}")),
    }
}

/// The "at least build" gate's setting: which env must be running at least which build.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct AtLeastRef {
    env: String,
    build: i64,
}

/// A rule field that is present in the body (even as `null`) means the caller set or lifted
/// that rule; absent means leave it as it is. The inner `Option` says lift (`None`) or set.
fn present_or_absent<'de, D, T>(d: D) -> std::result::Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    let v = serde_json::Value::deserialize(d)?;
    match v {
        serde_json::Value::Null => Ok(Some(None)),
        value => Ok(Some(Some(T::deserialize(value).map_err(serde::de::Error::custom)?))),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnvNeeds {
    /// The env the same build must be deployed healthy on first, or `null` to lift the rule;
    /// absent leaves the rule as it is.
    #[serde(default, deserialize_with = "present_or_absent")]
    same_build_on: Option<Option<String>>,
    /// The env that must be running at least the named build, or `null` to lift the rule;
    /// absent leaves the rule as it is.
    #[serde(default, deserialize_with = "present_or_absent")]
    at_least: Option<Option<AtLeastRef>>,
}

/// Set or lift an env's needs gates (owner only, never from the repo): the "same build
/// first" rule and the "at least build" rule. Each is changed only when its field is in the
/// body, so one call can touch one rule without disturbing the other.
async fn set_env_needs(State(s): State<AppState>, Extension(c): Extension<Caller>, UrlPath(name): UrlPath<String>, Json(n): Json<EnvNeeds>) -> Response {
    if let Some(r) = not_owner(&c) {
        return r;
    }
    if n.same_build_on.is_none() && n.at_least.is_none() {
        return err(StatusCode::BAD_REQUEST, "give same_build_on and/or at_least, a value or null to lift the rule");
    }
    if let Some(Some(o)) = &n.same_build_on
        && !is_name(o, false)
    {
        return err(StatusCode::BAD_REQUEST, "env names are 1-64 lowercase letters, digits, - or _");
    }
    if let Some(Some(a)) = &n.at_least
        && (!is_name(&a.env, false) || a.build <= 0)
    {
        return err(StatusCode::BAD_REQUEST, "at_least is {\"env\": \"a name\", \"build\": a positive build id}");
    }
    let (same, at_least) = (n.same_build_on.clone(), n.at_least.clone());
    let resp_env = name.clone();
    type Needs = (Option<String>, Option<(String, i64)>);
    match s
        .blocking(move |c| -> Result<Result<Needs, (StatusCode, String)>> {
            let env = match db::env(c, &name)? {
                Some(e) => e,
                None => return Ok(Err((StatusCode::NOT_FOUND, format!("no env {name:?}")))),
            };
            // Validate both rules before writing either, so a bad second rule can't leave
            // the first half-applied.
            if let Some(Some(other)) = &same {
                if other == &name {
                    return Ok(Err((StatusCode::BAD_REQUEST, format!("{name} can't need its own build first"))));
                }
                let other = match db::env(c, other)? {
                    Some(e) => e,
                    None => return Ok(Err((StatusCode::NOT_FOUND, format!("no env {other:?} to set the rule from")))),
                };
                if other.project != env.project {
                    return Ok(Err((
                        StatusCode::BAD_REQUEST,
                        format!("{} runs {}, but {} runs {}; the build must be of the same project", other.name, other.project, name, env.project),
                    )));
                }
                // Follow `other`'s "needs same build" chain, any length: if it reaches back
                // at `name` (a -> b -> c -> a), the rule would make a loop and is refused.
                let envs = db::envs(c)?;
                if db::needs_loop(&envs, &name, &other.name) {
                    return Ok(Err((StatusCode::BAD_REQUEST, format!("that would make a loop: the rules already point from {} back at {name}", other.name))));
                }
            }
            if let Some(Some(a)) = &at_least {
                if a.env == name {
                    return Ok(Err((StatusCode::BAD_REQUEST, format!("{name} can't gate itself on its own build"))));
                }
                let other = match db::env(c, &a.env)? {
                    Some(e) => e,
                    None => return Ok(Err((StatusCode::NOT_FOUND, format!("no env {:?} to set the rule from", a.env)))),
                };
                let b = match db::builds(c, Some(a.build), 1)?.into_iter().next() {
                    Some(b) => b,
                    None => return Ok(Err((StatusCode::BAD_REQUEST, format!("no build {}", a.build)))),
                };
                if b.project != other.project || b.ok != Some(true) {
                    return Ok(Err((StatusCode::BAD_REQUEST, format!("build {} is not a successful build of {}'s project {}", a.build, other.name, other.project))));
                }
            }
            if let Some(on) = &same {
                match on {
                    None => {
                        db::set_env_needs_same_build(c, &name, None)?;
                    }
                    Some(other) => {
                        db::set_env_needs_same_build(c, &name, Some(other))?;
                    }
                }
            }
            if let Some(a) = &at_least {
                match a {
                    None => {
                        db::set_env_needs_at_least(c, &name, None)?;
                    }
                    Some(a) => {
                        db::set_env_needs_at_least(c, &name, Some((a.env.as_str(), a.build)))?;
                    }
                }
            }
            // Echo what the server now holds for both rules.
            let e = db::env(c, &name)?.ok_or_else(|| anyhow::anyhow!("no env {name:?}"))?;
            Ok(Ok((e.needs_same_build, e.needs_at_least_env.map(|env_name| (env_name, e.needs_at_least_build.unwrap_or(0))))))
        })
        .await
    {
        Ok(Ok((same_on, at_least_on))) => {
            let at_least = at_least_on.map(|(env_name, build)| json!({ "env": env_name, "build": build }));
            Json(json!({ "env": resp_env, "needs_same_build": same_on, "needs_at_least": at_least })).into_response()
        }
        Ok(Err((code, msg))) => err(code, msg),
        Err(e) => internal(e),
    }
}

/// The machine's own view of one env: what is live, locks and freezes, whether it is
/// idle, and the deploy it is applying or last finished. It changes nothing, so any known
/// caller may ask. The machine's answer is untrusted: only this env's listed fields come
/// back, never its `message` or the other envs.
async fn env_status(State(s): State<AppState>, Extension(caller): Extension<Caller>, UrlPath(name): UrlPath<String>) -> Response {
    let n = name.clone();
    let env = match s.blocking(move |c| db::env(c, &n)).await {
        Ok(Some(e)) if caller.may(&e.project) => e,
        Ok(_) => return err(StatusCode::NOT_FOUND, format!("no env {name:?}")),
        Err(e) => return internal(e),
    };
    // The machine call must not run while holding the database lock, so it goes to its
    // own task with the transport, not through `blocking`.
    let t = s.transport.clone();
    let host = env.host.clone();
    let h = host.clone();
    let reply = tokio::task::spawn_blocking(move || t.call(&h, "status", &mut std::io::empty())).await;
    let reply = match reply {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => return err(StatusCode::BAD_GATEWAY, format!("{host} did not answer: {e:#}")),
        Err(e) => return internal(anyhow::anyhow!("the status call task failed: {e}")),
    };
    let detail = match reply.get("detail") {
        Some(d) if d.get("last_seq").is_some_and(|v| !v.is_null()) => d,
        _ => return err(StatusCode::BAD_GATEWAY, format!("{host} gave no status")),
    };
    let st = match detail.get("envs").and_then(|e| e.get(&name)) {
        Some(v) if !v.is_null() => v,
        _ => return err(StatusCode::BAD_GATEWAY, format!("{host} does not know env {name}")),
    };
    let pick = |k: &str| st.get(k).cloned().unwrap_or(serde_json::Value::Null);
    let status = json!({
        "current_hash": pick("current_hash"),
        "live": pick("live"),
        "locked": pick("locked"),
        "frozen": pick("frozen"),
        "idle": pick("idle"),
        "applying": pick("applying"),
        "outcome": pick("outcome"),
        "last_attempt": pick("last_attempt"),
    });
    Json(json!({ "host": host, "env": name, "last_seq": detail["last_seq"], "status": status })).into_response()
}

/// The refusals a root step request meets in this server's own records: no such project, no env
/// on the host, or a deployment it must wait for. `Err` (anyhow) for the first two, as
/// before (400); `Ok(Err(why))` for the rest (409). Checked before the host is asked anything,
/// and again in the transaction that records the step.
fn root_step_db_refusal(c: &Connection, project: &str, host: &str, after: Option<i64>) -> Result<std::result::Result<(), String>> {
    if db::project(c, project)?.is_none() {
        anyhow::bail!("no project {project:?}");
    }
    if !db::envs(c)?.iter().any(|e| e.host == host) {
        anyhow::bail!("no env is on host {host:?}, so Greenshank can't reach it");
    }
    // A step for a project on a host while one of its deployments there hasn't finished
    // must say it waits for it; otherwise it could run before the release it needs is live.
    if let Some(n) = after {
        match db::deployment_place(c, n)? {
            // Not saying whose it is: an account limited to projects doesn't see others' deployments.
            Some((p, h)) if p == project && h == host => {}
            _ => return Ok(Err(format!("no deployment {n} of {project} on {host}"))),
        }
        if let db::AfterDeployment::Ended(_, o) = db::after_deployment(c, Some(n))? {
            return Ok(Err(format!("deployment {n} ended {o}, so a step waiting for it could never be approved")));
        }
    }
    let open = db::unfinished_deployments(c, project, host)?;
    if let Some(&last) = open.last()
        && after.is_none_or(|n| n < last)
    {
        return Ok(Err(format!("deployment {last} of {project} to {host} hasn't finished; a root step there must wait for it: ask again with --after-deployment {last}")));
    }
    Ok(Ok(()))
}

/// Why `host` won't take a root step from `project`, by the `root_projects` its status lists.
/// No list (an older receiver, or a root that takes any project): none.
fn host_project_refusal(status: &Value, host: &str, project: &str) -> Option<String> {
    // A receiver that says it has no [root] section takes no root steps at all;
    // one that doesn't say (older) is asked as before.
    if status["detail"]["takes_root"] == Value::Bool(false) {
        return Some(format!("{host} takes no root steps (its envs.toml has no [root] section); ask that host's root to add one, or use a host that takes them"));
    }
    let list = status["detail"]["root_projects"].as_array()?;
    let names: Vec<&str> = list.iter().filter_map(Value::as_str).filter(|n| is_name(n, false)).collect();
    (!names.contains(&project)).then(|| {
        format!(
            "{host} takes root steps only from {} ([root] projects in its envs.toml), not {project}; ask that host's root to add it, or use a project it takes",
            names.join(", ")
        )
    })
}

pub(crate) fn release_name_ok(r: &str) -> bool {
    release_ok(r)
}

fn release_ok(r: &str) -> bool {
    (1..=64).contains(&r.len())
        && r.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
        && r.bytes().all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
        && !r.contains("..")
}

fn commit_ok(c: &str) -> bool {
    matches!(c.len(), 40 | 64) && c.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewBuild {
    project: String,
    commit: String,
    release: String,
}

/// Build a release of a project at an exact commit. Returns at once with the build's id.
async fn request_build(State(s): State<AppState>, Extension(c): Extension<Caller>, Json(b): Json<NewBuild>) -> Response {
    if !release_ok(&b.release) || !commit_ok(&b.commit) {
        return err(StatusCode::BAD_REQUEST, "release must be a plain name and commit a full lowercase git id");
    }
    if !c.may(&b.project) {
        return err(StatusCode::FORBIDDEN, format!("{} may not build {:?} (server.toml)", c.name, b.project));
    }
    let by = c.name.clone();
    let id = match s
        .blocking(move |c| {
            if db::project(c, &b.project)?.is_none() {
                anyhow::bail!("no project {:?}", b.project);
            }
            db::new_build(c, &b.project, &b.commit, &b.release, &by, now_ms())
        })
        .await
    {
        Ok(id) => id,
        Err(e) => return err(StatusCode::BAD_REQUEST, format!("{e:#}")),
    };
    if let Queued::Full = s.workers.build(id) {
        let _ = s.blocking(move |c| db::finish_build(c, id, false, None, None, "the build queue was full; ask again later", now_ms())).await;
        return noted(err(StatusCode::SERVICE_UNAVAILABLE, "the build queue is full; ask again later"), format!("build {id}"));
    }
    noted((StatusCode::ACCEPTED, Json(json!({ "id": id, "state": "queued" }))).into_response(), format!("build {id}"))
}

async fn list_builds(State(s): State<AppState>, Extension(caller): Extension<Caller>, Query(q): Query<ListQuery>) -> Response {
    let limit = q.limit.unwrap_or(20).min(LIST_MAX);
    match s.blocking(move |c| db::builds_of(c, caller.projects.as_ref(), limit)).await {
        Ok(b) => Json(b).into_response(),
        Err(e) => internal(e),
    }
}

async fn one_build(State(s): State<AppState>, Extension(caller): Extension<Caller>, UrlPath(id): UrlPath<i64>) -> Response {
    match s.blocking(move |c| db::builds(c, Some(id), 1)).await {
        Ok(mut b) if b.first().is_some_and(|b| caller.may(&b.project)) => Json(b.remove(0)).into_response(),
        Ok(_) => err(StatusCode::NOT_FOUND, format!("no build {id}")),
        Err(e) => internal(e),
    }
}

/// Take a queued build out of the queue before it starts. Whoever may see the build may
/// cancel it, as with a deployment; a build that is running or finished is left alone (409).
async fn cancel_build(State(s): State<AppState>, Extension(caller): Extension<Caller>, UrlPath(id): UrlPath<i64>) -> Response {
    let by = caller.name.clone();
    let r = s
        .blocking(move |c| {
            let Some(b) = db::builds(c, Some(id), 1)?.into_iter().next().filter(|b| caller.may(&b.project)) else {
                return Ok(None);
            };
            Ok(Some((db::cancel_build(c, id, &by, now_ms())?, b.state, b.requested_by == "tag-poller")))
        })
        .await;
    match r {
        Ok(Some((true, _, tag))) => noted(Json(json!({ "id": id, "state": "finished", "cancelled": true, "tag_build": tag })).into_response(), format!("build {id}: cancelled")),
        Ok(Some((false, state, _))) => {
            noted(err(StatusCode::CONFLICT, format!("build {id} is {state}, not queued, so it can't be cancelled")), format!("build {id}: nothing to cancel"))
        }
        Ok(None) => err(StatusCode::NOT_FOUND, format!("no build {id}")),
        Err(e) => internal(e),
    }
}

/// A finished build's artifact, streamed (`docs/artifact-fetch.md`). In this order: the
/// checks (404 for anything the caller may not fetch, as for a build it can't see), then a slot,
/// then the file is opened and hashed, so no one reads a gigabyte without a slot.
async fn build_artifact(State(s): State<AppState>, Extension(caller): Extension<Caller>, UrlPath(id): UrlPath<i64>) -> Response {
    let build = match s.blocking(move |c| db::builds(c, Some(id), 1)).await {
        Ok(mut b) if !b.is_empty() => b.remove(0),
        Ok(_) => return err(StatusCode::NOT_FOUND, format!("no build {id}")),
        Err(e) => return internal(e),
    };
    // Its own projects' builds, or another's by a `[build_reads]` grant, which is said in
    // the audit record. A caller that sees the build but holds no grant is told why; one that
    // can't see it gets the same answer as for an id that doesn't exist.
    let own = caller.may_fetch(&build.project);
    // Only a build the project itself released: by its tag, by an owner, or by an account limited
    // to that project. Never one the reader (or any other unscoped agent) asked for itself, which
    // would turn a read of releases into a read of any commit.
    let released = build.requested_by == "tag-poller"
        || s.roles.get(&build.requested_by).is_some_and(|u| u.role == Role::Owner || u.projects.as_ref().is_some_and(|ps| ps.contains(&build.project)));
    let listed = caller.build_reads.contains(&build.project);
    let granted = !own && released && listed;
    // A listed project's build that isn't a release is "no such build" to the reader, as a failed
    // or unfinished one is; the 403 (asking for leave) is only for a project not listed.
    if !own && !granted && !listed && caller.may(&build.project) {
        return err(
            StatusCode::FORBIDDEN,
            format!("{} may not save {}'s builds: that needs {}'s leave, as [build_reads] in server.toml", caller.name, build.project, build.project),
        );
    }
    let artifact = match build.artifact {
        Some(a) if (own || granted) && build.state == "finished" && build.ok == Some(true) => a,
        _ => return err(StatusCode::NOT_FOUND, format!("no build {id}")),
    };
    let slot = match s.downloads.take(&caller.name) {
        Ok(slot) => slot,
        Err(why) => return err(StatusCode::SERVICE_UNAVAILABLE, why),
    };
    let store = s.artifacts.clone();
    let a = artifact.clone();
    let opened = tokio::task::spawn_blocking(move || crate::deploy::open_artifact(&store, &a)).await;
    let (file, size) = match opened {
        Ok(Ok(f)) => f,
        Ok(Err(e)) => {
            eprintln!("gshank-server: build {id}'s artifact can't be sent: {e:#}");
            return err(StatusCode::NOT_FOUND, format!("build {id}'s artifact is not in the store"));
        }
        Err(e) => return internal(anyhow::anyhow!("{e}")),
    };
    let mut r = Response::new(Body::new(crate::download::FileBody::new(file, size, slot)));
    r.headers_mut().insert(axum::http::header::CONTENT_TYPE, axum::http::HeaderValue::from_static("application/octet-stream"));
    r.headers_mut().insert(axum::http::header::CONTENT_LENGTH, axum::http::HeaderValue::from(size));
    let by = if granted { format!(" (by [build_reads]: {}'s build {id}, {})", build.project, build.release) } else { String::new() };
    r.extensions_mut().insert(AuditNote(format!("artifact offered: {size} bytes, {artifact}{by}")));
    if granted {
        r.extensions_mut().insert(MustAudit);
    }
    r
}

/// A response that must not go out unless its audit row was written: a read by a
/// `[build_reads]` grant.
#[derive(Clone, Copy)]
struct MustAudit;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewDeployment {
    env: String,
    /// The finished build to ship. Its release, commit and artifact come with it, so they
    /// always describe each other.
    build: i64,
    #[serde(default)]
    hotfix: bool,
    /// What the release does, in one sentence: at most 120 characters, one line.
    #[serde(default)]
    why: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleaseTags {
    /// For example "v*". `null` stops watching.
    pattern: Option<String>,
}

/// Set which tags of a project are built by themselves (owner only). Tags already there when
/// it's set are not built; only new ones are.
async fn set_release_tags(State(s): State<AppState>, Extension(c): Extension<Caller>, UrlPath(name): UrlPath<String>, Json(t): Json<ReleaseTags>) -> Response {
    if let Some(r) = not_owner(&c) {
        return r;
    }
    if let Some(p) = &t.pattern
        && !crate::build::tag_pattern_ok(p)
    {
        return err(StatusCode::BAD_REQUEST, "a tag pattern is up to 64 letters, digits, . _ + - and *");
    }
    let (n, p) = (name.clone(), t.pattern.clone());
    match s.blocking(move |c| db::set_release_tags(c, &n, p.as_deref())).await {
        Ok(true) => {
            let _ = s.workers.poll_tags();
            Json(json!({ "project": name, "pattern": t.pattern })).into_response()
        }
        Ok(false) => err(StatusCode::NOT_FOUND, format!("no project {name:?}")),
        Err(e) => internal(e),
    }
}

/// The test settings an owner sets for a project: which fields are present are the ones
/// changed; absent fields are left as they are. Each is validated before anything is written.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TestSettingsBody {
    minutes: Option<u32>,
    jobs: Option<u32>,
    tz: Option<String>,
}

/// Set a project's release test settings (owner only): how long the tests may take,
/// how many jobs they run with, and the timezone. A release build runs them; the repo never
/// sets them.
async fn set_tests(State(s): State<AppState>, Extension(c): Extension<Caller>, UrlPath(name): UrlPath<String>, Json(t): Json<TestSettingsBody>) -> Response {
    if let Some(r) = not_owner(&c) {
        return r;
    }
    if t.minutes.is_none() && t.jobs.is_none() && t.tz.is_none() {
        return err(StatusCode::BAD_REQUEST, "give --minutes, --jobs or --tz");
    }
    if let Some(m) = t.minutes
        && !(1..=180).contains(&m)
    {
        return err(StatusCode::BAD_REQUEST, "test minutes must be 1-180");
    }
    if let Some(j) = t.jobs
        && !(1..=64).contains(&j)
    {
        return err(StatusCode::BAD_REQUEST, "test jobs must be 1-64");
    }
    if let Some(z) = &t.tz
        && !crate::build::tz_ok(z)
    {
        return err(StatusCode::BAD_REQUEST, "test tz must be a zone name like Europe/London (letters, digits, / _ + -)");
    }
    let (name, minutes, jobs, tz) = (name, t.minutes, t.jobs, t.tz);
    let for_db = name.clone();
    match s
        .blocking(move |c| -> Result<bool> {
            let p = match db::project(c, &for_db)? {
                Some(p) => p,
                None => return Ok(false),
            };
            let minutes = minutes.map(|m| m as i64).or(p.test_minutes);
            let jobs = jobs.map(|j| j as i64).or(p.test_jobs);
            let tz = tz.or_else(|| p.test_tz.clone());
            db::set_test_settings(c, &for_db, minutes, jobs, tz.as_deref())
        })
        .await
    {
        Ok(true) => Json(json!({ "project": name })).into_response(),
        Ok(false) => err(StatusCode::NOT_FOUND, format!("no project {name:?}")),
        Err(e) => internal(e),
    }
}

/// Look for new release tags now (owner only), instead of waiting for the next poll.
async fn poll_now(State(s): State<AppState>, Extension(c): Extension<Caller>) -> Response {
    if let Some(r) = not_owner(&c) {
        return r;
    }
    match s.workers.poll_tags() {
        Queued::Yes => (StatusCode::ACCEPTED, Json(json!({ "queued": true }))).into_response(),
        Queued::Full => err(StatusCode::SERVICE_UNAVAILABLE, "the build queue is full; try again later"),
    }
}

/// A one-time code for registering the first passkey on the web page (owner only).
async fn passkey_code(State(s): State<AppState>, Extension(c): Extension<Caller>) -> Response {
    if let Some(r) = not_owner(&c) {
        return r;
    }
    let mut b = [0u8; 5];
    if std::fs::File::open("/dev/urandom").and_then(|mut f| std::io::Read::read_exact(&mut f, &mut b)).is_err() {
        return err(StatusCode::INTERNAL_SERVER_ERROR, "no randomness");
    }
    // 8 characters from an alphabet without look-alikes.
    const A: &[u8] = b"23456789abcdefghjkmnpqrstuvwxyz";
    let n = b.iter().fold(0u64, |acc, x| acc << 8 | *x as u64);
    let code: String = (0..8).map(|i| A[((n >> (i * 5)) & 31) as usize % A.len()] as char).collect();
    *s.first_key_code.lock().unwrap_or_else(|e| e.into_inner()) = Some((code.clone(), std::time::Instant::now()));
    Json(json!({ "code": code, "valid_minutes": FIRST_KEY_CODE_TTL.as_secs() / 60 })).into_response()
}

/// Ask for a deploy. Returns at once with the deployment's id: ungated envs are sent by the
/// deploy worker; gated ones wait for the approver's passkey approval on the web page.
async fn request_deployment(State(s): State<AppState>, Extension(c): Extension<Caller>, Json(d): Json<NewDeployment>) -> Response {
    // A hotfix goes through a machine's own lock: only the approver may ask for one.
    if d.hotfix
        && let Some(r) = not_owner(&c)
    {
        return r;
    }
    // A gated env's machine in quiet hours would refuse whatever the approver approves now:
    // refuse here, before they are asked for their passkey.
    if let Some(msg) = quiet_refusal(&s, &c, &d.env).await {
        return err(StatusCode::CONFLICT, msg);
    }
    let why = match plain_why(d.why.as_deref()) {
        Ok(w) => w,
        Err(e) => return err(StatusCode::BAD_REQUEST, e),
    };
    let by = c.name.clone();
    let caller = c.clone();
    let artifacts = s.artifacts.clone();
    // The "same build first" gate is refused with 409, distinct from 400 for a bad
    // request, because the ask can be right again later (it is checked again before sending).
    let made = s
        .blocking(move |c| -> Result<std::result::Result<(i64, bool), String>> {
            let env = db::env(c, &d.env)?.filter(|e| caller.may(&e.project)).ok_or_else(|| anyhow::anyhow!("no env {:?}", d.env))?;
            let b = db::builds(c, Some(d.build), 1)?.into_iter().next().filter(|b| caller.may(&b.project)).ok_or_else(|| anyhow::anyhow!("no build {}", d.build))?;
            if b.ok != Some(true) {
                anyhow::bail!("build {} did not finish successfully", b.id);
            }
            if b.project != env.project {
                anyhow::bail!("build {} is of {}, but env {} runs {}", b.id, b.project, env.name, env.project);
            }
            if let Some(other) = &env.needs_same_build
                && db::healthy_deployment_of(c, other, b.artifact.as_deref().unwrap_or(""))?.is_none()
            {
                return Ok(Err(format!("{} hasn't been deployed healthy to {} yet", b.release, other)));
            }
            deploy::open_artifact(&artifacts, b.artifact.as_deref().unwrap_or(""))?;
            // The "at least build" gate, refused with 409 like the other: the ask
            // can be right again later, and it is checked again before sending.
            if let Some(g) = db::AtLeastGate::load(c, &env)?
                && !g.met()
            {
                return Ok(Err(g.refusal()));
            }
            let state = if env.gated { "waiting_approval" } else { "queued" };
            let tx = c.unchecked_transaction()?;
            let id = db::new_deployment(&tx, &env.name, &b, d.hotfix, state, &by, now_ms())?;
            if let Some(w) = &why {
                db::set_deployment_why(&tx, id, w)?;
            }
            tx.commit()?;
            Ok(Ok((id, env.gated)))
        })
        .await;
    let (id, gated) = match made {
        Ok(Ok(x)) => x,
        Ok(Err(msg)) => return err(StatusCode::CONFLICT, msg),
        Err(e) => return err(StatusCode::BAD_REQUEST, format!("{e:#}")),
    };
    let note = format!("deployment {id}");
    if gated {
        let msg = approval_message(id, s.web.as_ref());
        return noted((StatusCode::ACCEPTED, Json(json!({ "id": id, "state": "waiting_approval", "message": msg }))).into_response(), note);
    }
    if let Queued::Full = s.workers.deploy(id) {
        let _ = s.blocking(move |c| db::finish_deployment(c, id, "not_sent", "the deploy queue was full; ask again later", now_ms())).await;
        return noted(err(StatusCode::SERVICE_UNAVAILABLE, "the deploy queue is full; ask again later"), note);
    }
    noted((StatusCode::ACCEPTED, Json(json!({ "id": id, "state": "queued" }))).into_response(), note)
}

/// Why a gated env can't be asked for now, when its machine says it is in quiet hours: the
/// refusal names when they end. Only for gated envs (an ungated deploy costs the approver nothing
/// and the machine says the same), and only on the machine's word: no answer, an older
/// receiver or an end that isn't after now and within seven days asks nothing (the approval
/// page still shows the hours, and the machine still enforces them).
async fn quiet_refusal(s: &AppState, caller: &Caller, name: &str) -> Option<String> {
    let (n, who) = (name.to_string(), caller.clone());
    let env = s.blocking(move |c| db::env(c, &n)).await.ok().flatten().filter(|e| e.gated && who.may(&e.project))?;
    let (t, host) = (s.transport.clone(), env.host.clone());
    // A machine that takes the connection and then hangs mustn't hold the request: 15 s, then ask.
    let call = tokio::task::spawn_blocking(move || t.call(&host, "status", &mut std::io::empty()).ok());
    let reply = tokio::time::timeout(std::time::Duration::from_secs(15), call).await.ok()?.ok().flatten()?;
    quiet_words(&reply, &env.name, &env.host, now_ms() / 1000)
}

/// The refusal for quiet_refusal from the machine's status reply, if it is in quiet hours now.
fn quiet_words(reply: &serde_json::Value, env: &str, host: &str, now_s: u64) -> Option<String> {
    let until = reply["detail"]["envs"][env]["quiet"]["until"].as_u64().filter(|u| now_s < *u && *u <= now_s + 7 * 86400)?;
    Some(format!("{host} is in quiet hours until {} and would refuse {env}'s deploy, so the approver wasn't asked; ask again after then", gshank_statement::format_time(until)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewRootStep {
    project: String,
    host: String,
    commit: String,
    script: String,
    #[serde(default)]
    args: Vec<String>,
    /// The deployment it must wait for: not approvable until that one has deployed.
    #[serde(default)]
    after_deployment: Option<i64>,
    /// Why, in words, for every notice of the step: at most 120 characters, one line.
    #[serde(default)]
    why: Option<String>,
}

/// Characters a reason may not hold: controls, line and paragraph separators, direction
/// controls, zero-width and tag characters, which could reorder or hide words on the page, or carry
/// text a reader can't see to the next agent that reads it.
fn hidden_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00AD}' | '\u{061C}' | '\u{180E}' | '\u{200B}'..='\u{200F}' | '\u{2028}'..='\u{202E}' | '\u{2060}'..='\u{206F}' | '\u{FEFF}' | '\u{FFF9}'..='\u{FFFB}' | '\u{E0000}'..='\u{E007F}' | '\u{E0100}'..='\u{E01EF}'
        )
}

/// The longest reason a root step or a deployment may give.
const WHY_MAX: usize = 120;

/// A request's `why`, trimmed (none when empty), or why it is refused: more than [`WHY_MAX`]
/// characters, or one that could hide or reorder words on the page.
fn plain_why(why: Option<&str>) -> std::result::Result<Option<String>, String> {
    let why = why.map(str::trim).filter(|w| !w.is_empty()).map(str::to_string);
    if why.as_ref().is_some_and(|w| w.chars().count() > WHY_MAX || w.chars().any(hidden_char)) {
        return Err(format!("--why must be one line of at most {WHY_MAX} characters"));
    }
    Ok(why)
}

/// [`step_words`] for a caller who may see the step's project; for anyone else only that it is
/// another project's: an account limited to projects doesn't see others' steps.
fn words_for(caller: &Caller, r: &db::RootStep) -> String {
    if caller.may(&r.project) { step_words(r) } else { "another project's step".to_string() }
}

/// A root step in words for a notice: "web's scripts/migrate.sh: <why>".
pub fn step_words(r: &db::RootStep) -> String {
    match r.why.as_deref().filter(|w| !w.is_empty()) {
        Some(w) => format!("{}'s {}: {w}", r.project, r.script),
        None => format!("{}'s {}", r.project, r.script),
    }
}

/// How long a root step's approval lasts: the statement's window, from when it is asked for.
pub(crate) const ROOT_STEP_WINDOW_S: u64 = gshank_statement::MAX_ROOT_WINDOW_SECS;
/// The statement's window starts this long before it is made, for a host clock a little behind.
const ROOT_STEP_EARLY_S: u64 = 60;

/// When a waiting step's window has closed (its statement's `not_after`), in ms from its making.
pub(crate) fn root_step_expiry_ms() -> u64 {
    (ROOT_STEP_WINDOW_S - ROOT_STEP_EARLY_S) * 1000
}

/// A session asks for a root step (docs/root-step.md): the statement is made now, with the
/// step's number, and waits for the approver's passkey on the approval page. At most one waits
/// per host.
async fn request_root_step(State(s): State<AppState>, Extension(c): Extension<Caller>, Json(r): Json<NewRootStep>) -> Response {
    let by = c.name.clone();
    if !is_name(&r.project, false) || !is_name(&r.host, false) {
        return err(StatusCode::BAD_REQUEST, "project and host must be plain names");
    }
    // GitHub's repos are SHA-1: the statement takes 64 hex too, but this server's mirrors don't.
    if r.commit.len() != 40 || !r.commit.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return err(StatusCode::BAD_REQUEST, "commit must be the full 40-hex commit id");
    }
    if !gshank_statement::script_path_ok(&r.script) {
        return err(StatusCode::BAD_REQUEST, "script must be a plain path in the repo, such as scripts/install/x.sh");
    }
    if r.args.len() > gshank_statement::MAX_ROOT_ARGS || !r.args.iter().all(|a| gshank_statement::root_arg_ok(a)) {
        return err(StatusCode::BAD_REQUEST, format!("arguments must be at most {} tokens of letters, digits and . _ : / = -", gshank_statement::MAX_ROOT_ARGS));
    }
    if let Some(why) = c.root_step_refusal(&r.project, &r.host) {
        return err(StatusCode::FORBIDDEN, why);
    }
    let why = match plain_why(r.why.as_deref()) {
        Ok(w) => w,
        Err(e) => return err(StatusCode::BAD_REQUEST, e),
    };
    // An account limited to projects waits an hour after the approver rejects one of its steps on
    // that host, unless an owner lifts it; unscoped accounts aren't held back.
    if c.projects.is_some() {
        let (who, host) = (by.clone(), r.host.clone());
        match s.blocking(move |conn| db::root_step_hold(conn, &who, &host, now_ms())).await {
            Ok(Some((id, until))) => {
                return err(
                    StatusCode::TOO_MANY_REQUESTS,
                    format!(
                        "the approver rejected root step {id}; {by} may ask again on {} after {} (or an owner lifts it: gshank root-step {id} --lift-hold)",
                        r.host,
                        gshank_statement::format_time(until / 1000)
                    ),
                );
            }
            Ok(None) => {}
            Err(e) => return internal(e),
        }
    }
    // This server's own refusals first: they cost no call to the host, which can take seconds to
    // answer or not answer at all.
    {
        let (p, h, a) = (r.project.clone(), r.host.clone(), r.after_deployment);
        match s.blocking(move |conn| root_step_db_refusal(conn, &p, &h, a)).await {
            Ok(Ok(())) => {}
            Ok(Err(why)) => return err(StatusCode::CONFLICT, why),
            Err(e) => return err(StatusCode::BAD_REQUEST, format!("{e:#}")),
        }
    }
    // The host takes root steps only from the projects its root lists: a step from another would
    // be refused there only after it was approved (step 106, 31 Dec). A host that doesn't say
    // (an older receiver, or no answer now) is asked as before. One status call serves
    // this and the check below.
    let reply = {
        let (t, h) = (s.transport.clone(), r.host.clone());
        tokio::task::spawn_blocking(move || t.call(&h, "status", &mut std::io::empty())).await
    };
    if let Ok(Ok(v)) = &reply
        && let Some(why) = host_project_refusal(v, &r.host, &r.project)
    {
        return err(StatusCode::UNPROCESSABLE_ENTITY, why);
    }
    // A step sent to the host and not yet shown there (or sent with its answer lost): one waits
    // per host, so the host's own word decides (a newer one would replace it). No answer, or an
    // older receiver: refused until the step's window closes or the approver marks it done.
    let host = r.host.clone();
    let who = c.clone();
    let on_host = match s
        .blocking(move |conn| {
            Ok(db::root_steps(conn, None, LIST_MAX)?
                .into_iter()
                .filter(|x| x.host == host && x.may_wait_on_host(now_ms()))
                .map(|x| (x.id, x.outcome.as_deref() == Some("root_step_waiting"), words_for(&who, &x)))
                .next())
        })
        .await
    {
        Ok(x) => x,
        Err(e) => return internal(e),
    };
    if let Some((id, markable, words)) = on_host {
        let still = match reply {
            Ok(Ok(v)) => match v.get("detail").and_then(|d| d.get("root_step")) {
                Some(Value::Null) => None,
                Some(w) if w["expired"] == Value::Bool(true) => None,
                Some(w) if w["step"].as_i64() == Some(id) => {
                    Some(format!("root step {id} ({words}) waits on {} for gshank-apply-root run; it must be run or declined there first", r.host))
                }
                Some(w) => {
                    // Another step than the one this server thought waited: name its project too.
                    let n = w["step"].as_i64();
                    let (who, host) = (c.clone(), r.host.clone());
                    let words = match n {
                        Some(n) => {
                            s.blocking(move |conn| Ok(db::root_steps(conn, Some(n), 1)?.into_iter().find(|x| x.host == host).map(|x| words_for(&who, &x)))).await.ok().flatten()
                        }
                        None => None,
                    };
                    let step = n.map_or_else(|| w["step"].to_string(), |n| n.to_string());
                    let words = words.map(|w| format!(" ({w})")).unwrap_or_default();
                    Some(format!("root step {step}{words} waits on {} for gshank-apply-root run; it must be run or declined there first", r.host))
                }
                None => Some(format!(
                    "root step {id} ({words}) was sent to {} and {} can't say whether it still waits (an older receiver); wait for its window to close{}",
                    r.host,
                    r.host,
                    if markable { ", or mark it done" } else { "" }
                )),
            },
            Ok(Err(e)) => Some(format!("root step {id} ({words}) was sent to {} and {} did not answer whether it still waits: {e:#}", r.host, r.host)),
            Err(e) => return internal(anyhow::anyhow!("the status call task failed: {e}")),
        };
        if let Some(why) = still {
            return err(StatusCode::CONFLICT, why);
        }
    }
    let nonce = match deploy::nonce() {
        Ok(n) => n,
        Err(e) => return internal(e),
    };
    let after = r.after_deployment;
    let asker = c.clone();
    // What will run, word for word as stored, so a missing or wrong argument shows when it is asked
    // for, not on the host (step 100, 31 Dec: registered without three of its four arguments).
    let runs = format!("it will run as root on {}: bash {}{} (at {})", r.host, r.script, r.args.iter().map(|a| format!(" {a}")).collect::<String>(), r.commit);
    let made = s
        .blocking(move |c| -> Result<std::result::Result<(i64, String), String>> {
            if let Err(why) = root_step_db_refusal(c, &r.project, &r.host, r.after_deployment)? {
                return Ok(Err(why));
            }
            let now = now_ms();
            db::expire_root_steps(c, now, root_step_expiry_ms())?;
            let not_before = now / 1000 - ROOT_STEP_EARLY_S;
            let args = r.args.join(" ");
            let made = db::new_root_step_after(c, &r.project, &r.host, &r.commit, &r.script, &args, &by, now, r.after_deployment, why.as_deref(), |id| {
                gshank_statement::RootStep {
                    step: id as u64,
                    project: r.project.clone(),
                    host: r.host.clone(),
                    commit: r.commit.clone(),
                    script: r.script.clone(),
                    args: r.args.clone(),
                    not_before,
                    not_after: not_before + ROOT_STEP_WINDOW_S,
                    nonce,
                }
                .to_text()
            })?;
            match made {
                Some(x) => Ok(Ok(x)),
                None => {
                    let other = db::root_steps(c, None, LIST_MAX)?.into_iter().find(|x| x.host == r.host && matches!(x.state.as_str(), "waiting_approval" | "sending"));
                    let words = other.map(|x| format!(" (step {}, {})", x.id, words_for(&asker, &x))).unwrap_or_default();
                    Ok(Err(format!("a root step for {} already waits for approval or is being sent{words}; it must be approved, rejected, withdrawn or expire first", r.host)))
                }
            }
        })
        .await;
    let (id, _) = match made {
        Ok(Ok(x)) => x,
        Ok(Err(msg)) => return err(StatusCode::CONFLICT, msg),
        Err(e) => return err(StatusCode::BAD_REQUEST, format!("{e:#}")),
    };
    // No short code: the asker doesn't carry it; the approver reads it on their phone and types it on the host.
    let msg = match s.web.as_ref() {
        Some(w) => match after {
            Some(n) => format!("root step {id} waits for deployment {n} to deploy, then for {}'s approval: {}/r/{id}", w.approver, w.origin),
            None => format!("root step {id} waits for {}'s approval: {}/r/{id}", w.approver, w.origin),
        },
        None => format!("root step {id} waits for approval, but this server has no [web] section, so there is no approval page"),
    };
    let msg = format!("{msg}\n{runs}");
    noted((StatusCode::ACCEPTED, Json(json!({ "id": id, "state": "waiting_approval", "message": msg }))).into_response(), format!("root step {id}"))
}

/// After approval: the bundle from the build host, then the step to its host's
/// receiver, and the receiver's word recorded. Runs on its own (the page follows the row).
pub(crate) fn send_root_step(app: &AppState, id: i64) {
    let row = || -> Result<(db::RootStep, String, String)> {
        let c = app.db.lock().unwrap_or_else(|e| e.into_inner());
        let st = db::root_steps(&c, Some(id), 1)?.into_iter().next().context("the step is gone")?;
        let repo = db::project(&c, &st.project)?.context("its project is gone")?.repo;
        let approval: Option<String> = c.query_row("SELECT approval FROM root_steps WHERE id = ?1", [id], |r| r.get(0))?;
        Ok((st, repo, approval.unwrap_or_default()))
    };
    let finish = |outcome: &str, message: &str| {
        let c = app.db.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(e) = db::finish_root_step(&c, id, outcome, message, now_ms()) {
            eprintln!("gshank-server: root step {id}: cannot record {outcome}: {e:#}");
        }
    };
    let (st, repo, approval) = match row() {
        Ok(x) => x,
        Err(e) => return finish("not_sent", &format!("{e:#}")),
    };
    let Some(host) = app.host.as_ref() else { return finish("not_sent", "this server has no build host to make the commit's bundle") };
    let bundle = match host.bundle(id, &st.project, &repo, &st.commit) {
        Ok(b) => b,
        Err(e) => return finish("not_sent", &format!("couldn't make the commit's bundle: {e:#}")),
    };
    let approval: Value = match serde_json::from_str(&approval) {
        Ok(v) => v,
        Err(e) => return finish("not_sent", &format!("the stored approval can't be read: {e}")),
    };
    let (outcome, message) = deploy::deliver_root_step(app.transport.as_ref(), &st.host, &st.statement, &approval, &bundle);
    finish(&outcome, &message);
}

/// The recent root steps; an account limited to projects sees only its projects' ones.
async fn list_root_steps(State(s): State<AppState>, Extension(caller): Extension<Caller>, Query(q): Query<ListQuery>) -> Response {
    let limit = q.limit.unwrap_or(20).min(LIST_MAX);
    let open = q.open.unwrap_or(false);
    let fetch = if caller.projects.is_some() || q.host.is_some() || open { LIST_MAX } else { limit };
    let keep = move |r: &db::RootStep| {
        caller.may(&r.project) && q.host.as_deref().is_none_or(|h| r.host == h) && (!open || matches!(r.status.as_str(), "waiting_approval" | "sending" | "waiting_on_host"))
    };
    match s.blocking(move |c| db::root_steps(c, None, fetch)).await {
        Ok(d) => Json(d.into_iter().filter(|r| keep(r)).take(limit as usize).collect::<Vec<_>>()).into_response(),
        Err(e) => internal(e),
    }
}

/// One root step; another project's is "not found" to an account limited to projects.
async fn one_root_step(State(s): State<AppState>, Extension(caller): Extension<Caller>, UrlPath(id): UrlPath<i64>) -> Response {
    match s.blocking(move |c| db::root_steps(c, Some(id), 1)).await {
        Ok(mut d) if !d.is_empty() && caller.may(&d[0].project) => Json(d.remove(0)).into_response(),
        Ok(_) => err(StatusCode::NOT_FOUND, format!("no root step {id}")),
        Err(e) => internal(e),
    }
}

/// The account that asked for root step `id` takes it back while it waits for approval.
/// Withdrawing only stops a step, so no passkey; nobody else may.
async fn withdraw_root_step(State(s): State<AppState>, Extension(caller): Extension<Caller>, UrlPath(id): UrlPath<i64>) -> Response {
    let (by, who) = (caller.name.clone(), caller.name.clone());
    let done = s
        .blocking(move |c| {
            let Some(r) = db::root_steps(c, Some(id), 1)?.into_iter().next().filter(|r| caller.may(&r.project)) else {
                return Ok(Err((StatusCode::NOT_FOUND, format!("no root step {id}"))));
            };
            if db::withdraw_root_step(c, id, &by, now_ms())? {
                return Ok(Ok(()));
            }
            Ok(Err(if r.state != "waiting_approval" {
                (StatusCode::CONFLICT, format!("root step {id} no longer waits for approval, so there is nothing to withdraw"))
            } else {
                (StatusCode::FORBIDDEN, format!("only {}, who asked for root step {id}, can withdraw it (the approver can reject it)", r.requested_by))
            }))
        })
        .await;
    match done {
        Ok(Ok(())) => {
            noted(Json(json!({ "id": id, "outcome": "withdrawn", "message": format!("root step {id} withdrawn") })).into_response(), format!("root step {id} withdrawn by {who}"))
        }
        Ok(Err((code, why))) => err(code, why),
        Err(e) => internal(e),
    }
}

/// An owner lifts the hour's hold rejected step `id` puts on the account that asked for it.
async fn lift_root_step_hold(State(s): State<AppState>, Extension(caller): Extension<Caller>, UrlPath(id): UrlPath<i64>) -> Response {
    if let Some(r) = not_owner(&caller) {
        return r;
    }
    let by = caller.name.clone();
    match s.blocking(move |c| db::clear_root_step_hold(c, id, &by)).await {
        Ok(true) => noted(Json(json!({ "id": id, "message": format!("root step {id}'s hold on its asker is lifted") })).into_response(), format!("root step {id} hold lifted")),
        Ok(false) => err(StatusCode::CONFLICT, format!("root step {id} isn't a rejected step with a hold to lift")),
        Err(e) => internal(e),
    }
}

#[derive(Deserialize)]
struct CloseRootStep {
    note: String,
}

/// The owner closes root step `id` as run on its host, with a note saying how they know: the
/// host can't report it. It leaves the waiting count; nothing is sent to the host.
async fn close_root_step(State(s): State<AppState>, Extension(caller): Extension<Caller>, UrlPath(id): UrlPath<i64>, Json(b): Json<CloseRootStep>) -> Response {
    if let Some(r) = not_owner(&caller) {
        return r;
    }
    let note = b.note.trim().to_string();
    if note.is_empty() || note.chars().count() > 300 || note.chars().any(char::is_control) {
        return err(StatusCode::BAD_REQUEST, "a note of 1 to 300 characters on one line is needed: how you know it ran");
    }
    let by = caller.name.clone();
    match s.blocking(move |c| db::close_root_step(c, id, &by, &note, now_ms())).await {
        Ok(true) => noted(Json(json!({ "id": id, "message": format!("root step {id} is closed as run on its host") })).into_response(), format!("root step {id} closed as run")),
        Ok(false) => err(StatusCode::CONFLICT, format!("root step {id} isn't open on its host (not sent there, already marked run, or superseded by a newer step)")),
        Err(e) => internal(e),
    }
}

async fn list_deployments(State(s): State<AppState>, Extension(caller): Extension<Caller>, Query(q): Query<ListQuery>) -> Response {
    let limit = q.limit.unwrap_or(20).min(LIST_MAX);
    match s.blocking(move |c| db::deployments_of(c, caller.projects.as_ref(), limit)).await {
        Ok(d) => Json(d).into_response(),
        Err(e) => internal(e),
    }
}

/// Whether `caller` may see deployment `id`: always, unless limited to projects; then
/// only when its env is one of theirs. An unknown id is reported as not found by the caller.
async fn deployment_visible(s: &AppState, caller: &Caller, id: i64) -> Result<bool> {
    let Some(ps) = caller.projects.clone() else { return Ok(true) };
    s.blocking(move |c| {
        let Some(d) = db::deployments(c, Some(id), 1)?.into_iter().next() else { return Ok(false) };
        Ok(db::env(c, &d.env)?.is_some_and(|e| ps.contains(&e.project)))
    })
    .await
}

async fn one_deployment(State(s): State<AppState>, Extension(caller): Extension<Caller>, UrlPath(id): UrlPath<i64>) -> Response {
    match deployment_visible(&s, &caller, id).await {
        Ok(true) => {}
        Ok(false) => return err(StatusCode::NOT_FOUND, format!("no deployment {id}")),
        Err(e) => return internal(e),
    }
    match s.blocking(move |c| db::deployments(c, Some(id), 1)).await {
        Ok(mut d) if !d.is_empty() => Json(d.remove(0)).into_response(),
        Ok(_) => err(StatusCode::NOT_FOUND, format!("no deployment {id}")),
        Err(e) => internal(e),
    }
}

/// Settle a deploy left `unknown`: ask its machine for its `status` and, if it reports an
/// outcome for the deploy's watched sequence number, record it. Any known caller may use
/// it (the audit records who). The machine call runs without holding the database lock,
/// so it is not run through `blocking`.
async fn poll_deployment_api(State(s): State<AppState>, Extension(caller): Extension<Caller>, UrlPath(id): UrlPath<i64>) -> Response {
    match deployment_visible(&s, &caller, id).await {
        Ok(true) => {}
        Ok(false) => return err(StatusCode::NOT_FOUND, format!("no deployment {id}")),
        Err(e) => return internal(e),
    }
    let (db, t) = (s.db.clone(), s.transport.clone());
    let polled = tokio::task::spawn_blocking(move || poll_deployment(&db, &*t, id, now_ms())).await;
    match polled {
        Ok(Ok(Polled::Recorded(word))) => noted((StatusCode::OK, Json(json!({ "outcome": word }))).into_response(), format!("deployment {id}: {word} found later")),
        Ok(Ok(Polled::Unchanged(why))) => err(StatusCode::CONFLICT, why),
        Ok(Ok(Polled::NoSuchDeployment)) => err(StatusCode::NOT_FOUND, format!("no deployment {id}")),
        Ok(Err(e)) => match e.downcast_ref::<crate::worker::NoAnswer>() {
            Some(n) => err(StatusCode::BAD_GATEWAY, n.0.clone()),
            None => internal(e),
        },
        Err(e) => internal(anyhow::anyhow!("the poll task failed: {e}")),
    }
}

/// Cancel a root change the machine is holding for the approver (docs/apply-root.md §4): ask
/// its env's host to drop it. Cancelling is a refusal only, so any known caller may ask
/// (the audit records who). Returns the status, the JSON body, and the note for the audit
/// row. The machine call runs without holding the database lock, so it goes to its own
/// task with the transport, not through `blocking`.
pub(crate) async fn cancel_watch(app: &AppState, id: i64) -> anyhow::Result<(StatusCode, Value, String)> {
    let d = app.blocking(move |c| db::deployments(c, Some(id), 1)).await?;
    let Some(d) = d.into_iter().next() else {
        return Ok((StatusCode::NOT_FOUND, json!({ "error": format!("no deployment {id}") }), format!("deployment {id}: nothing to cancel")));
    };
    if d.state != "running" || d.outcome.is_some() {
        return Ok((StatusCode::CONFLICT, json!({ "error": "it is not running, so there is nothing to cancel" }), format!("deployment {id}: nothing to cancel")));
    }
    let (env, host, seq) = {
        let e = d.env.clone();
        let looked: Option<(String, String, i64)> = app
            .blocking(move |c| {
                let Some(seq) = db::watch_seq(c, id)? else { return Ok(None) };
                let e = db::env(c, &e)?.ok_or_else(|| anyhow::anyhow!("env {e} is gone"))?;
                Ok(Some((e.name, e.host, seq)))
            })
            .await?;
        match looked {
            Some(x) => x,
            None => return Ok((StatusCode::CONFLICT, json!({ "error": "it has no sequence number to cancel" }), format!("deployment {id}: nothing to cancel"))),
        }
    };
    let t = app.transport.clone();
    let cmd = format!("cancel {env} {seq}");
    let h = host.clone();
    let reply = tokio::task::spawn_blocking(move || t.call(&h, &cmd, &mut std::io::empty())).await;
    let reply = match reply {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            return Ok((StatusCode::BAD_GATEWAY, json!({ "error": format!("{host} did not answer: {e:#}") }), format!("deployment {id}: cancel asked, no answer from {host}")));
        }
        Err(e) => return Err(anyhow::anyhow!("the cancel task failed: {e}")),
    };
    let message = crate::worker::machine_message(reply["message"].as_str().unwrap_or(""));
    if reply["outcome"].as_str() == Some("dropped") {
        let now = now_ms();
        let note = format!("deployment {id}: cancelled on {host}: {message}");
        app.blocking(move |c| db::finish_watch(c, id, Some(seq), "dropped", &message, now)).await?;
        Ok((StatusCode::OK, json!({ "outcome": "dropped" }), note))
    } else {
        Ok((StatusCode::CONFLICT, json!({ "error": message }), format!("deployment {id}: cancel refused")))
    }
}

/// Take back a deploy still waiting for the approver's passkey. Only the caller who asked
/// for it may; withdrawing can only stop a deploy, so no passkey.
async fn withdraw_deployment_api(State(s): State<AppState>, Extension(caller): Extension<Caller>, UrlPath(id): UrlPath<i64>) -> Response {
    match deployment_visible(&s, &caller, id).await {
        Ok(true) => {}
        Ok(false) => return err(StatusCode::NOT_FOUND, format!("no deployment {id}")),
        Err(e) => return internal(e),
    }
    let by = caller.name.clone();
    let done = s
        .blocking(move |c| {
            if db::withdraw(c, id, &by, now_ms())? {
                return Ok(Ok(()));
            }
            let d = db::deployments(c, Some(id), 1)?.into_iter().next();
            Ok(Err(match d {
                None => (StatusCode::NOT_FOUND, format!("no deployment {id}")),
                Some(d) if !matches!(d.state.as_str(), "waiting_approval" | "queued") => {
                    (StatusCode::CONFLICT, "it has already been sent, or has finished, so there is nothing to withdraw".to_string())
                }
                Some(d) => (
                    StatusCode::FORBIDDEN,
                    format!("only {}, who asked for it, can withdraw it (or whoever approved it, while it waits to be sent; the approver can reject it)", d.requested_by),
                ),
            }))
        })
        .await;
    match done {
        Ok(Ok(())) => noted((StatusCode::OK, Json(json!({ "outcome": "withdrawn" }))).into_response(), format!("deployment {id} withdrawn by {}", caller.name)),
        Ok(Err((code, why))) => err(code, why),
        Err(e) => internal(e),
    }
}

/// Cancel a root change the machine is holding for the approver (docs/apply-root.md §4). Any
/// known caller may do it, because cancelling is a refusal; the audit records who.
async fn cancel_deployment_api(State(s): State<AppState>, Extension(caller): Extension<Caller>, UrlPath(id): UrlPath<i64>) -> Response {
    match deployment_visible(&s, &caller, id).await {
        Ok(true) => {}
        Ok(false) => return err(StatusCode::NOT_FOUND, format!("no deployment {id}")),
        Err(e) => return internal(e),
    }
    match cancel_watch(&s, id).await {
        Ok((code, body, note)) => noted((code, Json(body)).into_response(), note),
        Err(e) => internal(e),
    }
}

/// Used when server.toml has no `[ssh]`: every send fails, plainly.
struct NoTransport;

impl Transport for NoTransport {
    fn call(&self, _: &str, _: &str, _: &mut dyn std::io::Read) -> Result<serde_json::Value> {
        anyhow::bail!("server.toml has no [ssh] section, so targets can't be reached")
    }
}

/// Bind the CLI socket (mode 0660: the folder above it decides who can reach it) and serve
/// until SIGTERM or Ctrl-C.
/// The most rows a list of builds, deployments or root steps returns (a rehearsal relies on it).
pub const LIST_MAX: u32 = 500;

pub async fn serve(config: &Config, users: HashMap<u32, String>) -> Result<()> {
    let transport: Arc<dyn Transport> = match &config.ssh {
        Some(ssh) => Arc::new(deploy::Ssh(ssh.clone())),
        None => Arc::new(NoTransport),
    };
    // [build] memory_lease = "unit" runs heavy steps in gshank-build-heavy@.
    serve_with(config, users, transport, Arc::new(crate::build::Systemd::new().leasing(crate::config::memory_lease(config)))).await
}

/// `serve`, with the ways to reach targets and to run build jobs supplied (tests call the
/// receiver directly and run jobs without systemd).
pub async fn serve_with(config: &Config, users: HashMap<u32, String>, transport: Arc<dyn Transport>, runner: Arc<dyn Runner>) -> Result<()> {
    let conn = db::open(&config.db)?;
    let cut_off = db::mark_interrupted(&conn, now_ms())?;
    let steps = db::settle_root_steps(&conn, now_ms(), root_step_expiry_ms())?;
    if steps > 0 {
        eprintln!("gshank-server: {steps} root step(s) were cut off by a restart or expired; closed as unknown or expired");
    }
    if cut_off > 0 {
        eprintln!("gshank-server: {cut_off} deployment(s) or build(s) were cut off by a restart; closed as unknown, not sent or failed");
    }
    // Deploys the old watcher was still waiting on can't be waited on here: unknown.
    let abandoned = crate::worker::give_up_on_running(&conn, now_ms())?;
    if abandoned > 0 {
        eprintln!("gshank-server: {abandoned} deployment(s) were still being watched before the restart; marked unknown");
    }
    // A grant naming a project this server doesn't know reads nothing; say so at start,
    // so a typo doesn't look like a grant.
    if let Some(b) = &config.build_reads {
        for p in &b.projects {
            if db::project(&conn, p)?.is_none() {
                eprintln!("gshank-server: [build_reads] names {p:?}, which isn't a project here; {} can read nothing of it", b.reader);
            }
        }
    }
    let db = Arc::new(Mutex::new(conn));
    let artifacts = Arc::new(config.artifacts.clone());
    let dirs = config.build.as_ref().map(|b| Arc::new(crate::buildhost::dirs(b, &config.artifacts)));
    let host: Option<Arc<dyn crate::buildhost::BuildHost>> = match (&dirs, &config.build_host) {
        (Some(d), _) => Some(Arc::new(crate::buildhost::Local { runner: runner.clone(), dirs: d.clone() })),
        (None, Some(h)) => {
            crate::buildhost::remove_stale_parts(&config.artifacts);
            Some(Arc::new(crate::buildhost::Ssh { connect: Box::new(crate::buildhost::SshConnect(h.clone())), artifacts: config.artifacts.clone(), line_key: h.line_key()? }))
        }
        (None, None) => None,
    };
    if let Some(b) = &config.build {
        crate::config::check_deny(b)?;
        crate::config::check_toolchain(b)?;
    }
    // Nothing from before a restart may run alongside new builds, or leave its folders. With a
    // build host elsewhere there are no build folders here: the build host cleans its own.
    if dirs.is_some() {
        runner.stop_all();
    }
    if let Some(d) = &dirs {
        crate::build::sweep_builds(runner.as_ref(), d, |_| true);
        crate::build::prune(runner.as_ref(), d, 14);
    }
    if let Some(path) = config.metrics.clone() {
        let (db, agent, owner) = (db.clone(), config.agent_user.clone().unwrap_or_else(|| "agent".into()), p1_owner(config));
        let has_mesh = config.mesh.is_some();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
            loop {
                tick.tick().await;
                let (db, path, agent, owner) = (db.clone(), path.clone(), agent.clone(), owner.clone());
                let _ = tokio::task::spawn_blocking(move || {
                    let c = db.lock().unwrap_or_else(|e| e.into_inner());
                    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
                    if let Err(e) = crate::metrics::write(&c, &path, &agent, owner.as_deref(), now, has_mesh) {
                        eprintln!("gshank-server: cannot write metrics: {e:#}");
                    }
                })
                .await;
            }
        });
    }
    let poll = config
        .build
        .as_ref()
        .and_then(|b| b.poll_minutes)
        .or_else(|| config.build_host.as_ref().and_then(|h| h.poll_minutes))
        .filter(|m| *m > 0)
        .map(|m| std::time::Duration::from_secs(m.min(7 * 24 * 60) * 60));
    // The audit's timer: 15 minutes, `GSHANK_AUDIT_EVERY_S` for tests and slow remotes.
    let audit = std::env::var("GSHANK_AUDIT_EVERY_S")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|s| *s > 0)
        .map(std::time::Duration::from_secs)
        .unwrap_or_else(|| std::time::Duration::from_secs(15 * 60));
    let mesh = match &config.mesh {
        Some(m) => {
            let m = crate::mesh::MeshSettings::from_config(m).map_err(|e| anyhow::anyhow!("server.toml: {e}"))?;
            let mut c = db.lock().unwrap_or_else(|e| e.into_inner());
            if crate::mesh::hold_if_seq_file_disagrees(&mut c, &m.seq_file)? {
                eprintln!("gshank-server: mesh hold on: {} is missing or disagrees with the database (clear it on the page)", m.seq_file.display());
            }
            if let Some(why) = crate::mesh::pin_broken(&c, &m.keys)? {
                eprintln!("gshank-server: mesh requests refused: {why}");
            }
            Some(Arc::new(m))
        }
        None => None,
    };
    let workers = Workers::start(db.clone(), transport.clone(), host.clone(), artifacts.clone(), poll, Some(audit));
    let state = AppState {
        db,
        users: Arc::new(users),
        roles: Arc::new(config.users.clone()),
        root_grants: Arc::new(config.root_steps.clone()),
        build_reads: Arc::new(config.build_reads.clone()),
        artifacts,
        workers,
        transport,
        host,
        web: config.web.clone(),
        first_key_code: Arc::new(Mutex::new(None)),
        mesh,
        downloads: crate::download::Slots::default(),
    };
    let shutdown = tokio::sync::watch::channel(false);
    let stop = |mut rx: tokio::sync::watch::Receiver<bool>| async move {
        let _ = rx.wait_for(|v| *v).await;
    };
    let cli = crate::download::TimedListener::new(bind(&config.socket, None)?, shutdown.1.clone());
    let cli_server = axum::serve(cli, router(state.clone()).into_make_service_with_connect_info::<Peer>()).with_graceful_shutdown(stop(shutdown.1.clone()));
    let web_server = match &config.web {
        Some(w) => {
            // A named group that doesn't exist must stop the server, not leave the socket on the folder's group.
            let gid = match w.socket_group.as_deref() {
                Some(group) => Some(crate::web::gid_of(group).with_context(|| format!("server.toml: [web] socket_group {group:?} is not a group on this machine"))?),
                None => None,
            };
            let l = bind(&w.socket, gid)?;
            Some(
                axum::serve(l, crate::web::router(state.clone(), w.clone()).context("server.toml")?.into_make_service_with_connect_info::<Peer>())
                    .with_graceful_shutdown(stop(shutdown.1.clone())),
            )
        }
        None => None,
    };
    tokio::spawn(async move {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("the runtime is built with signals enabled");
        tokio::select! { _ = term.recv() => {}, _ = tokio::signal::ctrl_c() => {} }
        let _ = shutdown.0.send(true);
    });
    match web_server {
        Some(web) => {
            let (a, b) = tokio::join!(async { cli_server.await }, async { web.await });
            a?;
            b?;
        }
        None => cli_server.await?,
    }
    Ok(())
}

/// With `gid`, the socket gets that group before it is opened to its group (mode 0660).
pub fn bind(path: &Path, gid: Option<u32>) -> Result<tokio::net::UnixListener> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    // Replace only a stale socket, never some other file.
    if let Ok(m) = std::fs::symlink_metadata(path) {
        if !m.file_type().is_socket() {
            anyhow::bail!("{} exists and is not a socket", path.display());
        }
        std::fs::remove_file(path)?;
    }
    let l = tokio::net::UnixListener::bind(path).with_context(|| format!("cannot bind {}", path.display()))?;
    if let Some(gid) = gid {
        std::os::unix::fs::chown(path, None, Some(gid))
            .with_context(|| format!("cannot give {} its group (is its folder setgid to that group? run systemd-tmpfiles --create)", path.display()))?;
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    Ok(l)
}

/// Whose home and groups the P1 facts check: the `[web]` approver, else the only owner.
fn p1_owner(config: &Config) -> Option<String> {
    if let Some(w) = &config.web {
        return Some(w.approver.clone());
    }
    let mut owners = config.users.iter().filter(|(_, u)| u.role == Role::Owner).map(|(n, _)| n.clone());
    owners.next().filter(|_| owners.next().is_none())
}

/// The reply to a gated deploy ask: where the owner approves it, or why there is no page.
pub(crate) fn approval_message(id: i64, web: Option<&WebConfig>) -> String {
    match web {
        Some(w) => format!("deployment {id} waits for {}'s approval: {}/d/{id}", w.approver, w.origin),
        None => format!("deployment {id} waits for approval, but this server has no [web] section, so there is no approval page"),
    }
}

#[cfg(test)]
mod tests {
    use super::{AtLeastRef, approval_message, bind, host_project_refusal, p1_owner, present_or_absent, quiet_words, release_name_ok};
    use crate::config::{Config, WebConfig};
    use serde_json::json;

    fn web() -> WebConfig {
        WebConfig {
            socket: "/run/gshank/web.sock".into(),
            socket_group: None,
            origin: "https://greenshank.example.com".into(),
            approver: "alice".into(),
            house_apps: None,
            theme_dir: None,
            house_kit: None,
            theme_names: Default::default(),
            every_session_projects: vec![],
        }
    }

    #[test]
    fn a_machine_in_quiet_hours_refuses_before_alice_is_asked() {
        let now = 1_765_000_000;
        let with = |q: serde_json::Value| serde_json::json!({ "detail": { "envs": { "hub1-mon": { "quiet": q } } } });
        let m = quiet_words(&with(serde_json::json!({ "until": now + 3600, "next_start": null })), "hub1-mon", "hub1", now).unwrap();
        assert_eq!(
            m,
            format!(
                "hub1 is in quiet hours until {} and would refuse hub1-mon's deploy, so the approver wasn't asked; ask again after then",
                gshank_statement::format_time(now + 3600)
            )
        );
        // Not in quiet hours, soon in them, past, absurd, malformed, another env or no answer: no refusal.
        for q in [
            serde_json::json!({ "until": null, "next_start": now + 60 }),
            serde_json::json!({ "until": now - 1 }),
            serde_json::json!({ "until": now }),
            serde_json::json!({ "until": now + 8 * 86400 }),
            serde_json::json!({ "until": "soon" }),
            serde_json::json!(null),
        ] {
            assert_eq!(quiet_words(&with(q.clone()), "hub1-mon", "hub1", now), None, "{q}");
        }
        assert_eq!(quiet_words(&with(serde_json::json!({ "until": now + 3600 })), "hub1-other", "hub1", now), None);
        assert_eq!(quiet_words(&serde_json::json!({ "outcome": "refused" }), "hub1-mon", "hub1", now), None);
    }

    #[test]
    fn the_p1_owner_is_the_approver_else_the_only_owner() {
        let base = |users: &str| format!("socket = \"/s.sock\"\ndb = \"/s.db\"\nartifacts = \"/a\"\nusers = {{ {users} }}\n");
        let one = Config::parse(&base("ann = \"owner\", agent = \"agent\"")).unwrap();
        assert_eq!(p1_owner(&one).as_deref(), Some("ann"));
        let two = Config::parse(&base("ann = \"owner\", bob = \"owner\"")).unwrap();
        assert_eq!(p1_owner(&two), None, "two owners and no approver: no one to check");
        let web = format!("{}[web]\nsocket = \"/run/w.sock\"\norigin = \"https://g.example\"\napprover = \"bob\"\n", base("ann = \"owner\", bob = \"owner\""));
        assert_eq!(p1_owner(&Config::parse(&web).unwrap()).as_deref(), Some("bob"));
    }

    #[test]
    fn the_gated_reply_points_at_the_approval_page() {
        assert_eq!(approval_message(7, Some(&web())), "deployment 7 waits for alice's approval: https://greenshank.example.com/d/7");
        assert_eq!(approval_message(7, None), "deployment 7 waits for approval, but this server has no [web] section, so there is no approval page");
    }

    #[test]
    fn a_host_that_lists_its_root_projects_refuses_others_at_registration() {
        let st = json!({"detail": {"root_projects": ["auth", "greenshank"]}});
        assert_eq!(host_project_refusal(&st, "hub1", "greenshank"), None);
        let why = host_project_refusal(&st, "hub1", "docs").unwrap();
        assert!(why.contains("only from auth, greenshank") && why.contains("not docs"), "{why}");
        assert_eq!(host_project_refusal(&json!({"detail": {}}), "old", "docs"), None, "an older receiver: asked as before");
        assert_eq!(host_project_refusal(&json!({"detail": {"root_projects": null}}), "any", "docs"), None, "a root that takes any project");
        let none = json!({"detail": {"root_projects": null, "takes_root": false}});
        assert!(host_project_refusal(&none, "web1", "docs").unwrap().contains("takes no root steps"), "no [root]: refused at registration");
        assert_eq!(host_project_refusal(&json!({"detail": {"root_projects": null, "takes_root": true}}), "any", "docs"), None);
        let odd = json!({"detail": {"root_projects": ["auth", "bad name\n", 3]}});
        assert!(!host_project_refusal(&odd, "h", "docs").unwrap().contains("only from auth,"));
        assert!(host_project_refusal(&odd, "h", "docs").unwrap().contains("only from auth ("), "odd entries dropped from the message");
    }

    #[test]
    fn release_names_are_plain_and_bounded() {
        for ok in ["v1", "a", "1v", "release_1.2-rc3", "v.2", &"a".repeat(64)] {
            assert!(release_name_ok(ok), "{ok}");
        }
        for bad in ["", &"a".repeat(65), "-v", ".v", "_v", "v 1", "v/1", "v:1", "v..1", "ü"] {
            assert!(!release_name_ok(bad), "{bad:?}");
        }
        assert!(release_name_ok("v2"), "a digit after a letter is fine");
    }

    #[test]
    fn a_rule_field_tells_its_three_states_apart() {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Needs {
            #[serde(default, deserialize_with = "present_or_absent")]
            same_build_on: Option<Option<String>>,
            #[serde(default, deserialize_with = "present_or_absent")]
            at_least: Option<Option<AtLeastRef>>,
        }
        // Absent leaves the rule as it is.
        let n: Needs = serde_json::from_str("{}").unwrap();
        assert_eq!(n.same_build_on, None);
        assert!(n.at_least.is_none());
        // `null` lifts the rule.
        let n: Needs = serde_json::from_str(r#"{ "same_build_on": null, "at_least": null }"#).unwrap();
        assert_eq!(n.same_build_on, Some(None));
        assert!(matches!(n.at_least, Some(None)));
        // A value sets it.
        let n: Needs = serde_json::from_str(r#"{ "same_build_on": "rehearsal", "at_least": { "env": "mon1", "build": 5 } }"#).unwrap();
        assert_eq!(n.same_build_on, Some(Some("rehearsal".into())));
        let Some(Some(a)) = n.at_least else { panic!("at_least was not set") };
        assert_eq!((a.env, a.build), ("mon1".to_string(), 5));
        // A wrong type is an error, not a lift.
        assert!(serde_json::from_str::<Needs>(r#"{ "same_build_on": 3 }"#).is_err());
        // An unknown field is an error.
        assert!(serde_json::from_str::<Needs>(r#"{ "nope": 1 }"#).is_err());
    }

    #[tokio::test]
    async fn the_listener_socket_is_a_group_readable_socket() {
        use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("gshank.sock");
        // A fresh bind: a socket, 0660.
        let l = bind(&p, None).unwrap();
        let m = std::fs::metadata(&p).unwrap();
        assert!(m.file_type().is_socket());
        assert_eq!(m.permissions().mode() & 0o777, 0o660, "group-readable, not world");
        // A stale socket is replaced, never mistaken for a file.
        drop(l);
        let l = bind(&p, None).unwrap();
        drop(l);
        // Anything that is not a socket is left alone.
        let other = d.path().join("file");
        std::fs::write(&other, "x").unwrap();
        let e = bind(&other, None).unwrap_err().to_string();
        assert!(e.contains("not a socket"), "{e}");
        assert_eq!(std::fs::read_to_string(&other).unwrap(), "x", "the file is left as it was");
        let link = d.path().join("link");
        std::os::unix::fs::symlink(&other, &link).unwrap();
        assert!(bind(&link, None).is_err(), "a link is not a socket");
        // A named group is given when it can be, and the refusal says how to fix it otherwise.
        if unsafe { libc::geteuid() } == 0 {
            let p = d.path().join("grouped.sock");
            drop(bind(&p, Some(65534)).unwrap());
            let m = std::fs::metadata(&p).unwrap();
            assert_eq!(m.gid(), 65534, "the socket's group is named");
        } else {
            let p = d.path().join("grouped.sock");
            let e = bind(&p, Some(65534)).unwrap_err().to_string();
            assert!(e.contains("its group"), "the refusal names the fix: {e}");
        }
    }
}
