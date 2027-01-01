//! Backups in backup format 1, which other apps on the same host share: one folder per
//! generation, each with its files and a manifest of their sha256s.
//!
//! `gshank-server backup --to <root>` adds one generation to `<root>`:
//! - `server.sqlite.zst`: a consistent copy of the database (`VACUUM INTO`), compressed;
//! - `server.toml`: the server's config;
//! - `MANIFEST.txt` and `SHA256SUMS`.
//!
//! Left out on purpose (docs/backups.md): the artifact store (release tarballs, which the targets
//! keep and a rebuild remakes), the build caches, and every key (ssh keys, the TLS
//! certificate). The database holds no secret: passkeys are public keys and approvals are
//! signatures.
//!
//! `restore --from <gen> --check` proves a generation restorable without touching live
//! data: its sums, its manifest, then the database decompressed into scratch, checked with
//! `integrity_check`, and its rows counted against the manifest.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use rusqlite::{Connection, OpenFlags};
use sha2::{Digest, Sha256};

pub const FORMAT: &str = "backup/1";
pub const PROJECT: &str = "greenshank";
pub const DB_FILE: &str = "server.sqlite.zst";
pub const CONFIG_FILE: &str = "server.toml";
pub const DEFAULT_KEEP: usize = 14;
/// A decompressed database larger than this is refused (a guard against a bomb in a
/// generation someone else wrote).
const MAX_DB: u64 = 2 << 30;
/// MANIFEST.txt, SHA256SUMS and server.toml are small; anything bigger is refused unread.
const MAX_SMALL: u64 = 1 << 20;

fn read_small(p: &Path) -> Result<String> {
    let m = fs::symlink_metadata(p).with_context(|| format!("cannot read {}", p.display()))?;
    ensure!(m.is_file() && m.len() <= MAX_SMALL, "{} is not a regular file of at most {MAX_SMALL} bytes", p.display());
    fs::read_to_string(p).with_context(|| format!("cannot read {}", p.display()))
}

/// `%Y%m%dT%H%M%SZ` for a Unix time in seconds.
pub fn stamp(secs: u64) -> String {
    let (y, mo, d, h, mi, s) = gshank_core::time::civil(secs);
    format!("{y:04}{mo:02}{d:02}T{h:02}{mi:02}{s:02}Z")
}

/// The stamp's own format, exactly: 8 digits, `T`, 6 digits, `Z`, and a real time.
pub fn is_stamp(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 16 || b[8] != b'T' || b[15] != b'Z' {
        return false;
    }
    if !b[..8].iter().chain(&b[9..15]).all(u8::is_ascii_digit) {
        return false;
    }
    let n = |r: std::ops::Range<usize>| s[r].parse::<u32>().unwrap_or(99);
    let (mo, d, h, mi, sec) = (n(4..6), n(6..8), n(9..11), n(11..13), n(13..15));
    (1..=12).contains(&mo) && (1..=31).contains(&d) && h < 24 && mi < 60 && sec < 60
}

fn rfc3339_of(stamp: &str) -> String {
    format!("{}-{}-{}T{}:{}:{}Z", &stamp[0..4], &stamp[4..6], &stamp[6..8], &stamp[9..11], &stamp[11..13], &stamp[13..15])
}

fn name_ok(n: &str) -> bool {
    let b = n.as_bytes();
    !b.is_empty() && b[0].is_ascii_alphanumeric() && b.iter().all(|c| c.is_ascii_alphanumeric() || b"._-".contains(c))
}

pub(crate) fn sha256_file(p: &Path) -> Result<String> {
    let mut f = File::open(p).with_context(|| format!("cannot open {}", p.display()))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

fn fsync_dir(p: &Path) -> Result<()> {
    File::open(p).and_then(|f| f.sync_all()).with_context(|| format!("cannot fsync {}", p.display()))
}

/// Rename without replacing anything (`renameat2(RENAME_NOREPLACE)`).
fn rename_noreplace(from: &Path, to: &Path) -> Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let a = CString::new(from.as_os_str().as_bytes())?;
    let b = CString::new(to.as_os_str().as_bytes())?;
    // SAFETY: both are valid NUL-terminated paths; AT_FDCWD resolves them as given.
    let r = unsafe { libc::renameat2(libc::AT_FDCWD, a.as_ptr(), libc::AT_FDCWD, b.as_ptr(), libc::RENAME_NOREPLACE) };
    if r != 0 {
        return Err(std::io::Error::last_os_error()).with_context(|| format!("cannot rename {} to {}", from.display(), to.display()));
    }
    Ok(())
}

/// A private scratch folder (0700), removed on drop.
struct Scratch(PathBuf);
impl Scratch {
    fn new(base: Option<&Path>) -> Result<Scratch> {
        let base = base.map(Path::to_path_buf).unwrap_or_else(std::env::temp_dir);
        for i in 0..100u32 {
            let p = base.join(format!("gshank-backup-{}-{}-{i}", std::process::id(), gshank_core::time::now_ms()));
            match fs::DirBuilder::new().mode(0o700).create(&p) {
                Ok(()) => return Ok(Scratch(p)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e).with_context(|| format!("cannot make a scratch folder in {}", base.display())),
            }
        }
        bail!("cannot make a scratch folder in {}", base.display())
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Every table's row count, and the schema version, of a database opened read-only.
fn counts(db: &Path) -> Result<(i64, BTreeMap<String, i64>)> {
    let c = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_ONLY).with_context(|| format!("cannot open {}", db.display()))?;
    // A generation may come from anyone: no triggers, views or functions from its schema run.
    c.pragma_update(None, "trusted_schema", "OFF")?;
    c.set_db_config(rusqlite::config::DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
    let check: String = c.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
    ensure!(check == "ok", "integrity_check of {}: {check}", db.display());
    let schema = crate::db::schema_version(&c)?;
    let mut st = c.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name")?;
    let names: Vec<String> = st.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
    let mut out = BTreeMap::new();
    for n in names {
        ensure!(!n.is_empty() && n.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'), "table name {n:?} is not [a-z_]+");
        let k: i64 = c.query_row(&format!("SELECT count(*) FROM \"{n}\""), [], |r| r.get(0))?;
        out.insert(n, k);
    }
    Ok((schema, out))
}

fn decompress(from: &Path, to: &Path) -> Result<()> {
    let f = File::open(from).with_context(|| format!("cannot open {}", from.display()))?;
    let mut d = zstd::stream::read::Decoder::new(f)?.take(MAX_DB + 1);
    let mut out = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(to)?;
    let n = std::io::copy(&mut d, &mut out)?;
    ensure!(n <= MAX_DB, "{} decompresses to more than {MAX_DB} bytes", from.display());
    out.sync_all()?;
    Ok(())
}

/// Lock `<root>/.lock` for the whole run; refuses if another run holds it.
fn lock(root: &Path) -> Result<File> {
    let p = root.join(".lock");
    let f = fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).mode(0o600).open(&p).with_context(|| format!("cannot open {}", p.display()))?;
    fs::set_permissions(&p, fs::Permissions::from_mode(0o600))?;
    // SAFETY: a valid open file descriptor.
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        bail!("another backup holds {}", p.display());
    }
    Ok(f)
}

/// Remove `.<stamp>.partial` and `.<stamp>.deleting` entries left by an earlier run, and nothing else.
fn sweep(root: &Path) -> Result<()> {
    for e in fs::read_dir(root)? {
        let e = e?;
        let n = e.file_name().to_string_lossy().into_owned();
        let leftover = n.strip_prefix('.').and_then(|r| r.strip_suffix(".partial").or_else(|| r.strip_suffix(".deleting"))).is_some_and(is_stamp);
        if leftover {
            fs::remove_dir_all(e.path()).with_context(|| format!("cannot remove {}", e.path().display()))?;
        }
    }
    Ok(())
}

/// Keep the newest `keep` generations; each older one is renamed `.<stamp>.deleting` first.
fn generations(root: &Path) -> Result<Vec<String>> {
    let mut gens: Vec<String> = fs::read_dir(root)?
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| is_stamp(n))
        .collect();
    gens.sort();
    Ok(gens)
}

fn prune(root: &Path, keep: usize) -> Result<Vec<String>> {
    let gens = generations(root)?;
    let old = gens.len().saturating_sub(keep);
    let mut gone = Vec::new();
    for g in gens.into_iter().take(old) {
        let del = root.join(format!(".{g}.deleting"));
        rename_noreplace(&root.join(&g), &del)?;
        fs::remove_dir_all(&del).with_context(|| format!("cannot remove {}", del.display()))?;
        gone.push(g);
    }
    fsync_dir(root)?;
    Ok(gone)
}

/// What a backup run did.
#[derive(Debug)]
pub struct Made {
    pub generation: PathBuf,
    pub rows: i64,
    pub pruned: Vec<String>,
}

/// Add one generation to `root` from the database `db` and the config file `config`.
pub fn backup(db: &Path, config: &Path, root: &Path, keep: usize) -> Result<Made> {
    ensure!(keep >= 1, "keep must be at least 1");
    let meta = fs::metadata(root).with_context(|| format!("{} is not there (make it 2750, owned by gshank and the reader group)", root.display()))?;
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid has no preconditions.
        let me = unsafe { libc::geteuid() };
        ensure!(meta.is_dir(), "{} is not a folder", root.display());
        ensure!(meta.mode() & 0o7777 == 0o2750 && meta.uid() == me, "{} must be mode 2750 and owned by this user (uid {me}), in the reader group", root.display());
    }
    let _lock = lock(root)?;
    sweep(root)?;
    let now = gshank_core::time::now_ms() / 1000;
    let st = stamp(now);
    ensure!(!root.join(&st).exists(), "{} already exists (two backups in one second)", root.join(&st).display());
    // A generation stamped later than now (a clock that was once wrong) would make prune
    // delete the new one at once.
    if let Some(later) = generations(root)?.into_iter().find(|g| g.as_str() > st.as_str()) {
        bail!("{} has a generation stamped {later}, later than now ({st}): move it aside first", root.display());
    }
    let partial = root.join(format!(".{st}.partial"));
    fs::DirBuilder::new().mode(0o2750).create(&partial).with_context(|| format!("cannot make {}", partial.display()))?;
    fs::set_permissions(&partial, fs::Permissions::from_mode(0o2750))?;
    match build(db, config, &partial, &st, now) {
        Ok(rows) => {
            let fin = root.join(&st);
            if let Err(e) = rename_noreplace(&partial, &fin) {
                let _ = fs::remove_dir_all(&partial);
                return Err(e);
            }
            fsync_dir(root)?;
            let pruned = prune(root, keep)?;
            Ok(Made { generation: fin, rows, pruned })
        }
        Err(e) => {
            let _ = fs::remove_dir_all(&partial);
            Err(e)
        }
    }
}

fn build(db: &Path, config: &Path, dir: &Path, st: &str, now: u64) -> Result<i64> {
    let scratch = Scratch::new(None)?;
    // A consistent copy while the server runs: VACUUM INTO, checked (db::copy).
    let copy = scratch.0.join("copy").join("server.sqlite");
    crate::db::copy(db, &copy)?;
    let (schema, rows) = counts(&copy)?;
    // Compress into the generation.
    {
        let mut src = File::open(&copy)?;
        let out = fs::OpenOptions::new().write(true).create_new(true).mode(0o640).open(dir.join(DB_FILE))?;
        let mut enc = zstd::stream::write::Encoder::new(out, 3)?;
        std::io::copy(&mut src, &mut enc)?;
        enc.finish()?.sync_all()?;
    }
    fs::copy(config, dir.join(CONFIG_FILE)).with_context(|| format!("cannot copy {}", config.display()))?;
    let mut m =
        format!("format {FORMAT}\nproject {PROJECT}\nstamp {st}\ntaken_at {}\nversion {}\nschema {schema}\n", gshank_core::time::rfc3339(now * 1000), crate::metrics::VERSION);
    for (t, k) in &rows {
        m.push_str(&format!("rows_{t} {k}\n"));
    }
    fs::OpenOptions::new().write(true).create_new(true).mode(0o640).open(dir.join("MANIFEST.txt"))?.write_all(m.as_bytes())?;
    let mut sums = String::new();
    for n in ["MANIFEST.txt", DB_FILE, CONFIG_FILE] {
        sums.push_str(&format!("{}  {n}\n", sha256_file(&dir.join(n))?));
    }
    fs::OpenOptions::new().write(true).create_new(true).mode(0o640).open(dir.join("SHA256SUMS"))?.write_all(sums.as_bytes())?;
    for n in ["MANIFEST.txt", DB_FILE, CONFIG_FILE, "SHA256SUMS"] {
        let p = dir.join(n);
        fs::set_permissions(&p, fs::Permissions::from_mode(0o640))?;
        File::open(&p)?.sync_all()?;
    }
    fsync_dir(dir)?;
    // Every file is in the root's group (the readers'), by the setgid bit on the root.
    {
        use std::os::unix::fs::MetadataExt;
        let gid = fs::metadata(dir.parent().context("no root")?)?.gid();
        for n in ["", "MANIFEST.txt", DB_FILE, CONFIG_FILE, "SHA256SUMS"] {
            let p = if n.is_empty() { dir.to_path_buf() } else { dir.join(n) };
            ensure!(fs::metadata(&p)?.gid() == gid, "{} is not in the root's group {gid}: is the root setgid?", p.display());
        }
    }
    // The generation proves itself before it is published.
    let ck = check_named(dir, st, Some(&scratch.0))?;
    Ok(ck.rows)
}

/// What a check found.
#[derive(Debug)]
pub struct Checked {
    pub manifest: BTreeMap<String, String>,
    pub schema: i64,
    pub rows: i64,
}

/// Verify a generation without touching live data (`restore --from <gen> --check`).
pub fn check(generation: &Path, scratch_base: Option<&Path>) -> Result<Checked> {
    let gname = generation.file_name().and_then(|n| n.to_str()).context("the generation's name must be text")?;
    ensure!(is_stamp(gname), "{gname} is not a generation name (YYYYMMDDTHHMMSSZ)");
    check_named(generation, gname, scratch_base)
}

/// `check`, for a folder whose stamp is `st` (a partial one while it is built).
fn check_named(generation: &Path, st: &str, scratch_base: Option<&Path>) -> Result<Checked> {
    ensure!(is_stamp(st), "{st} is not a stamp");
    // Only regular, well-named files.
    let mut files = BTreeSet::new();
    for e in fs::read_dir(generation).with_context(|| format!("cannot read {}", generation.display()))? {
        let e = e?;
        let n = e.file_name().to_str().context("a file name is not text")?.to_string();
        ensure!(name_ok(&n), "bad file name {n:?}");
        ensure!(e.file_type()?.is_file(), "{n} is not a regular file");
        files.insert(n);
    }
    ensure!(files.contains("SHA256SUMS"), "no SHA256SUMS");
    let sums = read_small(&generation.join("SHA256SUMS"))?;
    let mut listed = BTreeSet::new();
    for line in sums.lines() {
        let (h, n) = line.split_once("  ").with_context(|| format!("SHA256SUMS line {line:?}"))?;
        let n = n.strip_prefix("./").unwrap_or(n);
        ensure!(h.len() == 64 && h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)), "SHA256SUMS hash {h:?}");
        ensure!(name_ok(n) && n != "SHA256SUMS", "SHA256SUMS name {n:?}");
        ensure!(listed.insert(n.to_string()), "{n} listed twice in SHA256SUMS");
        ensure!(files.contains(n), "{n} is listed but not there");
        ensure!(sha256_file(&generation.join(n))? == h, "{n}: sha256 does not match");
    }
    let mut unlisted: Vec<_> = files.iter().filter(|f| *f != "SHA256SUMS" && !listed.contains(*f)).collect();
    unlisted.sort();
    ensure!(unlisted.is_empty(), "not in SHA256SUMS: {unlisted:?}");
    ensure!(listed.contains("MANIFEST.txt"), "MANIFEST.txt is not listed");
    let mut m = BTreeMap::new();
    for line in read_small(&generation.join("MANIFEST.txt"))?.lines() {
        let (k, v) = line.split_once(' ').with_context(|| format!("MANIFEST.txt line {line:?}"))?;
        ensure!(!k.is_empty() && k.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'), "MANIFEST.txt key {k:?}");
        ensure!(m.insert(k.to_string(), v.to_string()).is_none(), "MANIFEST.txt repeats {k}");
    }
    let get = |k: &str| m.get(k).map(String::as_str).with_context(|| format!("MANIFEST.txt has no {k}"));
    ensure!(get("format")? == FORMAT, "format {} is not {FORMAT}", get("format")?);
    ensure!(get("project")? == PROJECT, "project {} is not {PROJECT}", get("project")?);
    ensure!(get("stamp")? == st, "stamp {} is not the folder's name {st}", get("stamp")?);
    ensure!(get("taken_at")? == rfc3339_of(st), "taken_at {} does not match the stamp", get("taken_at")?);
    ensure!(!get("version")?.is_empty(), "MANIFEST.txt's version is empty");
    let schema: i64 = get("schema")?.parse().context("schema")?;
    ensure!(listed.contains(DB_FILE) && listed.contains(CONFIG_FILE), "{DB_FILE} or {CONFIG_FILE} is missing");
    let scratch = Scratch::new(scratch_base)?;
    let db = scratch.0.join("server.sqlite");
    decompress(&generation.join(DB_FILE), &db)?;
    let (got_schema, rows) = counts(&db)?;
    ensure!(got_schema == schema, "the database's schema is {got_schema}, the manifest says {schema}");
    let want: BTreeMap<&str, i64> = m.iter().filter_map(|(k, v)| k.strip_prefix("rows_").map(|t| (t, v.parse().unwrap_or(-1)))).collect();
    let have: BTreeMap<&str, i64> = rows.iter().map(|(t, k)| (t.as_str(), *k)).collect();
    ensure!(want == have, "row counts differ from the manifest: manifest {want:?}, database {have:?}");
    crate::config::Config::parse(&read_small(&generation.join(CONFIG_FILE))?).context("the saved server.toml does not parse")?;
    Ok(Checked { schema, rows: rows.values().sum(), manifest: m })
}

/// Put a generation's database back at `db`. Runs `check` first. Refuses while a server
/// answers on `socket`, or when run by anyone but the owner of the database's folder (a
/// root-owned database would stop the server). A database, or a `-wal` or `-shm` file left
/// beside it, is refused unless `replace`; with it, each is kept as
/// `<db>.pre-restore-<stamp>[-wal|-shm]`, the names SQLite pairs. The config is not
/// written: the saved copy is shown, to compare by hand.
/// Put the restored copy's mesh on hold, if its schema has the mesh (17 and later); an older
/// copy gets it on its first start, when its seq file disagrees.
fn hold_mesh(path: &Path) -> Result<()> {
    let mut c = rusqlite::Connection::open(path)?;
    let has: i64 = c.query_row("SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'mesh_state'", [], |r| r.get(0))?;
    if has == 1 {
        crate::mesh::set_hold(&mut c)?;
    }
    Ok(())
}

pub fn restore(generation: &Path, db: &Path, socket: &Path, replace: bool) -> Result<Checked> {
    use std::os::unix::fs::MetadataExt;
    let ck = check(generation, None)?;
    if std::os::unix::net::UnixStream::connect(socket).is_ok() {
        bail!("a server answers on {}: stop gshank-server first", socket.display());
    }
    let parent = db.parent().filter(|p| !p.as_os_str().is_empty()).context("the database needs a folder")?;
    // SAFETY: geteuid has no preconditions.
    let me = unsafe { libc::geteuid() };
    let owner = fs::metadata(parent).with_context(|| format!("cannot read {}", parent.display()))?.uid();
    ensure!(owner == me, "run restore as the owner of {} (uid {owner}), not uid {me}", parent.display());
    let st = &ck.manifest["stamp"];
    let with = |suffix: &str| PathBuf::from(format!("{}{suffix}", db.display()));
    let present: Vec<&str> = ["", "-wal", "-shm"].into_iter().filter(|x| fs::symlink_metadata(with(x)).is_ok()).collect();
    if !present.is_empty() && !replace {
        let names: Vec<String> = present.iter().map(|x| with(x).display().to_string()).collect();
        bail!("{} exist: pass --replace to keep them as {}.pre-restore-{st}[-wal|-shm] and put the backup in place", names.join(", "), db.display());
    }
    let tmp = parent.join(format!(".{}.restoring", db.file_name().and_then(|n| n.to_str()).unwrap_or("db")));
    let _ = fs::remove_file(&tmp);
    decompress(&generation.join(DB_FILE), &tmp)?;
    // What lands is what was checked: the same schema and counts, read from this copy.
    let (schema, rows) = counts(&tmp).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })?;
    if schema != ck.schema || rows.values().sum::<i64>() != ck.rows {
        let _ = fs::remove_file(&tmp);
        bail!("the generation changed while it was restored: check it again");
    }
    // The mesh hold: a restored server may have forgotten later statements, so
    // it takes no mesh request or approval until the approver has compared it with the hosts.
    hold_mesh(&tmp).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })?;
    for x in present {
        rename_noreplace(&with(x), &PathBuf::from(format!("{}.pre-restore-{st}{x}", db.display())))?;
    }
    rename_noreplace(&tmp, db)?;
    fsync_dir(parent)?;
    Ok(ck)
}

/// What a rehearsal found: the check, and what the throwaway server served.
#[derive(Debug)]
pub struct Rehearsed {
    pub checked: Checked,
    pub served: BTreeMap<&'static str, i64>,
}

/// The lists a rehearsal asks the throwaway server for, each with the table it counts. The
/// API returns at most `LIST_MAX` builds or deployments, so a longer table is compared at that.
const SERVED: [(&str, &str); 4] = [("projects", "/v1/projects"), ("envs", "/v1/envs"), ("builds", "/v1/builds?limit=500"), ("deployments", "/v1/deployments?limit=500")];

/// One GET over a unix socket, as HTTP/1.0 (no chunking): the status and the JSON body.
fn get(socket: &Path, path: &str) -> Result<(u16, serde_json::Value)> {
    let mut s = std::os::unix::net::UnixStream::connect(socket)?;
    s.set_read_timeout(Some(std::time::Duration::from_secs(30)))?;
    write!(s, "GET {path} HTTP/1.0\r\nHost: rehearsal\r\n\r\n")?;
    let mut buf = Vec::new();
    s.take(64 << 20).read_to_end(&mut buf)?;
    let text = String::from_utf8(buf).context("the answer is not text")?;
    let (head, body) = text.split_once("\r\n\r\n").context("the answer has no head")?;
    let status = head.split(' ').nth(1).and_then(|c| c.parse().ok()).context("the answer has no status")?;
    Ok((status, serde_json::from_str(body).with_context(|| format!("GET {path}: the body is not JSON"))?))
}

/// Rehearse a restore (app2's `restore --rehearse`): check the generation, put its
/// database in a private folder inside `scratch`, start a throwaway server on it (a socket in
/// that folder; no web page, network, ssh, build host, metrics or mesh) and see that it serves
/// the manifest's rows. No production path is read or written, and the folder is removed after.
pub fn rehearse(generation: &Path, scratch: &Path) -> Result<Rehearsed> {
    // On a thread of its own: its runtime may not be made or dropped inside the caller's.
    std::thread::scope(|sc| sc.spawn(|| rehearse_here(generation, scratch)).join().unwrap_or_else(|_| Err(anyhow::anyhow!("the rehearsal panicked"))))
}

fn rehearse_here(generation: &Path, scratch: &Path) -> Result<Rehearsed> {
    use crate::config::{Config, Role};
    let checked = check(generation, Some(scratch))?;
    let dir = Scratch::new(Some(scratch))?;
    let db = dir.0.join("server.sqlite");
    decompress(&generation.join(DB_FILE), &db)?;
    hold_mesh(&db)?;
    fs::DirBuilder::new().mode(0o700).create(dir.0.join("artifacts"))?;
    // A Unix socket's path must fit in 108 bytes. In a deep scratch folder (a release build's, or
    // a drill's) it is named through an open handle on the folder, /proc/self/fd/<n>/cli.sock,
    // which stays short; the handle is held until the rehearsal ends.
    let mut socket = dir.0.join("cli.sock");
    let _handle;
    if socket.as_os_str().len() > 100 {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::OpenOptionsExt;
        let h = fs::OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW).open(&dir.0)?;
        socket = PathBuf::from(format!("/proc/self/fd/{}/cli.sock", h.as_raw_fd()));
        _handle = h;
    }
    let config = Config {
        root_steps: Default::default(),
        build_reads: None,
        mesh: None,
        socket: socket.clone(),
        db,
        artifacts: dir.0.join("artifacts"),
        ssh: None,
        build: None,
        build_host: None,
        metrics: None,
        agent_user: None,
        web: None,
        users: BTreeMap::from([("rehearsal".to_string(), Role::Owner.into())]),
    };
    // SAFETY: geteuid has no preconditions.
    let users = std::collections::HashMap::from([(unsafe { libc::geteuid() }, "rehearsal".to_string())]);
    // Few threads: app2's drill allows 64 tasks in all.
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).max_blocking_threads(4).enable_all().build()?;
    let server = rt.spawn(async move { crate::api::serve(&config, users).await });
    let mut up = false;
    for _ in 0..600 {
        if server.is_finished() {
            break;
        }
        if std::os::unix::net::UnixStream::connect(&socket).is_ok() {
            up = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    if !up {
        let why = if server.is_finished() { rt.block_on(server).map(|r| r.err().map(|e| format!("{e:#}"))).ok().flatten() } else { None };
        bail!("the throwaway server did not start: {}", why.unwrap_or_else(|| "no answer in 30 s".into()));
    }
    let result = (|| {
        let (code, v) = get(&socket, "/v1/health")?;
        ensure!(code == 200, "GET /v1/health answered {code}: {v}");
        let mut served = BTreeMap::new();
        for (table, path) in SERVED {
            let (code, v) = get(&socket, path)?;
            ensure!(code == 200, "GET {path} answered {code}: {v}");
            let n = v.as_array().with_context(|| format!("GET {path} is not a list"))?.len() as i64;
            let want = checked.manifest.get(&format!("rows_{table}")).and_then(|v| v.parse::<i64>().ok()).with_context(|| format!("MANIFEST.txt has no rows_{table}"))?;
            ensure!(n == want.min(i64::from(crate::api::LIST_MAX)), "the server serves {n} {table}, the manifest has {want}");
            served.insert(table, n);
        }
        Ok(served)
    })();
    rt.shutdown_timeout(std::time::Duration::from_secs(5));
    Ok(Rehearsed { checked, served: result? })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> (tempfile::TempDir, PathBuf, PathBuf, PathBuf) {
        let t = tempfile::tempdir().unwrap();
        let db = t.path().join("state").join("server.db");
        fs::create_dir(db.parent().unwrap()).unwrap();
        let c = crate::db::open(&db).unwrap();
        for i in 0..5 {
            c.execute("INSERT INTO audit (at_ms, actor, via, action, detail, outcome) VALUES (?1, 'a', 'cli', 'GET /', '', 200)", [i]).unwrap();
        }
        drop(c);
        let cfg = t.path().join("server.toml");
        fs::write(&cfg, "socket = \"/run/x.sock\"\ndb = \"/x.db\"\nartifacts = \"/a\"\n[users]\nalice = \"owner\"\n").unwrap();
        let root = t.path().join("backups");
        fs::DirBuilder::new().mode(0o2750).create(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o2750)).unwrap();
        (t, db, cfg, root)
    }

    #[test]
    fn stamps() {
        assert_eq!(stamp(0), "19700101T000000Z");
        assert!(is_stamp("20261020T051000Z"));
        for bad in ["20261020T051000", "2026102OT051000Z", "20261320T051000Z", "20261020T241000Z", "x"] {
            assert!(!is_stamp(bad), "{bad}");
        }
        assert_eq!(rfc3339_of("20261020T051000Z"), "2026-10-20T05:10:00Z");
    }

    #[test]
    fn backup_then_check_then_restore() {
        let (t, db, cfg, root) = setup();
        let made = backup(&db, &cfg, &root, 14).unwrap();
        let g = &made.generation;
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode(g), 0o2750);
        let mut names: Vec<_> = fs::read_dir(g).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        names.sort();
        assert_eq!(names, ["MANIFEST.txt", "SHA256SUMS", "server.sqlite.zst", "server.toml"]);
        for n in &names {
            assert_eq!(mode(&g.join(n)), 0o640, "{n}");
        }
        let ck = check(g, None).unwrap();
        assert_eq!(ck.manifest["project"], "greenshank");
        // No leftovers in the root but the lock and the generation.
        let left: Vec<_> = fs::read_dir(&root).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).filter(|n| n != ".lock").collect();
        assert_eq!(left.len(), 1);
        // Restore refuses an existing database, then replaces it with --replace.
        let sock = t.path().join("none.sock");
        assert!(restore(g, &db, &sock, false).unwrap_err().to_string().contains("--replace"));
        restore(g, &db, &sock, true).unwrap();
        assert!(counts(&db).is_ok());
        let st = &ck.manifest["stamp"];
        assert!(PathBuf::from(format!("{}.pre-restore-{st}", db.display())).exists());
        // Restoring into a new place works with no --replace.
        let fresh = t.path().join("fresh.db");
        restore(g, &fresh, &sock, false).unwrap();
    }

    #[test]
    fn restore_refuses_a_running_server() {
        let (t, db, cfg, root) = setup();
        let g = backup(&db, &cfg, &root, 14).unwrap().generation;
        let sock = t.path().join("live.sock");
        let _l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        assert!(restore(&g, &t.path().join("n.db"), &sock, false).unwrap_err().to_string().contains("stop gshank-server"));
    }

    #[test]
    fn a_rehearsal_in_a_deep_folder_still_serves() {
        // A release build's scratch folder is deep: the socket is named through a handle (builds 125, 126).
        let (t, db, cfg, root) = setup();
        let m = backup(&db, &cfg, &root, 3).unwrap();
        let scratch = t.path().join("s".repeat(100));
        fs::create_dir(&scratch).unwrap();
        let r = rehearse(&m.generation, &scratch).unwrap();
        assert_eq!(r.served.get("projects"), Some(&0));
        assert_eq!(fs::read_dir(&scratch).unwrap().count(), 0, "nothing left");
    }

    #[test]
    fn a_rehearsal_serves_the_backup_and_leaves_nothing() {
        let (t, db, cfg, root) = setup();
        let c = crate::db::open(&db).unwrap();
        crate::db::add_project(&c, "hello", "git@x:hello.git", 1, "alice").unwrap();
        drop(c);
        let m = backup(&db, &cfg, &root, 3).unwrap();
        let scratch = t.path().join("scratch");
        fs::create_dir(&scratch).unwrap();
        let r = rehearse(&m.generation, &scratch).unwrap();
        assert_eq!(r.served.get("projects"), Some(&1));
        assert_eq!(r.served.get("deployments"), Some(&0));
        // Over the list cap: 501 builds are served as 500, and still pass.
        let c = crate::db::open(&db).unwrap();
        for i in 0..501 {
            crate::db::new_build(&c, "hello", &format!("{i:040}"), "v", "r", 1).unwrap();
        }
        drop(c);
        let root2 = t.path().join("backups2");
        fs::DirBuilder::new().mode(0o2750).create(&root2).unwrap();
        fs::set_permissions(&root2, fs::Permissions::from_mode(0o2750)).unwrap();
        let m2 = backup(&db, &cfg, &root2, 3).unwrap();
        assert_eq!(rehearse(&m2.generation, &scratch).unwrap().served.get("builds"), Some(&500));
        assert_eq!(fs::read_dir(&scratch).unwrap().count(), 0, "the scratch folder is left empty");
        // The live database is untouched, and a tampered generation is refused before any server starts.
        assert_eq!(crate::db::projects(&crate::db::open(&db).unwrap()).unwrap().len(), 1);
        fs::write(m.generation.join(CONFIG_FILE), "x").unwrap();
        assert!(rehearse(&m.generation, &scratch).is_err());
        assert_eq!(fs::read_dir(&scratch).unwrap().count(), 0);
    }

    #[test]
    fn check_refuses_tampering() {
        let (_t, db, cfg, root) = setup();
        let g = backup(&db, &cfg, &root, 14).unwrap().generation;
        let chmod = |p: &Path| fs::set_permissions(p, fs::Permissions::from_mode(0o644)).unwrap();
        // An extra file.
        fs::write(g.join("extra"), "x").unwrap();
        assert!(check(&g, None).unwrap_err().to_string().contains("not in SHA256SUMS"));
        fs::remove_file(g.join("extra")).unwrap();
        // A changed file.
        chmod(&g.join(CONFIG_FILE));
        fs::write(g.join(CONFIG_FILE), "socket = 1\n").unwrap();
        assert!(check(&g, None).unwrap_err().to_string().contains("sha256 does not match"));
    }

    #[test]
    fn check_refuses_a_manifest_that_lies_about_rows() {
        let (_t, db, cfg, root) = setup();
        let g = backup(&db, &cfg, &root, 14).unwrap().generation;
        let m = fs::read_to_string(g.join("MANIFEST.txt")).unwrap().replace("rows_audit 5", "rows_audit 6");
        for n in ["MANIFEST.txt", "SHA256SUMS"] {
            fs::set_permissions(g.join(n), fs::Permissions::from_mode(0o644)).unwrap();
        }
        fs::write(g.join("MANIFEST.txt"), &m).unwrap();
        let sums: String = ["MANIFEST.txt", DB_FILE, CONFIG_FILE].iter().map(|n| format!("{}  {n}\n", sha256_file(&g.join(n)).unwrap())).collect();
        fs::write(g.join("SHA256SUMS"), sums).unwrap();
        assert!(check(&g, None).unwrap_err().to_string().contains("row counts differ"));
    }

    #[test]
    fn prune_keeps_the_newest_and_sweep_removes_only_its_own() {
        let (_t, db, cfg, root) = setup();
        for s in ["20200101T000000Z", "20200102T000000Z", "20200103T000000Z"] {
            fs::create_dir(root.join(s)).unwrap();
        }
        fs::create_dir(root.join(".20200101T000000Z.partial")).unwrap();
        fs::create_dir(root.join(".keepme.partial")).unwrap();
        fs::create_dir(root.join("notes")).unwrap();
        let made = backup(&db, &cfg, &root, 2).unwrap();
        assert_eq!(made.pruned, ["20200101T000000Z", "20200102T000000Z"]);
        let mut left: Vec<_> = fs::read_dir(&root).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        left.sort();
        let gen_name = made.generation.file_name().unwrap().to_str().unwrap().to_string();
        assert_eq!(left, vec![".keepme.partial".to_string(), ".lock".into(), "20200103T000000Z".into(), gen_name, "notes".into()]);
    }

    fn rows_of(db: &Path) -> i64 {
        Connection::open(db).unwrap().query_row("SELECT count(*) FROM audit", [], |r| r.get(0)).unwrap()
    }

    #[test]
    fn replace_keeps_the_old_wal_with_its_database() {
        let (t, db, cfg, root) = setup();
        let g = backup(&db, &cfg, &root, 14).unwrap().generation;
        // A live database whose newest rows are only in its WAL (a server that crashed).
        let c = Connection::open(&db).unwrap();
        c.pragma_update(None, "wal_autocheckpoint", 0).unwrap();
        for i in 0..7 {
            c.execute("INSERT INTO audit (at_ms, actor, via, action, detail, outcome) VALUES (?1, 'b', 'cli', 'GET /', '', 200)", [i]).unwrap();
        }
        let wal = PathBuf::from(format!("{}-wal", db.display()));
        assert!(fs::metadata(&wal).unwrap().len() > 0);
        // Copy the files as a crash would leave them, then let go.
        let crashed = t.path().join("crashed");
        fs::create_dir(&crashed).unwrap();
        for x in ["", "-wal", "-shm"] {
            fs::copy(format!("{}{x}", db.display()), crashed.join(format!("server.db{x}"))).unwrap();
        }
        drop(c);
        let db2 = crashed.join("server.db");
        let sock = t.path().join("none.sock");
        assert!(restore(&g, &db2, &sock, false).unwrap_err().to_string().contains("--replace"));
        let ck = restore(&g, &db2, &sock, true).unwrap();
        let st = &ck.manifest["stamp"];
        assert_eq!(rows_of(&db2), 5);
        assert_eq!(rows_of(&crashed.join(format!("server.db.pre-restore-{st}"))), 12, "the kept copy lost its WAL");
    }

    #[test]
    fn a_stale_wal_without_its_database_is_refused() {
        let (t, db, cfg, root) = setup();
        let g = backup(&db, &cfg, &root, 14).unwrap().generation;
        let fresh = t.path().join("fresh.db");
        fs::write(format!("{}-wal", fresh.display()), b"old").unwrap();
        let sock = t.path().join("none.sock");
        assert!(restore(&g, &fresh, &sock, false).unwrap_err().to_string().contains("--replace"));
        restore(&g, &fresh, &sock, true).unwrap();
        assert_eq!(rows_of(&fresh), 5);
    }

    #[test]
    fn a_generation_stamped_in_the_future_stops_the_backup() {
        let (_t, db, cfg, root) = setup();
        fs::create_dir(root.join("20991103T000000Z")).unwrap();
        assert!(backup(&db, &cfg, &root, 2).unwrap_err().to_string().contains("later than now"));
        assert!(root.join("20991103T000000Z").exists());
    }

    #[test]
    fn a_root_without_2750_is_refused() {
        let (_t, db, cfg, root) = setup();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(backup(&db, &cfg, &root, 2).unwrap_err().to_string().contains("2750"));
    }

    #[test]
    fn check_refuses_odd_contents() {
        let (_t, db, cfg, root) = setup();
        let g = backup(&db, &cfg, &root, 14).unwrap().generation;
        let w = |p: &Path| fs::set_permissions(p, fs::Permissions::from_mode(0o750)).unwrap();
        w(&g);
        std::os::unix::fs::symlink("/etc/passwd", g.join("link")).unwrap();
        assert!(check(&g, None).unwrap_err().to_string().contains("not a regular file"));
        fs::remove_file(g.join("link")).unwrap();
        fs::write(g.join(".hidden"), "x").unwrap();
        assert!(check(&g, None).unwrap_err().to_string().contains("bad file name"));
        fs::remove_file(g.join(".hidden")).unwrap();
        fs::create_dir(g.join("sub")).unwrap();
        assert!(check(&g, None).is_err());
        fs::remove_dir(g.join("sub")).unwrap();
        // A partial's name is not a generation's.
        let p = root.join(".20200101T000000Z.partial");
        fs::create_dir(&p).unwrap();
        assert!(check(&p, None).unwrap_err().to_string().contains("not a generation name"));
        check(&g, None).unwrap();
    }

    #[test]
    fn check_refuses_a_repeated_manifest_key() {
        let (_t, db, cfg, root) = setup();
        let g = backup(&db, &cfg, &root, 14).unwrap().generation;
        for n in ["MANIFEST.txt", "SHA256SUMS"] {
            fs::set_permissions(g.join(n), fs::Permissions::from_mode(0o644)).unwrap();
        }
        let m = fs::read_to_string(g.join("MANIFEST.txt")).unwrap() + "project greenshank\n";
        fs::write(g.join("MANIFEST.txt"), m).unwrap();
        let sums: String = ["MANIFEST.txt", DB_FILE, CONFIG_FILE].iter().map(|n| format!("{}  {n}\n", sha256_file(&g.join(n)).unwrap())).collect();
        fs::write(g.join("SHA256SUMS"), sums).unwrap();
        assert!(check(&g, None).unwrap_err().to_string().contains("repeats project"));
    }

    #[test]
    fn a_second_run_is_refused_while_one_holds_the_lock() {
        let (_t, db, cfg, root) = setup();
        let _held = lock(&root).unwrap();
        assert!(backup(&db, &cfg, &root, 14).unwrap_err().to_string().contains("another backup"));
    }
}
