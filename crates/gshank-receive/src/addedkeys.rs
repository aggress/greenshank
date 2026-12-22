//! Passkeys added from the phone (docs/passkey-add.md). A key the approver approves with a
//! touch of a key pinned by hand in `envs.toml` is written here by the root helper, and
//! counts 24 hours later, only while the key that approved it is still pinned by hand.
//!
//! - `passkeys-added.json`, beside `envs.toml`: root's, read by everyone (the receiver
//!   checks deploys as `gshank-recv`), written only under the helper's lock;
//! - `00-greenshank-passkeys.prom`, in root's own node_exporter folder, which no other
//!   account can write and which node_exporter reads first: the alert the monitoring pages on, so a
//!   compromised server can't hide an added key.

use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::Refused;
use crate::settings::Settings;

/// The file's name, beside `envs.toml`.
pub const FILE: &str = "passkeys-added.json";
/// The alert's name: `00-` so node_exporter reads it before any other file.
pub const ALERT: &str = "00-greenshank-passkeys.prom";
/// How long an added key waits before it counts.
pub const WAIT_SECS: u64 = 24 * 3600;
/// Keys and refusals together; a full file refuses new keys and never drops a refusal.
pub const MAX_ENTRIES: usize = 16;
const MAX_FILE: u64 = 64 << 10;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Added {
    /// `es256:<base64url>`, as `envs.toml` pins keys.
    pub key: String,
    pub name: String,
    pub origin: String,
    pub added_at: u64,
    pub active_from: u64,
    /// [`key_id`] of the hand-pinned key whose touch added it.
    pub approved_by: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct File {
    #[serde(default)]
    pub keys: Vec<Added>,
    /// [`key_id`]s the operator cancelled: never added again by any statement.
    #[serde(default)]
    pub refused: Vec<String>,
}

/// A key's full id: sha256 of its `es256:` text, in hex. (The short fingerprint is for
/// reading by eye only.)
pub fn key_id(pinned: &str) -> String {
    Sha256::digest(pinned.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

/// Where the file lives: beside the settings file.
pub fn path_for(settings: &Path) -> PathBuf {
    settings.with_file_name(FILE)
}

/// Read the file the safe way: no link, a plain file of root's (`owner`), written by no one
/// else, one link, small, in a folder of root's that no one else can write. `Ok(None)` when
/// it doesn't exist.
pub fn read(path: &Path, owner: u32) -> Result<Option<File>, Refused> {
    let mut f = match std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(Refused(format!("{}: {e}", path.display()))),
    };
    let dir = path.parent().ok_or_else(|| Refused("the added-keys file has no folder".into()))?;
    let d = std::fs::symlink_metadata(dir).map_err(|e| Refused(format!("{}: {e}", dir.display())))?;
    if !d.is_dir() || d.uid() != owner || d.mode() & 0o022 != 0 {
        return Err(Refused(format!("{} must be root's folder, not writable by others", dir.display())));
    }
    let m = f.metadata().map_err(|e| Refused(format!("{}: {e}", path.display())))?;
    if !m.is_file() || m.uid() != owner || m.mode() & 0o022 != 0 || m.nlink() != 1 || m.len() > MAX_FILE {
        return Err(Refused(format!("{} must be one plain file of root's, written by no one else, at most 64 KiB", path.display())));
    }
    let mut text = String::new();
    (&mut f).take(MAX_FILE + 1).read_to_string(&mut text).map_err(|e| Refused(format!("{}: {e}", path.display())))?;
    let file: File = serde_json::from_str(&text).map_err(|e| Refused(format!("{}: {e}", path.display())))?;
    if file.keys.len() + file.refused.len() > MAX_ENTRIES {
        return Err(Refused(format!("{} holds more than {MAX_ENTRIES} entries", path.display())));
    }
    Ok(Some(file))
}

/// Write `text` as `dir/name`: a new file (never a `.prom` name until it is complete), synced,
/// renamed over the old one, and the folder synced.
fn replace(dir: &Path, name: &str, text: &str) -> Result<(), Refused> {
    let tmp = dir.join(format!(".{name}.new"));
    let _ = std::fs::remove_file(&tmp);
    let mut f =
        std::fs::OpenOptions::new().write(true).create_new(true).mode(0o644).custom_flags(libc::O_NOFOLLOW).open(&tmp).map_err(|e| Refused(format!("{}: {e}", tmp.display())))?;
    // The mode against the umask: exactly 0644.
    // SAFETY: a valid fd.
    if unsafe { libc::fchmod(f.as_raw_fd(), 0o644) } != 0 {
        return Err(Refused(format!("{}: cannot set its mode", tmp.display())));
    }
    f.write_all(text.as_bytes()).and_then(|()| f.sync_all()).map_err(|e| Refused(format!("{}: {e}", tmp.display())))?;
    std::fs::rename(&tmp, dir.join(name)).map_err(|e| Refused(format!("{}: {e}", dir.join(name).display())))?;
    std::fs::File::open(dir).and_then(|d| d.sync_all()).map_err(|e| Refused(format!("{}: {e}", dir.display())))
}

/// The alert: one series per added key, `greenshank_passkey_active_from{fingerprint} <time>`.
/// The monitoring pages while one is in the future and tells once when one has just passed. Written
/// even with no keys, so a missing file is a gap, not "none".
pub fn alert_text(f: &File) -> String {
    let mut o = String::from(
        "# HELP greenshank_passkey_active_from When a passkey added from the phone can first approve (unix seconds), per key.\n# TYPE greenshank_passkey_active_from gauge\n",
    );
    for k in &f.keys {
        o.push_str(&format!("greenshank_passkey_active_from{{fingerprint=\"{}\"}} {}\n", crate::passkey::fingerprint(&k.key), k.active_from));
    }
    o.push_str(&format!(
        "# HELP greenshank_passkeys_refused Passkeys cancelled by hand.\n# TYPE greenshank_passkeys_refused gauge\ngreenshank_passkeys_refused {}\n",
        f.refused.len()
    ));
    o
}

/// Write the alert into `dir`, which must be root's (`owner`) and written by no one else.
pub fn write_alert(dir: &Path, owner: u32, f: &File) -> Result<(), Refused> {
    let d = std::fs::symlink_metadata(dir).map_err(|e| Refused(format!("the alert folder {}: {e}", dir.display())))?;
    if !d.is_dir() || d.uid() != owner || d.mode() & 0o022 != 0 {
        return Err(Refused(format!("the alert folder {} must be root's, written by no one else", dir.display())));
    }
    replace(dir, ALERT, &alert_text(f))
}

/// Where the helper keeps its files, and whose they must be (root on a machine; the test's
/// own uid in tests).
pub struct Paths<'a> {
    pub settings: &'a Path,
    pub alert_dir: &'a Path,
    pub run_dir: &'a Path,
    pub owner: u32,
}

/// The lock around every change to the file (`add-key`, `passkey-cancel`), so a cancel is
/// never lost to an add running at the same time: `<run_dir>/.passkeys.lock`, in a folder of
/// root's (`owner`) that no one else can write, waited for up to a minute.
fn lock(p: &Paths) -> Result<std::fs::File, Refused> {
    use std::os::unix::fs::DirBuilderExt;
    if !p.run_dir.exists() {
        std::fs::DirBuilder::new().mode(0o755).create(p.run_dir).map_err(|e| Refused(format!("{}: {e}", p.run_dir.display())))?;
    }
    let d = std::fs::symlink_metadata(p.run_dir).map_err(|e| Refused(format!("{}: {e}", p.run_dir.display())))?;
    if !d.is_dir() || d.uid() != p.owner || d.mode() & 0o022 != 0 {
        return Err(Refused(format!("{} must be root's folder, not writable by others", p.run_dir.display())));
    }
    let path = p.run_dir.join(".passkeys.lock");
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)
        .map_err(|e| Refused(format!("{}: {e}", path.display())))?;
    for _ in 0..300 {
        // SAFETY: a valid fd.
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(f);
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    Err(Refused("the added passkeys are busy (another add or cancel): run it again".into()))
}

/// What `add-key` reads on stdin, from the receiver.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub statement: String,
    pub approval: crate::passkey::Assertion,
}

/// The most `add-key` reads from its caller.
pub const MAX_REQUEST: u64 = 64 << 10;

/// `add-key`: check the touch over the add-key text against the keys pinned by hand for its
/// origin, then, under the lock, add the key (unless it is there or refused), alert first.
/// Returns what to tell the caller.
pub fn add(settings: &Settings, p: &Paths, req: &Request, now: u64) -> Result<String, Refused> {
    let a = gshank_statement::AddKey::parse(&req.statement).map_err(|e| Refused(format!("add-key: {e}")))?;
    a.check_fresh(now).map_err(|e| Refused(format!("add-key: {e}")))?;
    crate::passkey::parse_pinned_key(&a.key)?;
    // Only keys pinned by hand may add a key: `passkeys`, never `approvers`.
    let mut pinned: Vec<String> = settings.env.values().filter(|e| e.gated && e.origin.as_deref() == Some(a.origin.as_str())).flat_map(|e| e.passkeys.iter().cloned()).collect();
    pinned.sort();
    pinned.dedup();
    if pinned.is_empty() {
        return Err(Refused(format!("no gated env here has origin {} and a key pinned by hand", a.origin)));
    }
    let by = pinned
        .iter()
        .find(|k| crate::passkey::verify(&req.statement, &req.approval, &a.origin, std::slice::from_ref(k)).is_ok())
        .ok_or_else(|| Refused("the touch isn't by a key pinned by hand here".into()))?;
    let id = key_id(&a.key);
    let _lock = lock(p)?;
    let path = path_for(p.settings);
    // A broken file is never written over: its refusals would be lost.
    let mut f = read(&path, p.owner)?.unwrap_or_default();
    if f.refused.contains(&id) {
        return Err(Refused(format!("passkey {} was cancelled here; only an edit as root can add it again", crate::passkey::fingerprint(&a.key))));
    }
    if pinned.contains(&a.key) || f.keys.iter().any(|k| k.key == a.key) {
        return Ok(format!("passkey {} is already here", crate::passkey::fingerprint(&a.key)));
    }
    if f.keys.len() + f.refused.len() >= MAX_ENTRIES {
        return Err(Refused(format!("{} is full ({MAX_ENTRIES} keys and refusals)", path.display())));
    }
    f.keys.push(Added { key: a.key.clone(), name: a.name.clone(), origin: a.origin.clone(), added_at: now, active_from: now + WAIT_SECS, approved_by: key_id(by) });
    // The alert first: a key is never added without it.
    write_alert(p.alert_dir, p.owner, &f)?;
    let text = serde_json::to_string_pretty(&f).map_err(|e| Refused(e.to_string()))? + "\n";
    replace(path.parent().unwrap_or(Path::new("/")), FILE, &text)?;
    Ok(format!("passkey {} ({}) added; it can approve from {}", crate::passkey::fingerprint(&a.key), a.name, gshank_statement::format_time(now + WAIT_SECS)))
}

/// `passkey-cancel <fingerprint>`: drop an added key and refuse it for good. Root at the
/// machine only (the caller checks). On a broken file, the file is set aside, and a fresh one
/// keeps what can still be read from it: its refusals, and the cancelled key, refused.
pub fn cancel(p: &Paths, fingerprint: &str, now: u64) -> Result<String, Refused> {
    let _lock = lock(p)?;
    let path = path_for(p.settings);
    let dir = path.parent().unwrap_or(Path::new("/"));
    let (mut f, found, note) = match read(&path, p.owner) {
        Ok(f) => {
            let mut f = f.unwrap_or_default();
            let found = f.keys.iter().position(|k| crate::passkey::fingerprint(&k.key) == fingerprint).map(|i| f.keys.remove(i)).map(|k| (key_id(&k.key), k.name));
            (f, found, String::new())
        }
        Err(e) => {
            let aside = path.with_file_name(format!("{FILE}.broken-{now}"));
            std::fs::rename(&path, &aside).map_err(|e| Refused(format!("{}: {e}", path.display())))?;
            let loose: serde_json::Value = std::fs::read(&aside).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
            let mut f = File::default();
            for r in loose["refused"].as_array().into_iter().flatten().filter_map(|v| v.as_str()) {
                if r.len() == 64 && r.bytes().all(|b| b.is_ascii_hexdigit()) && !f.refused.iter().any(|x| x == r) {
                    f.refused.push(r.to_string());
                }
            }
            let found = loose["keys"].as_array().into_iter().flatten().find(|v| v["key"].as_str().is_some_and(|k| crate::passkey::fingerprint(k) == fingerprint)).map(|v| {
                let name: String = v["name"].as_str().unwrap_or("").chars().filter(|c| c.is_ascii_alphanumeric() || " ._-".contains(*c)).take(60).collect();
                (key_id(v["key"].as_str().unwrap_or_default()), name)
            });
            (f, found, format!(" (the old file was broken: {}; kept as {})", e.0, aside.display()))
        }
    };
    let said = match &found {
        Some((id, name)) => {
            if !f.refused.contains(id) {
                f.refused.push(id.clone());
            }
            format!("passkey {fingerprint} ({name}) cancelled and refused here{note}")
        }
        None if note.is_empty() => return Err(Refused(format!("no added passkey {fingerprint} here"))),
        None => format!("NOTHING was refused: no passkey {fingerprint} could be read here{note}"),
    };
    f.refused.truncate(MAX_ENTRIES);
    let text = serde_json::to_string_pretty(&f).map_err(|e| Refused(e.to_string()))? + "\n";
    replace(dir, FILE, &text)?;
    write_alert(p.alert_dir, p.owner, &f)?;
    Ok(said)
}

/// `passkey-list`: each added key, its state and fingerprint, for the operator at the machine.
pub fn list(p: &Paths, now: u64) -> Result<String, Refused> {
    let f = read(&path_for(p.settings), p.owner)?.unwrap_or_default();
    let mut o = String::new();
    for k in &f.keys {
        let state = if now >= k.active_from { "active".to_string() } else { format!("waiting until {}", gshank_statement::format_time(k.active_from)) };
        o.push_str(&format!("{}  {}  {state}; added {}\n", crate::passkey::fingerprint(&k.key), k.name, gshank_statement::format_time(k.added_at)));
    }
    o.push_str(&format!("{} added, {} refused\n", f.keys.len(), f.refused.len()));
    Ok(o)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use crate::passkey::testkit::{Knobs, ORIGIN, assertion, key, pinned};

    // 2026-10-29T09:30:00Z
    const NOW: u64 = 1_793_266_200;

    struct World {
        _d: tempfile::TempDir,
        settings: PathBuf,
        alert: PathBuf,
        run: PathBuf,
        me: u32,
    }

    fn world() -> World {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("recv");
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
        let alert = d.path().join("textfile-root");
        std::fs::create_dir(&alert).unwrap();
        std::fs::set_permissions(&alert, std::fs::Permissions::from_mode(0o755)).unwrap();
        let run = d.path().join("run");
        std::fs::create_dir(&run).unwrap();
        std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o755)).unwrap();
        let settings = root.join("envs.toml");
        std::fs::write(&settings, envs(&[pinned(&key(7))])).unwrap();
        // SAFETY: getuid never fails.
        let me = unsafe { libc::getuid() };
        World { _d: d, settings, alert, run, me }
    }

    fn envs(keys: &[String]) -> String {
        let list = keys.iter().map(|k| format!("\"{k}\"")).collect::<Vec<_>>().join(", ");
        format!("host = \"hub1\"\n[env.hub1-mon]\napp = \"mon\"\napp_dir = \"/services/mon\"\napp_user = \"mon\"\ngated = true\npasskeys = [{list}]\norigin = \"{ORIGIN}\"\n")
    }

    impl World {
        fn paths(&self) -> Paths<'_> {
            Paths { settings: &self.settings, alert_dir: &self.alert, run_dir: &self.run, owner: self.me }
        }
        fn settings(&self) -> Settings {
            Settings::load_as(&self.settings, self.me).unwrap()
        }
    }

    fn text(new: u8, from: &str, to: &str) -> String {
        format!(
            "greenshank-addkey/1\norigin={ORIGIN}\nkey={}\nname=desktop1\nmade={from}\nnot_before={from}\nnot_after={to}\nnonce=0123456789abcdef0123456789abcdef\n",
            pinned(&key(new))
        )
    }

    fn req(by: u8, new: u8) -> Request {
        req_at(by, new, "2026-10-29T09:00:00Z", "2026-10-29T10:00:00Z")
    }

    fn req_at(by: u8, new: u8, from: &str, to: &str) -> Request {
        let t = text(new, from, to);
        Request { approval: assertion(&key(by), &t, Knobs::default()), statement: t }
    }

    #[test]
    fn a_key_pinned_by_hand_adds_a_key_that_counts_after_24_hours() {
        let w = world();
        let out = add(&w.settings(), &w.paths(), &req(7, 9), NOW).unwrap();
        assert!(out.contains("added; it can approve from 2026-10-30T09:30:00Z"), "{out}");
        let s = w.settings();
        let env = s.env("hub1-mon").unwrap();
        assert!(!s.approvers(env, NOW + WAIT_SECS - 1).contains(&pinned(&key(9))), "not before its 24 hours");
        assert!(s.approvers(env, NOW + WAIT_SECS).contains(&pinned(&key(9))));
        assert_eq!(env.passkeys, vec![pinned(&key(7))], "passkeys stays the hand-pinned list");
        // The alert names it, read first, root's.
        let alert = std::fs::read_to_string(w.alert.join(ALERT)).unwrap();
        assert!(alert.contains(&format!("greenshank_passkey_active_from{{fingerprint=\"{}\"}} {}", crate::passkey::fingerprint(&pinned(&key(9))), NOW + WAIT_SECS)), "{alert}");
        assert_eq!(std::fs::metadata(w.alert.join(ALERT)).unwrap().permissions().mode() & 0o777, 0o644);
        assert_eq!(std::fs::metadata(path_for(&w.settings)).unwrap().permissions().mode() & 0o777, 0o644);
        // Again: nothing changes.
        assert!(add(&w.settings(), &w.paths(), &req(7, 9), NOW + 60).unwrap().contains("already here"));
        assert_eq!(w.settings().added.keys.len(), 1);
    }

    #[test]
    fn an_added_key_can_never_add_another() {
        let w = world();
        add(&w.settings(), &w.paths(), &req(7, 9), NOW).unwrap();
        // Even once active, key 9's touch adds nothing.
        let e = add(&w.settings(), &w.paths(), &req_at(9, 10, "2026-10-30T09:31:00Z", "2026-10-30T10:30:00Z"), NOW + WAIT_SECS + 120).unwrap_err();
        assert!(e.0.contains("isn't by a key pinned by hand"), "{e:?}");
        // Nor does a key pinned nowhere, or a touch for another text.
        assert!(add(&w.settings(), &w.paths(), &req(8, 10), NOW).is_err());
        let mut r = req(7, 10);
        r.statement = text(11, "2026-10-29T09:00:00Z", "2026-10-29T10:00:00Z");
        assert!(add(&w.settings(), &w.paths(), &r, NOW).is_err(), "the touch must be over exactly this text");
        assert_eq!(w.settings().added.keys.len(), 1);
    }

    #[test]
    fn an_added_key_falls_with_the_key_that_approved_it() {
        let w = world();
        add(&w.settings(), &w.paths(), &req(7, 9), NOW).unwrap();
        // The operator replaces their phone's key 7 with key 8, by hand.
        std::fs::write(&w.settings, envs(&[pinned(&key(8))])).unwrap();
        let s = w.settings();
        assert!(!s.approvers(s.env("hub1-mon").unwrap(), NOW + WAIT_SECS).contains(&pinned(&key(9))));
        // Another origin's env never gains it.
        std::fs::write(&w.settings, envs(&[pinned(&key(7))]).replace(ORIGIN, "https://other.example")).unwrap();
        let s = w.settings();
        assert!(!s.approvers(s.env("hub1-mon").unwrap(), NOW + WAIT_SECS).contains(&pinned(&key(9))));
    }

    #[test]
    fn a_cancelled_key_is_refused_for_good() {
        let w = world();
        add(&w.settings(), &w.paths(), &req(7, 9), NOW).unwrap();
        let fp = crate::passkey::fingerprint(&pinned(&key(9)));
        assert!(cancel(&w.paths(), &fp, NOW + 10).unwrap().contains("cancelled"));
        let s = w.settings();
        assert!(!s.approvers(s.env("hub1-mon").unwrap(), NOW + WAIT_SECS).contains(&pinned(&key(9))));
        assert!(!std::fs::read_to_string(w.alert.join(ALERT)).unwrap().contains(&fp), "the alert stops");
        let e = add(&w.settings(), &w.paths(), &req(7, 9), NOW + 20).unwrap_err();
        assert!(e.0.contains("was cancelled here"), "{e:?}");
        assert!(cancel(&w.paths(), &fp, NOW + 30).is_err(), "nothing left to cancel");
    }

    #[test]
    fn a_broken_file_is_never_written_over_and_cancel_keeps_the_refusal() {
        let w = world();
        add(&w.settings(), &w.paths(), &req(7, 9), NOW).unwrap();
        std::fs::write(path_for(&w.settings), "{ not json").unwrap();
        let s = w.settings();
        assert!(s.added_error.is_some() && s.added.keys.is_empty(), "none count");
        assert!(s.approvers(s.env("hub1-mon").unwrap(), NOW).contains(&pinned(&key(7))), "hand-pinned keys still do");
        assert!(add(&s, &w.paths(), &req(7, 10), NOW).is_err(), "add refuses a broken file");
        assert_eq!(std::fs::read_to_string(path_for(&w.settings)).unwrap(), "{ not json");
        // Cancel sets it aside and says plainly when nothing could be refused.
        assert!(cancel(&w.paths(), "0000-0000-0000", NOW).unwrap().contains("NOTHING was refused"));
        let f = read(&path_for(&w.settings), w.me).unwrap().unwrap();
        assert!(f.keys.is_empty());
        // Broken another way (an unknown field), but readable loosely: the key is refused.
        add(&w.settings(), &w.paths(), &req(7, 9), NOW).unwrap();
        let text = std::fs::read_to_string(path_for(&w.settings)).unwrap().replacen('{', "{\"extra\": 1,", 1);
        std::fs::write(path_for(&w.settings), text).unwrap();
        std::fs::set_permissions(path_for(&w.settings), std::fs::Permissions::from_mode(0o644)).unwrap();
        let fp = crate::passkey::fingerprint(&pinned(&key(9)));
        assert!(cancel(&w.paths(), &fp, NOW + 5).unwrap().contains("cancelled and refused here (the old file was broken"));
        assert!(add(&w.settings(), &w.paths(), &req(7, 9), NOW + 10).unwrap_err().0.contains("was cancelled here"));
        assert!(std::fs::read_dir(w.settings.parent().unwrap()).unwrap().any(|e| e.unwrap().file_name().to_string_lossy().starts_with("passkeys-added.json.broken-")));
    }

    #[test]
    fn the_file_is_read_only_when_it_is_safe() {
        let w = world();
        let p = path_for(&w.settings);
        // Whatever the umask: the mode each case means.
        let put = |p: &Path, t: &str| {
            std::fs::write(p, t).unwrap();
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o644)).unwrap();
        };
        let good = "{\"keys\":[],\"refused\":[]}";
        put(&p, good);
        assert!(read(&p, w.me).unwrap().is_some());
        assert!(read(&p, w.me + 1).is_err(), "someone else's");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o664)).unwrap();
        assert!(read(&p, w.me).is_err(), "group-writable");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::hard_link(&p, w.settings.with_file_name("other")).unwrap();
        assert!(read(&p, w.me).is_err(), "two links");
        std::fs::remove_file(w.settings.with_file_name("other")).unwrap();
        let target = w.settings.with_file_name("target");
        std::fs::rename(&p, &target).unwrap();
        std::os::unix::fs::symlink(&target, &p).unwrap();
        assert!(read(&p, w.me).is_err(), "a link");
        std::fs::remove_file(&p).unwrap();
        put(&p, &format!("{{\"keys\":[],\"refused\":[\"{}\"]}}", "a".repeat(70 << 10)));
        assert!(read(&p, w.me).is_err(), "too big");
        put(&p, "{\"keys\":[],\"refused\":[],\"extra\":1}");
        assert!(read(&p, w.me).is_err(), "unknown field");
        std::fs::remove_file(&p).unwrap();
        assert!(read(&p, w.me).unwrap().is_none(), "missing is none");
        std::fs::set_permissions(w.settings.parent().unwrap(), std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(read(&p, w.me).unwrap().is_none(), "missing is none, whatever the folder");
        put(&p, good);
        assert!(read(&p, w.me).is_err(), "a folder others can write");
    }

    #[test]
    fn no_key_is_added_without_its_alert() {
        let w = world();
        std::fs::set_permissions(&w.alert, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(add(&w.settings(), &w.paths(), &req(7, 9), NOW).unwrap_err().0.contains("alert folder"));
        assert!(w.settings().added.keys.is_empty());
    }

    #[test]
    fn the_window_and_the_size_limit_are_kept() {
        let w = world();
        assert!(add(&w.settings(), &w.paths(), &req(7, 9), NOW + 3600).unwrap_err().0.contains("not open"));
        // Full: keys and refusals together.
        for n in 0..MAX_ENTRIES as u8 {
            add(&w.settings(), &w.paths(), &req(7, 20 + n), NOW).unwrap();
        }
        assert!(add(&w.settings(), &w.paths(), &req(7, 60), NOW).unwrap_err().0.contains("full"));
    }
}
