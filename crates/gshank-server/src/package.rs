//! Turning a finished release build into an artifact: a `.tar.zst` that is byte-for-byte
//! reproducible (sorted entries, fixed times, owners and modes, fixed compression level),
//! so an independent rebuild of the same commit (v3) gets the same fingerprint.
//!
//! Layout: `bin/<name>` for each binary, then each included repo path as it is
//! (`deploy/install.sh`, `deploy/health.sh`, ...). Symlinks and special files are refused:
//! the receiver would refuse them too.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CString;
use std::io::Read;
use std::os::fd::{AsFd, AsRawFd, FromRawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};

/// O_NOFOLLOW on Linux.
const O_NOFOLLOW: i32 = 0o400000;
/// O_NONBLOCK on Linux: a FIFO planted where a file should be can't block a read.
const O_NONBLOCK: i32 = libc::O_NONBLOCK;

/// One file going into the artifact.
struct Entry {
    path: String,
    source: PathBuf,
    executable: bool,
    /// A server-downloaded file: read with O_NOFOLLOW and refused if not a regular file,
    /// and always mode 0644.
    fetched: bool,
    /// Bytes the server supplies itself (the declared flags), instead of a file.
    data: Option<Vec<u8>>,
}

/// Where the release's declarations ride inside the artifact, for the target to read.
pub const DECLARED: &str = ".gshank/release.json";

/// Where the n-th root file rides inside the artifact: `.gshank/root/<n>`.
pub fn root_path(n: usize) -> String {
    format!(".gshank/root/{n}")
}

/// One root file as the release declares it (in [`DECLARED`]'s `root` list), in order.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootEntry {
    pub dest: String,
    /// Lowercase hex sha256 of the file's bytes.
    pub sha256: String,
}

/// Read each `[[root]]` file from the source tree at `src` (never through a link: walk with
/// `libc::openat` from a handle on `src`, each folder part `O_NOFOLLOW|O_DIRECTORY|O_CLOEXEC`
/// and the file `O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC`, which must be regular; at most
/// `MAX_ROOT_FILE + 1` bytes read), check it is reviewable
/// text (`gshank_core::rootfile::check_text`), and return the list to declare, in order.
/// An error names the `src` and why.
pub fn root_list(src: &Path, specs: &[gshank_core::RootSpec]) -> Result<Vec<RootEntry>> {
    // `src` itself is opened once; every part after it is opened with openat relative to
    // the handle on its folder, so no path is ever re-opened by name through a link.
    let base = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | O_NOFOLLOW | libc::O_CLOEXEC)
        .open(src)
        .with_context(|| format!("cannot read {}", src.display()))?;
    let mut out = Vec::new();
    for s in specs {
        let parts: Vec<&str> = s.src.split('/').collect();
        if parts.iter().any(|p| p.is_empty() || *p == "." || *p == ".." || p.starts_with('-')) {
            bail!("root src = {:?} is not a plain repo-relative path", s.src);
        }
        let mut dir = base.try_clone()?;
        for part in &parts[..parts.len() - 1] {
            dir = openat(&dir, part, true).with_context(|| format!("root file {} (folder {part})", s.src))?;
        }
        let file = openat(&dir, parts.last().expect("split yields at least one part"), false).with_context(|| format!("root file {}", s.src))?;
        if !file.metadata()?.is_file() {
            bail!("root file {} is not a regular file", s.src);
        }
        let mut data = Vec::new();
        file.take(gshank_core::rootfile::MAX_ROOT_FILE as u64 + 1).read_to_end(&mut data)?;
        gshank_core::rootfile::check_text(&data).map_err(anyhow::Error::msg).with_context(|| format!("root file {} is not reviewable text", s.src))?;
        let sha256: String = Sha256::digest(&data).iter().map(|b| format!("{b:02x}")).collect();
        out.push(RootEntry { dest: s.dest.clone(), sha256 });
    }
    Ok(out)
}

/// `openat` from a folder handle: a folder part (`dir = true`) with
/// `O_NOFOLLOW|O_DIRECTORY|O_CLOEXEC`, a file part with `O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC`
/// (a FIFO where the file should be must never block). The fd is wrapped so it closes.
fn openat(dir: &std::fs::File, name: &str, is_dir: bool) -> Result<std::fs::File> {
    let c = CString::new(name).context("a root path holds a NUL byte")?;
    let name = c.to_string_lossy().into_owned();
    let flags = libc::O_RDONLY | O_NOFOLLOW | libc::O_CLOEXEC | if is_dir { libc::O_DIRECTORY } else { O_NONBLOCK };
    let fd = unsafe { libc::openat(dir.as_fd().as_raw_fd(), c.as_ptr(), flags) };
    if fd < 0 {
        bail!("{name}: {}", std::io::Error::last_os_error());
    }
    Ok(unsafe { std::fs::File::from_raw_fd(fd) })
}

/// Check, in a finished artifact, that the `.gshank/` folder holds exactly [`DECLARED`] and
/// `.gshank/root/0` … `.gshank/root/<len-1>` for `root`, nothing else, and that each root
/// file's bytes are text (`check_text`) with the declared sha256. The package job (the
/// build user) made the artifact, so nothing in it is trusted.
pub fn check_root(bytes: &[u8], root: &[RootEntry]) -> Result<()> {
    const MAX_UNPACKED: u64 = 4 << 30;
    let dec = zstd::Decoder::new(bytes).context("the artifact is not zstd")?;
    let mut ar = tar::Archive::new(dec.take(MAX_UNPACKED));
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut declared = false;
    let mut files: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
    for e in ar.entries().context("the artifact is not a tar")? {
        let e = e.context("bad tar entry")?;
        // The raw path string decides: a `./` spelling is refused outright, and anything
        // that is or sits under `.gshank` must be exactly one of the declared entries.
        // The raw bytes, not `path()`, which tidies a `./` away.
        let path = std::str::from_utf8(&e.path_bytes()).context("a path in the artifact is not UTF-8")?.to_string();
        if path.starts_with("./") {
            bail!("the artifact has an entry spelled {path:?}");
        }
        if path != ".gshank" && !path.starts_with(".gshank/") {
            continue;
        }
        if !seen.insert(path.clone()) {
            bail!("the artifact lists {path} twice");
        }
        if !e.header().entry_type().is_file() {
            bail!("the artifact holds something that isn't a regular file at {path}");
        }
        if path == DECLARED {
            declared = true;
            continue;
        }
        if path == ".gshank" {
            bail!("the artifact lists .gshank itself as a file");
        }
        let Some(rest) = path.strip_prefix(".gshank/root/") else {
            bail!("the artifact holds {path} under .gshank/, which the release does not declare");
        };
        let Ok(n) = rest.parse::<usize>() else {
            bail!("the artifact holds {path} under .gshank/, which the release does not declare");
        };
        if n >= root.len() || path != root_path(n) {
            bail!("the artifact holds {path} under .gshank/, which the release does not declare");
        }
        let mut data = Vec::new();
        e.take(gshank_core::rootfile::MAX_ROOT_FILE as u64 + 1).read_to_end(&mut data)?;
        files.insert(n, data);
    }
    if !declared {
        bail!("the artifact lacks .gshank/release.json");
    }
    for (n, r) in root.iter().enumerate() {
        let Some(data) = files.get(&n) else {
            bail!("the artifact lacks {}", root_path(n));
        };
        gshank_core::rootfile::check_text(data).map_err(anyhow::Error::msg).with_context(|| format!("root file {} in the artifact is not reviewable text", root_path(n)))?;
        let got: String = Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect();
        if got != r.sha256 {
            bail!("the root file {} in the artifact is not what the release declared", root_path(n));
        }
    }
    Ok(())
}

/// What a release ships, from `gshank.toml`'s `[release]`.
pub struct Contents<'a> {
    /// Binary names, taken from `<target_dir>/release/<name>`.
    pub binaries: &'a [String],
    /// Repo-relative files or folders copied as they are. `deploy` is always included when
    /// it exists, because the target runs `deploy/install.sh` and `deploy/health.sh`.
    pub include: &'a [String],
    /// The release's declarations (`{"migrations": …, "notes": […]}`), shipped as
    /// [`DECLARED`] so the target knows whether the release migrates.
    pub declared: Option<&'a [u8]>,
    /// Downloaded files (deploy-model §2 "Fetched"): (file on disk, path in the release).
    /// Read without following links.
    pub fetched: &'a [(PathBuf, String)],
    /// Root files: repo-relative paths in `src`, shipped in order at [`root_path`]`(n)`.
    /// Read like fetched files (no links, regular files only). No repo `include` or fetched
    /// file may sit under `.gshank/`.
    pub root: &'a [String],
    /// The ELF machine each binary must declare: a release must not ship the wrong
    /// architecture. [`MACHINE_X86_64`] for the native build, [`MACHINE_AARCH64`] for mon1.
    pub machine: u16,
    /// The newest glibc a binary may need: the cross target's. `None` for the native build,
    /// whose glibc is checked per target at deploy time.
    pub max_glibc: Option<(u32, u32)>,
}

/// The ELF `e_machine` values the builds can make: x86-64 and AArch64.
pub const MACHINE_X86_64: u16 = 62;
/// Not an ELF machine: a Windows release, whose programs are PE files. Any ELF
/// binary in it is refused as the wrong architecture.
pub const MACHINE_WINDOWS: u16 = 0x8664;
pub const MACHINE_AARCH64: u16 = 183;

/// The `e_machine` field of a 64-bit ELF file (offset 18, little-endian u16), when the
/// file is one; anything that is not a 64-bit ELF (a script, a build artifact of another
/// kind) has no machine to match and is `None`. A header of 64 bytes is enough for it.
pub fn elf_machine(elf: &[u8]) -> Option<u16> {
    let h = elf.get(..20)?;
    if &h[0..4] != b"\x7fELF" || h[4] != 2 {
        return None;
    }
    Some(u16::from_le_bytes([h[18], h[19]]))
}

pub struct Artifact {
    pub bytes: Vec<u8>,
    /// `blake3:<hex>`.
    pub fingerprint: String,
    /// The newest glibc any shipped binary needs, if any.
    pub glibc: Option<(u32, u32)>,
}

pub fn package(src: &Path, target_dir: &Path, c: &Contents) -> Result<Artifact> {
    // Nothing the repo or the fetch list provides may sit under `.gshank/`: that folder
    // holds the server's own declarations and root files, and no one else writes it.
    for p in c.include.iter().chain(c.fetched.iter().map(|(_, to)| to)) {
        if p == ".gshank" || p.starts_with(".gshank/") {
            bail!("{p} sits under .gshank/, which only the server writes");
        }
    }
    for r in c.root {
        if r.split('/').any(|part| !plain(part)) {
            bail!("root path {r:?} must be a plain repo-relative path");
        }
    }
    let mut entries = vec![];
    let mut glibc = None;
    let windows = c.machine == MACHINE_WINDOWS;
    for name in c.binaries {
        // A Windows release may ship a file in a folder beside its programs (app4's fonts/),
        // each part a plain name; every other release ships plain names only.
        let ok = if windows { name.split('/').count() <= 4 && name.split('/').all(plain) } else { plain(name) };
        if !ok {
            bail!("binary name {name:?} is not a plain file name");
        }
        let p = target_dir.join("release").join(name);
        // Never through a link, never blocking on a fifo, only a regular file: what the
        // package header promises. (Cargo's own hard links into deps/ are fine.)
        let bytes = {
            use std::io::Read;
            let f = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(O_NOFOLLOW | O_NONBLOCK)
                .open(&p)
                .with_context(|| format!("the build did not produce {} as a plain file", p.display()))?;
            if !f.metadata()?.is_file() {
                bail!("binary {name} is not a regular file");
            }
            let mut b = vec![];
            (&f).read_to_end(&mut b)?;
            b
        };
        // The architecture: a 64-bit ELF binary of another machine is the wrong build for
        // this release; non-ELF files (scripts) have no machine and pass.
        if let Some(m) = elf_machine(&bytes)
            && m != c.machine
        {
            bail!("binary {name} is for the wrong architecture (ELF machine {m}; this release builds for machine {})", c.machine);
        }
        // A Windows program or library must be a PE file (it starts "MZ"), never an ELF one.
        if windows && (name.ends_with(".exe") || name.ends_with(".dll")) && !bytes.starts_with(b"MZ") {
            bail!("binary {name} is not a Windows program (it doesn't start with MZ)");
        }
        match gshank_parse::glibc::required(&bytes).map_err(anyhow::Error::msg)? {
            gshank_parse::glibc::Need::Glibc(v) => {
                // The cross target's glibc ceiling: mon1 is Debian 12 (2.36).
                if let Some(max) = c.max_glibc
                    && v > max
                {
                    bail!("binary {name} needs glibc {}.{}; the target's glibc is {}.{}", v.0, v.1, max.0, max.1);
                }
                glibc = glibc.max(Some(v));
            }
            gshank_parse::glibc::Need::None => {}
        }
        entries.push(Entry { path: format!("bin/{name}"), source: p, executable: true, fetched: false, data: None });
    }
    let mut include: Vec<String> = c.include.to_vec();
    // A Windows release is never deployed, and its tree is one the build could write: it
    // ships no deploy/ hooks at all, so none can run from it (challenger, 17 Nov).
    if windows && include.iter().any(|i| i == "deploy" || i.starts_with("deploy/")) {
        bail!("a Windows release ships no deploy/ folder: nothing deploys it");
    }
    if let Some(inc) = include.iter().find(|inc| inc.split('/').any(|part| !plain(part))) {
        bail!("include path {inc:?} must be a plain repo-relative path");
    }
    if !windows && (src.join("deploy").is_dir() || include.iter().any(|i| i == "deploy")) {
        // The whole folder ships, so a listed path inside it is already covered: dropped
        // here rather than shipped twice (graph build 197, 30 Nov).
        include.retain(|i| i != "deploy" && !i.starts_with("deploy/"));
        include.push("deploy".into());
    }
    for inc in &include {
        walk(src, Path::new(inc), &mut entries)?;
    }
    // Fetched files (deploy-model §2 "Fetched"): the server downloaded them outside the
    // source tree and hands them over here, the only step that adds them to the release. Each
    // goes at its `to` path, mode 0644, read without following links. Added before the sort
    // and the "twice" check below, so a repo file at the same path is refused as a duplicate.
    for (dest, to) in c.fetched {
        if to.split('/').any(|part| !plain(part)) {
            bail!("fetched path {to:?} must be a plain relative path");
        }
        entries.push(Entry { path: to.clone(), source: dest.clone(), executable: false, fetched: true, data: None });
    }
    // Root files ship in order at `.gshank/root/<n>`, read like fetched files (never
    // through a link, regular files only, mode 0644). Their hashes were taken from the
    // committed tree by `root_list` before any repo code ran.
    for (n, r) in c.root.iter().enumerate() {
        entries.push(Entry { path: root_path(n), source: src.join(r), executable: false, fetched: true, data: None });
    }
    // The release's declarations, written by the server; a repo file at the same path is
    // refused below as a duplicate.
    if let Some(d) = c.declared {
        entries.push(Entry { path: DECLARED.into(), source: PathBuf::new(), executable: false, fetched: false, data: Some(d.to_vec()) });
    }
    if entries.is_empty() {
        bail!("the release has nothing in it: list binaries or include paths under [release]");
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    if let Some(w) = entries.windows(2).find(|w| w[0].path == w[1].path) {
        bail!("{} is in the release twice", w[0].path);
    }
    // No entry may sit inside another's path: a folder and something under it can't both
    // ship (the folder and a file of the same name can't either).
    check_no_nested(&entries)?;

    let mut tar = tar::Builder::new(Vec::new());
    tar.mode(tar::HeaderMode::Deterministic);
    for e in &entries {
        let data = if let Some(d) = &e.data {
            d.clone()
        } else if e.fetched {
            // Never through a link, and non-blocking: a FIFO planted where the file should
            // be must never hang the build. Must be a regular file.
            let mut f =
                std::fs::OpenOptions::new().read(true).custom_flags(O_NOFOLLOW | O_NONBLOCK).open(&e.source).with_context(|| format!("cannot read {}", e.source.display()))?;
            if !f.metadata()?.is_file() {
                bail!("{} is not a regular file", e.source.display());
            }
            let mut v = Vec::new();
            std::io::Read::read_to_end(&mut f, &mut v)?;
            v
        } else {
            std::fs::read(&e.source).with_context(|| format!("cannot read {}", e.source.display()))?
        };
        let mut h = tar::Header::new_gnu();
        h.set_size(data.len() as u64);
        h.set_mode(if e.executable { 0o755 } else { 0o644 });
        h.set_mtime(0);
        h.set_uid(0);
        h.set_gid(0);
        h.set_entry_type(tar::EntryType::Regular);
        tar.append_data(&mut h, &e.path, &data[..])?;
    }
    let raw = tar.into_inner()?;
    let bytes = zstd::encode_all(&raw[..], 19)?;
    let fingerprint = format!("blake3:{}", blake3::hash(&bytes).to_hex());
    Ok(Artifact { bytes, fingerprint, glibc })
}

fn plain(s: &str) -> bool {
    !s.is_empty() && s != "." && s != ".." && !s.starts_with('-') && !s.contains(['/', '\0', '\n'])
}

/// Refuse two entries where one path is a folder of another (`a` and `a/b`), by checking each
/// entry against *all* of its parent folders, not just its neighbours in sorted order — a
/// folder sorts between its own name and its contents (`etc/lego` sits between `etc/lego`
/// and `etc/lego/conf`), so adjacent comparison would miss it.
fn check_no_nested(entries: &[Entry]) -> Result<()> {
    let all: BTreeSet<&str> = entries.iter().map(|e| e.path.as_str()).collect();
    for e in entries {
        let mut parent = e.path.as_str();
        while let Some(p) = parent.rsplit_once('/').map(|(h, _)| h) {
            if all.contains(p) {
                bail!("{p} and {} can't both be in the release", e.path);
            }
            parent = p;
        }
    }
    Ok(())
}

/// Add `rel` (a file, or a folder's files, recursively) from `root`. Executable bits are
/// kept from the repo; nothing else about the file is.
fn walk(root: &Path, rel: &Path, out: &mut Vec<Entry>) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let p = root.join(rel);
    let m = std::fs::symlink_metadata(&p).with_context(|| format!("{} is not in the repo", rel.display()))?;
    if m.is_dir() {
        let mut names: Vec<_> = std::fs::read_dir(&p)?.map(|e| e.map(|e| e.file_name())).collect::<std::io::Result<_>>()?;
        names.sort();
        for n in names {
            walk(root, &rel.join(n), out)?;
        }
    } else if m.is_file() {
        let path = rel.to_str().with_context(|| format!("{} is not UTF-8", rel.display()))?.to_string();
        out.push(Entry { path, source: p, executable: m.permissions().mode() & 0o111 != 0, fetched: false, data: None });
    } else {
        bail!("{} is a link or special file; releases hold only files", rel.display());
    }
    Ok(())
}

/// Check an artifact a package job produced, without trusting the job: it must be a zstd
/// tar of regular files only, with plain relative paths, no duplicates, within size limits.
/// Returns the newest glibc any `bin/` file needs, read from the files themselves.
pub fn check(bytes: &[u8]) -> Result<Option<(u32, u32)>> {
    use std::io::Read;
    const MAX_UNPACKED: u64 = 4 << 30;
    let dec = zstd::Decoder::new(bytes).context("the artifact is not zstd")?;
    let mut ar = tar::Archive::new(dec.take(MAX_UNPACKED));
    let mut seen = std::collections::HashSet::new();
    let mut glibc = None;
    for e in ar.entries().context("the artifact is not a tar")? {
        let mut e = e.context("bad tar entry")?;
        if !e.header().entry_type().is_file() {
            bail!("the artifact holds something that isn't a regular file");
        }
        // The raw bytes, not `path()`, which tidies a `./` away.
        let path = std::str::from_utf8(&e.path_bytes()).context("a path in the artifact is not UTF-8")?.to_string();
        if path.is_empty() || path.starts_with('/') || path.split('/').any(|p| !plain(p)) {
            bail!("the artifact has an unsafe path {path:?}");
        }
        if !seen.insert(path.clone()) {
            bail!("the artifact lists {path} twice");
        }
        if path.starts_with("bin/") {
            let mut data = Vec::new();
            e.read_to_end(&mut data)?;
            if let gshank_parse::glibc::Need::Glibc(v) = gshank_parse::glibc::required(&data).map_err(anyhow::Error::msg)? {
                glibc = glibc.max(Some(v));
            }
        }
    }
    if seen.is_empty() {
        bail!("the artifact is empty");
    }
    Ok(glibc)
}

/// The bytes of the regular file at `path` in a stored artifact, if it has one.
pub fn file_in(artifact: &[u8], path: &str) -> Result<Option<Vec<u8>>> {
    file_from(artifact, path, FILE_MAX)
}

/// The largest file the build page hands out: bigger than any shipped model, small
/// enough that hub1 can hold one in memory (downloads go one at a time).
pub const FILE_MAX: u64 = 512 << 20;

/// `path` from an artifact read from `r` (decoded as it is read, never whole), refusing
/// anything bigger than `max`.
pub fn file_from(r: impl std::io::Read, path: &str, max: u64) -> Result<Option<Vec<u8>>> {
    use std::io::Read;
    let dec = zstd::stream::read::Decoder::new(r)?.take(4 << 30);
    let mut tar = tar::Archive::new(dec);
    for e in tar.entries()? {
        let mut e = e?;
        if e.header().entry_type() == tar::EntryType::Regular && e.path()?.to_string_lossy().trim_start_matches("./") == path {
            if e.size() > max {
                bail!("{path} is over {} MiB", max >> 20);
            }
            let mut v = vec![];
            (&mut e).take(max + 1).read_to_end(&mut v)?;
            if v.len() as u64 > max {
                bail!("{path} is over {} MiB", max >> 20);
            }
            return Ok(Some(v));
        }
    }
    Ok(None)
}

/// A path that unpacks as itself on Windows, within its folder: printable ASCII only (no
/// lookalike `＼` or `：` an older unzipper turns back into `\\` or `:`, no direction overrides), no
/// `\\` or `:` (a folder climb or an NTFS data stream), none of `*?"<>|`, no part ending in a dot
/// or space, no device name (CON, NUL, COM1 …), and at most 1024 bytes.
pub fn windows_safe(p: &str) -> bool {
    p.len() <= 1024
        && p.split('/').all(|c| {
            let stem = c.split('.').next().unwrap_or("").trim_end().to_ascii_uppercase();
            let dev = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$")
                || ((stem.starts_with("COM") || stem.starts_with("LPT")) && {
                    let mut rest = stem[3..].chars();
                    matches!((rest.next(), rest.next()), (Some('0'..='9' | '¹' | '²' | '³'), None))
                });
            !c.is_empty() && !dev && !c.ends_with(['.', ' ']) && c.chars().all(|ch| (' '..='~').contains(&ch) && !"\\:*?\"<>|".contains(ch))
        })
}

/// The listed files of a stored artifact as one .zip under `top/` (a Windows release is
/// downloaded in one piece, laid out as built). Every path must be `windows_safe` and differ
/// from the others in more than case; each file is read with its listed size as a cap and must
/// match its listed sha256; one missing from the artifact is an error. Greenshank's own
/// `.gshank/` files are left out. Stored, not compressed (models and programs barely shrink),
/// with fixed times, so the same build gives the same bytes. At most `max` bytes of files in
/// all, which keeps it within the classic zip format's 4 GiB.
/// The files a release's .zip holds: all but Greenshank's own `.gshank/` ones.
pub fn zip_files(files: &[gshank_core::FileHash]) -> Vec<&gshank_core::FileHash> {
    files.iter().filter(|f| !f.path.starts_with(".gshank/")).collect()
}

/// Why a release can't be offered as one .zip under `top/`, if it can't: the one check the
/// build page's button and the download itself share.
pub fn zip_refusal(files: &[gshank_core::FileHash], top: &str, max: u64) -> Option<String> {
    let want = zip_files(files);
    let total: u64 = want.iter().map(|f| f.size).sum();
    if want.is_empty() {
        return Some("the release has no files".into());
    }
    if total > max || max >= u32::MAX as u64 / 2 || want.len() >= u16::MAX as usize {
        return Some(format!("the release is too big to download as one .zip ({} MiB at most)", max >> 20));
    }
    if !windows_safe(top) {
        return Some(format!("the folder name {top:?} can't be made on Windows"));
    }
    let mut lower = std::collections::HashSet::new();
    want.iter()
        .find(|f| !windows_safe(&f.path) || !lower.insert(f.path.to_ascii_lowercase()))
        .map(|f| format!("{:?} can't be unpacked safely on Windows, so this release has no .zip", f.path))
}

/// The folder a release's .zip unpacks to: project and release, with anything Windows
/// wouldn't keep in a name made plain.
pub fn zip_top(project: &str, release: &str) -> String {
    let t: String = format!("{project}-{release}").chars().map(|c| if c.is_ascii_alphanumeric() || "._-".contains(c) { c } else { '_' }).collect();
    t.trim_end_matches('.').to_string()
}

pub fn zip_from(r: impl std::io::Read, files: &[gshank_core::FileHash], top: &str, max: u64) -> Result<Vec<u8>> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    if let Some(why) = zip_refusal(files, top, max) {
        bail!("{why}");
    }
    let want = zip_files(files);
    let total: u64 = want.iter().map(|f| f.size).sum();
    let index: std::collections::HashMap<&str, usize> = want.iter().enumerate().map(|(i, f)| (f.path.as_str(), i)).collect();
    // Exactly the .zip's size: files, a local (30) and central (46) header each, each name
    // twice, and the end record, so the buffer never grows and copies.
    let names: usize = want.iter().map(|f| top.len() + 1 + f.path.len()).sum();
    let cap = total as usize + want.len() * (30 + 46) + 2 * names + 22;
    let dec = zstd::stream::read::Decoder::new(r)?.take(4 << 30);
    let mut tar = tar::Archive::new(dec);
    let (mut out, mut central, mut done) = (Vec::with_capacity(cap), Vec::new(), vec![false; want.len()]);
    let u32_of = |n: usize| u32::try_from(n).map_err(|_| anyhow::anyhow!("the .zip would be over 4 GiB"));
    for e in tar.entries()? {
        let mut e = e?;
        if e.header().entry_type() != tar::EntryType::Regular {
            continue;
        }
        let p = e.path()?.to_string_lossy().trim_start_matches("./").to_string();
        let Some(&i) = index.get(p.as_str()) else { continue };
        if done[i] {
            bail!("{p} is in the artifact twice");
        }
        let (size, crc_at) = (u32_of(want[i].size as usize)?, out.len() + 14);
        let name = format!("{top}/{p}");
        let at = u32_of(out.len())?;
        // Version 1.0, UTF-8 names (bit 11), stored, 1980-01-01 00:00; the CRC is filled in once read.
        let head = |sig: u32, central: bool, crc: u32| {
            let mut h = sig.to_le_bytes().to_vec();
            if central {
                h.extend(20u16.to_le_bytes());
            }
            for v in [10u16, 1 << 11, 0, 0, 0x21] {
                h.extend(v.to_le_bytes());
            }
            for v in [crc, size, size] {
                h.extend(v.to_le_bytes());
            }
            h.extend((name.len() as u16).to_le_bytes());
            h.extend(0u16.to_le_bytes());
            h
        };
        out.extend(head(0x0403_4b50, false, 0));
        out.extend(name.as_bytes());
        // Read straight into the .zip: one copy of the files in memory, not two.
        let start = out.len();
        (&mut e).take(want[i].size + 1).read_to_end(&mut out)?;
        let data = &out[start..];
        let sum: String = Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect();
        if data.len() as u64 != want[i].size || sum != want[i].sha256 {
            bail!("{p} in the stored artifact doesn't match its listed size and sha256");
        }
        let crc = crc32(data);
        out[crc_at..crc_at + 4].copy_from_slice(&crc.to_le_bytes());
        central.extend(head(0x0201_4b50, true, crc));
        for v in [0u16, 0, 0] {
            central.extend(v.to_le_bytes()); // comment length, disk, internal attributes
        }
        central.extend(0u32.to_le_bytes()); // external attributes
        central.extend(at.to_le_bytes());
        central.extend(name.as_bytes());
        done[i] = true;
    }
    if let Some(i) = done.iter().position(|d| !d) {
        bail!("{} is listed but not in the stored artifact", want[i].path);
    }
    let (at, len, n) = (u32_of(out.len())?, u32_of(central.len())?, want.len() as u16);
    u32_of(out.len() + central.len() + 22)?;
    out.extend(central);
    out.extend(0x0605_4b50u32.to_le_bytes());
    for v in [0u16, 0, n, n] {
        out.extend(v.to_le_bytes());
    }
    for v in [len, at] {
        out.extend(v.to_le_bytes());
    }
    out.extend(0u16.to_le_bytes());
    Ok(out)
}

/// The CRC-32 a zip records for each file (IEEE, reflected).
fn crc32(data: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    for (i, t) in table.iter_mut().enumerate() {
        let mut c = i as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
        }
        *t = c;
    }
    !data.iter().fold(!0u32, |c, &b| table[((c ^ b as u32) & 0xff) as usize] ^ (c >> 8))
}

/// A stored artifact's whole-file sha256, and each regular file's path, sha256 and size
///, read with the same caps as `check`.
pub fn hashes(artifact: &[u8]) -> Result<(String, Vec<gshank_core::FileHash>)> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let hex = |d: &[u8]| d.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let whole = hex(&Sha256::digest(artifact));
    let dec = zstd::stream::read::Decoder::new(artifact)?.take(4 << 30);
    let mut tar = tar::Archive::new(dec);
    let mut files = vec![];
    for e in tar.entries()? {
        let mut e = e?;
        if e.header().entry_type() != tar::EntryType::Regular {
            continue;
        }
        let path = e.path()?.to_string_lossy().trim_start_matches("./").to_string();
        let mut h = Sha256::new();
        let mut buf = vec![0u8; 64 * 1024];
        let mut size = 0u64;
        loop {
            let n = e.read(&mut buf)?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
            size += n as u64;
        }
        files.push(gshank_core::FileHash { path, sha256: hex(&h.finalize()), size });
    }
    Ok((whole, files))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_zip_path_must_unpack_as_itself_on_windows() {
        for ok in
            ["bin/app4.exe", "bin/models/Kroko-EN-Community-64-L-Streaming-001/encoder.onnx", "THIRD-PARTY-NOTICES.txt", "bin/fonts/a b.ttf", "CONSOLE.txt", "app6-v0.2.4", " CON"]
        {
            assert!(windows_safe(ok), "{ok}");
        }
        let long = "a".repeat(1025);
        for bad in [
            "..\\..\\x.exe",
            "bin\\x.exe",
            "x.exe:Zone.Identifier",
            "C:x",
            "CON",
            "nul.txt",
            "bin/COM1.dll",
            "lpt9",
            "COM¹.txt",
            "con .txt",
            "a\u{FF3C}..\u{FF3C}x.exe",
            "a\u{2215}b",
            "a\u{202E}txt.exe",
            "caf\u{e9}",
            "a.",
            "a ",
            "a*b",
            "a?b",
            "a|b",
            "a<b",
            "a\"b",
            "a\tb",
            "",
            "a//b",
            long.as_str(),
        ] {
            assert!(!windows_safe(bad), "{bad:?}");
        }
    }

    #[test]
    fn crc32_is_the_zip_one() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
    }

    fn tree() -> tempfile::TempDir {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("src/deploy")).unwrap();
        std::fs::create_dir_all(d.path().join("target/release")).unwrap();
        std::fs::write(d.path().join("src/deploy/install.sh"), "echo install\n").unwrap();
        std::fs::write(d.path().join("src/deploy/health.sh"), "echo ok\n").unwrap();
        std::fs::set_permissions(d.path().join("src/deploy/health.sh"), std::fs::Permissions::from_mode(0o755)).unwrap();
        // A real ELF binary, so the glibc check has something to read.
        std::fs::copy("/usr/bin/true", d.path().join("target/release/app")).unwrap();
        d
    }

    #[test]
    fn same_inputs_same_fingerprint_whatever_the_times() {
        let d = tree();
        let bins = ["app".to_string()];
        let c = Contents { binaries: &bins, include: &[], declared: None, fetched: &[], root: &[], machine: MACHINE_X86_64, max_glibc: None };
        let a = package(&d.path().join("src"), &d.path().join("target"), &c).unwrap();
        // Touch everything: new times must not change the artifact.
        std::thread::sleep(std::time::Duration::from_millis(1100));
        std::fs::write(d.path().join("src/deploy/install.sh"), "echo install\n").unwrap();
        let b = package(&d.path().join("src"), &d.path().join("target"), &c).unwrap();
        assert_eq!(a.fingerprint, b.fingerprint);
        assert!(a.glibc.is_some_and(|(maj, _)| maj == 2));

        let mut ar = tar::Archive::new(zstd::Decoder::new(&a.bytes[..]).unwrap());
        let listed: Vec<(String, u32)> = ar
            .entries()
            .unwrap()
            .map(|e| {
                let e = e.unwrap();
                (e.path().unwrap().display().to_string(), e.header().mode().unwrap())
            })
            .collect();
        assert_eq!(listed, vec![("bin/app".into(), 0o755), ("deploy/health.sh".into(), 0o755), ("deploy/install.sh".into(), 0o644)]);
    }

    #[test]
    fn an_include_inside_deploy_is_covered_by_the_whole_folder() {
        let d = tree();
        std::fs::create_dir_all(d.path().join("src/deploy/build1")).unwrap();
        std::fs::write(d.path().join("src/deploy/build1/push.sh"), "echo push\n").unwrap();
        let bins = ["app".to_string()];
        let inc = ["deploy/build1".to_string(), "deploy/health.sh".to_string()];
        let c = Contents { binaries: &bins, include: &inc, declared: None, fetched: &[], root: &[], machine: MACHINE_X86_64, max_glibc: None };
        let a = package(&d.path().join("src"), &d.path().join("target"), &c).unwrap();
        let mut ar = tar::Archive::new(zstd::Decoder::new(&a.bytes[..]).unwrap());
        let listed: Vec<String> = ar.entries().unwrap().map(|e| e.unwrap().path().unwrap().display().to_string()).collect();
        assert_eq!(listed, ["bin/app", "deploy/build1/push.sh", "deploy/health.sh", "deploy/install.sh"]);
        // The same with "deploy" listed too; a path that isn't plain is still refused.
        let inc = ["deploy".to_string(), "deploy/build1".to_string()];
        let c = Contents { include: &inc, ..c };
        assert_eq!(package(&d.path().join("src"), &d.path().join("target"), &c).unwrap().fingerprint, a.fingerprint);
        let inc = ["deploy/../x".to_string()];
        let c = Contents { include: &inc, ..c };
        assert!(package(&d.path().join("src"), &d.path().join("target"), &c).err().unwrap().to_string().contains("plain repo-relative"));
    }

    #[test]
    fn a_windows_release_ships_pe_programs_in_folders_and_no_deploy_hooks() {
        let d = tree();
        let rel = d.path().join("target/release");
        std::fs::write(rel.join("w.exe"), b"MZ windows").unwrap();
        std::fs::create_dir_all(rel.join("fonts")).unwrap();
        std::fs::write(rel.join("fonts/a.ttf"), b"font").unwrap();
        let (src, target) = (d.path().join("src"), d.path().join("target"));
        let win = |bins: &[String], include: &[String]| {
            package(&src, &target, &Contents { binaries: bins, include, declared: None, fetched: &[], root: &[], machine: MACHINE_WINDOWS, max_glibc: None })
        };
        let a = win(&["w.exe".into(), "fonts/a.ttf".into()], &[]).unwrap();
        let list = hashes(&a.bytes).unwrap().1.into_iter().map(|f| f.path).collect::<Vec<_>>();
        assert_eq!(list, ["bin/fonts/a.ttf", "bin/w.exe"], "no deploy/ although the tree has one");
        for (bins, inc, want) in [
            (vec!["app".to_string()], vec![], "wrong architecture"),
            (vec!["app.exe".to_string()], vec![], "app.exe"),
            (vec!["w.exe".into()], vec!["deploy".to_string()], "no deploy/"),
            (vec!["../w.exe".into()], vec![], "plain file name"),
        ] {
            if want == "app.exe" {
                std::fs::write(rel.join("app.exe"), b"\x7fELF not windows").unwrap();
            }
            let e = format!("{:#}", win(&bins, &inc).err().expect("refused"));
            assert!(e.contains(want), "{bins:?} {inc:?}: {e}");
        }
        // A file over the cap is refused, however it is compressed.
        let big = a.bytes.clone();
        assert!(file_from(&big[..], "bin/w.exe", 3).unwrap_err().to_string().contains("over"));
        assert_eq!(file_from(&big[..], "bin/w.exe", 10).unwrap().as_deref(), Some(&b"MZ windows"[..]));
    }

    #[test]
    fn the_server_checks_what_a_package_job_made() {
        let d = tree();
        let bins = ["app".to_string()];
        let a = package(
            &d.path().join("src"),
            &d.path().join("target"),
            &Contents { binaries: &bins, include: &[], declared: None, fetched: &[], root: &[], machine: MACHINE_X86_64, max_glibc: None },
        )
        .unwrap();
        assert_eq!(check(&a.bytes).unwrap(), a.glibc);
        // A link in a hand-made archive is refused.
        let mut b = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::Symlink);
        h.set_size(0);
        b.append_link(&mut h, "bin/k", "/services/greenshank/keys/receiver_ed25519").unwrap();
        let bad = zstd::encode_all(&b.into_inner().unwrap()[..], 3).unwrap();
        assert!(check(&bad).is_err());
        assert!(check(b"not zstd").is_err());
    }

    #[test]
    fn fetched_files_are_added_and_nested_paths_refused() {
        let d = tree();
        let src = d.path().join("src");
        let none: [String; 0] = [];
        // A fetched file ships at its `to`, mode 0644, even with no binaries or includes.
        let dl = d.path().join("fetched/0");
        std::fs::create_dir_all(d.path().join("fetched")).unwrap();
        std::fs::write(&dl, b"LEGO").unwrap();
        let a = package(
            &src,
            &d.path().join("target"),
            &Contents { binaries: &none, include: &[], declared: None, root: &[], machine: MACHINE_X86_64, max_glibc: None, fetched: &[(dl.clone(), "etc/lego".to_string())] },
        )
        .unwrap();
        // A release of only a download works: the file ships at its `to` even with no
        // binaries or includes of its own (`deploy/` is added automatically by tree()).
        let mut ar = tar::Archive::new(zstd::Decoder::new(&a.bytes[..]).unwrap());
        let mut found = false;
        for e in ar.entries().unwrap() {
            let mut e = e.unwrap();
            if e.path().unwrap().display().to_string() == "etc/lego" {
                assert_eq!(e.header().mode().unwrap(), 0o644, "fetched files are 0644");
                let mut v = Vec::new();
                std::io::Read::read_to_end(&mut e, &mut v).unwrap();
                assert_eq!(v, b"LEGO");
                found = true;
            }
        }
        assert!(found, "etc/lego was not in the artifact");
        // A repo file at the same path is a duplicate.
        std::fs::create_dir_all(src.join("etc")).unwrap();
        std::fs::write(src.join("etc/lego"), "the repo's own").unwrap();
        let err = package(
            &src,
            &d.path().join("target"),
            &Contents {
                binaries: &none,
                include: &["etc".to_string()],
                declared: None,
                root: &[],
                machine: MACHINE_X86_64,
                max_glibc: None,
                fetched: &[(dl.clone(), "etc/lego".to_string())],
            },
        )
        .err()
        .unwrap()
        .to_string();
        assert!(err.contains("etc/lego") && err.contains("twice"), "{err}");
        std::fs::remove_file(src.join("etc/lego")).unwrap();
        // A folder and a file under it (or beside it) can't both ship — and the folder sorts
        // between its own name and its contents, so neighbours aren't the point.
        std::fs::create_dir_all(src.join("etc/lego")).unwrap();
        std::fs::write(src.join("etc/lego/conf"), "x").unwrap();
        let err = package(
            &src,
            &d.path().join("target"),
            &Contents {
                binaries: &none,
                include: &["etc".to_string()],
                declared: None,
                root: &[],
                machine: MACHINE_X86_64,
                max_glibc: None,
                fetched: &[(dl.clone(), "etc/lego".to_string())],
            },
        )
        .err()
        .unwrap()
        .to_string();
        assert!(err.contains("etc/lego and etc/lego/conf"), "{err}");
    }

    #[test]
    fn unsafe_contents_are_refused() {
        let d = tree();
        let src = d.path().join("src");
        std::os::unix::fs::symlink("/etc/passwd", src.join("deploy/leak")).unwrap();
        let none: [String; 0] = [];
        assert!(
            package(&src, &d.path().join("target"), &Contents { binaries: &none, include: &[], declared: None, fetched: &[], root: &[], machine: MACHINE_X86_64, max_glibc: None })
                .is_err(),
            "symlink"
        );
        std::fs::remove_file(src.join("deploy/leak")).unwrap();
        for bad in ["../etc", "/etc", "-x", "a/../b"] {
            let inc = [bad.to_string()];
            assert!(
                package(
                    &src,
                    &d.path().join("target"),
                    &Contents { binaries: &none, include: &inc, declared: None, fetched: &[], root: &[], machine: MACHINE_X86_64, max_glibc: None }
                )
                .is_err(),
                "{bad}"
            );
        }
        let bins = ["../../bin/sh".to_string()];
        assert!(
            package(&src, &d.path().join("target"), &Contents { binaries: &bins, include: &[], declared: None, fetched: &[], root: &[], machine: MACHINE_X86_64, max_glibc: None })
                .is_err()
        );
        let missing = ["nope".to_string()];
        assert!(
            package(
                &src,
                &d.path().join("target"),
                &Contents { binaries: &missing, include: &[], declared: None, fetched: &[], root: &[], machine: MACHINE_X86_64, max_glibc: None }
            )
            .is_err()
        );
    }

    /// The error text when `r` is an error (a panic if it is not), for `Ok` values without `Debug`.
    fn err_text<T>(r: Result<T>) -> String {
        match r {
            Err(e) => e.to_string(),
            Ok(_) => panic!("expected an error"),
        }
    }

    /// One raw tar entry: a 512-byte GNU header keeping `name` exactly as given (the `tar`
    /// crate's builder normalizes `./` away and refuses `..` and absolute names; the reader
    /// must see them raw) plus the data, zero-padded to 512.
    fn raw_entry(name: &str, data: &[u8], link: Option<&str>) -> Vec<u8> {
        let mut h = [0u8; 512];
        let n = name.len().min(100);
        h[..n].copy_from_slice(&name.as_bytes()[..n]);
        if let Some(l) = link {
            let m = l.len().min(100);
            h[157..157 + m].copy_from_slice(&l.as_bytes()[..m]);
            h[156] = b'2'; // symlink
        } else {
            h[156] = b'0'; // regular file
        }
        h[100..108].copy_from_slice(b"0000644\0");
        h[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
        for b in h[148..156].iter_mut() {
            *b = b' ';
        }
        let sum = h.iter().map(|b| *b as u32).sum::<u32>();
        h[148..154].copy_from_slice(format!("{:06o}", sum).as_bytes());
        h[154] = 0;
        h[155] = b' ';
        let mut out = h.to_vec();
        out.extend_from_slice(data);
        out.resize(out.len() + (512 - data.len() % 512) % 512, 0);
        out
    }

    /// A zstd tar of exactly the given regular files and symlinks, raw-named, plus the
    /// end-of-archive blocks.
    fn rawtarz(reg: &[(&str, &[u8])], sym: &[(&str, &str)]) -> Vec<u8> {
        let mut out = Vec::new();
        for (p, d) in reg {
            out.extend(raw_entry(p, d, None));
        }
        for (p, l) in sym {
            out.extend(raw_entry(p, &[], Some(l)));
        }
        out.extend([0u8; 1024]);
        zstd::encode_all(&out[..], 3).unwrap()
    }

    /// The lowercase hex sha256 of `b`.
    fn sha256_of(b: &[u8]) -> String {
        let d = sha2::Sha256::digest(b);
        d.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// A 64-bit little-endian ELF header declaring `machine` and nothing else.
    fn fake_elf(machine: u16) -> Vec<u8> {
        let mut h = vec![0u8; 64];
        h[0..4].copy_from_slice(b"\x7fELF");
        h[4] = 2;
        h[5] = 1;
        h[18..20].copy_from_slice(&machine.to_le_bytes());
        h
    }

    #[test]
    fn the_artifact_is_byte_for_byte_identical_and_hashed_as_advertised() {
        let d = tree();
        let bins = ["app".to_string()];
        let c = Contents { binaries: &bins, include: &[], declared: None, fetched: &[], root: &[], machine: MACHINE_X86_64, max_glibc: None };
        let a = package(&d.path().join("src"), &d.path().join("target"), &c).unwrap();
        let b = package(&d.path().join("src"), &d.path().join("target"), &c).unwrap();
        assert_eq!(a.bytes, b.bytes, "the bytes, not just the hash, are reproducible");
        assert_eq!(a.fingerprint, format!("blake3:{}", blake3::hash(&a.bytes).to_hex()));
    }

    #[test]
    fn declared_and_root_files_ship_in_order_under_gshank() {
        let d = tree();
        let src = d.path().join("src");
        std::fs::create_dir_all(src.join("conf")).unwrap();
        std::fs::write(src.join("conf/root.txt"), "the root\n").unwrap();
        let bins = ["app".to_string()];
        let declared = br#"{"migrations": false}"#;
        let roots = ["conf/root.txt".to_string()];
        let a = package(
            &src,
            &d.path().join("target"),
            &Contents { binaries: &bins, include: &[], declared: Some(declared), fetched: &[], root: &roots, machine: MACHINE_X86_64, max_glibc: None },
        )
        .unwrap();
        let mut ar = tar::Archive::new(zstd::Decoder::new(&a.bytes[..]).unwrap());
        let mut got: BTreeMap<String, (u32, Vec<u8>)> = BTreeMap::new();
        for e in ar.entries().unwrap() {
            let mut e = e.unwrap();
            let p = e.path().unwrap().display().to_string();
            let mut v = Vec::new();
            std::io::Read::read_to_end(&mut e, &mut v).unwrap();
            got.insert(p, (e.header().mode().unwrap(), v));
        }
        assert_eq!(got.keys().collect::<Vec<_>>(), vec![".gshank/release.json", ".gshank/root/0", "bin/app", "deploy/health.sh", "deploy/install.sh"]);
        assert_eq!(got[".gshank/release.json"], (0o644, declared.to_vec()), "the declarations ship as .gshank/release.json");
        assert_eq!(got[".gshank/root/0"], (0o644, b"the root\n".to_vec()), "root files ship at .gshank/root/<n>, mode 0644");
    }

    #[test]
    fn nothing_else_may_claim_the_gshank_folder() {
        let d = tree();
        let src = d.path().join("src");
        let none: [String; 0] = [];
        let dl = d.path().join("fetched/0");
        std::fs::create_dir_all(d.path().join("fetched")).unwrap();
        std::fs::write(&dl, b"LEGO").unwrap();
        for inc in [".gshank", ".gshank/extra"] {
            let incs = [inc.to_string()];
            let e = err_text(package(
                &src,
                &d.path().join("target"),
                &Contents { binaries: &none, include: &incs, declared: None, fetched: &[], root: &[], machine: MACHINE_X86_64, max_glibc: None },
            ));
            assert!(e.contains("sits under .gshank/"), "{inc}: {e}");
        }
        for to in [".gshank", ".gshank/release.json"] {
            let e = err_text(package(
                &src,
                &d.path().join("target"),
                &Contents { binaries: &none, include: &[], declared: None, fetched: &[(dl.clone(), to.to_string())], root: &[], machine: MACHINE_X86_64, max_glibc: None },
            ));
            assert!(e.contains("sits under .gshank/"), "{to}: {e}");
        }
    }

    #[test]
    fn the_wrong_architecture_and_too_new_a_glibc_are_refused() {
        let d = tree();
        let src = d.path().join("src");
        let tdir = d.path().join("target");
        std::fs::write(tdir.join("release/foreign"), fake_elf(MACHINE_AARCH64)).unwrap();
        let foreign = ["foreign".to_string()];
        let e = err_text(package(&src, &tdir, &Contents { binaries: &foreign, include: &[], declared: None, fetched: &[], root: &[], machine: MACHINE_X86_64, max_glibc: None }));
        assert!(e.contains("wrong architecture"), "{e}");
        // /usr/bin/true needs a glibc newer than a 2.0 ceiling.
        std::fs::write(tdir.join("release/app2"), std::fs::read("/usr/bin/true").unwrap()).unwrap();
        let bins = ["app2".to_string()];
        let e =
            err_text(package(&src, &tdir, &Contents { binaries: &bins, include: &[], declared: None, fetched: &[], root: &[], machine: MACHINE_X86_64, max_glibc: Some((2, 0)) }));
        assert!(e.contains("needs glibc") && e.contains("2.0"), "{e}");
        // A script has no machine and no glibc, and passes.
        std::fs::write(tdir.join("release/script"), "#!/bin/sh\necho hi\n").unwrap();
        let bins = ["script".to_string()];
        let a = package(&src, &tdir, &Contents { binaries: &bins, include: &[], declared: None, fetched: &[], root: &[], machine: MACHINE_X86_64, max_glibc: None }).unwrap();
        assert!(a.glibc.is_none());
    }

    #[test]
    fn an_empty_release_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let src = d.path().join("src");
        std::fs::create_dir_all(&src).unwrap();
        let none: [String; 0] = [];
        let e = err_text(package(
            &src,
            &d.path().join("target"),
            &Contents { binaries: &none, include: &[], declared: None, fetched: &[], root: &[], machine: MACHINE_X86_64, max_glibc: None },
        ));
        assert!(e.contains("nothing in it"), "{e}");
    }

    #[test]
    fn check_refuses_unsafe_paths_duplicates_and_the_empty_archive() {
        assert!(check(&rawtarz(&[("bin/x", b"x")], &[])).is_ok());
        for bad in ["/etc/x", "../x", "./x", "a/-x"] {
            let e = check(&rawtarz(&[(bad, b"x")], &[])).unwrap_err().to_string();
            assert!(e.contains("unsafe path"), "{bad}: {e}");
        }
        let e = check(&rawtarz(&[("a", b"1"), ("a", b"2")], &[])).unwrap_err().to_string();
        assert!(e.contains("twice"), "{e}");
        let e = check(&rawtarz(&[], &[])).unwrap_err().to_string();
        assert!(e.contains("empty"), "{e}");
    }

    #[test]
    fn root_list_reads_the_declared_files_in_order_and_hashes_them() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("etc")).unwrap();
        std::fs::write(d.path().join("etc/a.conf"), "alpha\n").unwrap();
        std::fs::write(d.path().join("b.conf"), "beta\n").unwrap();
        let specs = [
            gshank_core::RootSpec { src: "etc/a.conf".into(), dest: "/etc/gshank/a.conf".into() },
            gshank_core::RootSpec { src: "b.conf".into(), dest: "/etc/gshank/b.conf".into() },
        ];
        assert_eq!(
            root_list(d.path(), &specs).unwrap(),
            vec![RootEntry { dest: "/etc/gshank/a.conf".into(), sha256: sha256_of(b"alpha\n") }, RootEntry { dest: "/etc/gshank/b.conf".into(), sha256: sha256_of(b"beta\n") },]
        );
    }

    #[test]
    fn root_list_refuses_paths_and_files_it_cannot_review() {
        let d = tempfile::tempdir().unwrap();
        let mk = |src: &str| gshank_core::RootSpec { src: src.into(), dest: "/x".into() };
        for src in ["../etc/passwd", "a/../b", "x/./y", "-x", ""] {
            let e = root_list(d.path(), &[mk(src)]).unwrap_err().to_string();
            assert!(e.contains("not a plain repo-relative path"), "{src:?}: {e}");
        }
        let e = root_list(d.path(), &[mk("nope.txt")]).unwrap_err().to_string();
        assert!(e.contains("nope.txt"), "{e}");
        // Never through a link, never a fifo, never not text, never too big.
        std::os::unix::fs::symlink("/etc/passwd", d.path().join("link.txt")).unwrap();
        assert!(root_list(d.path(), &[mk("link.txt")]).is_err(), "symlink");
        let fifo = d.path().join("pipe");
        let cfifo = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        unsafe { assert_eq!(libc::mkfifo(cfifo.as_ptr(), 0o644), 0) };
        let e = root_list(d.path(), &[mk("pipe")]).unwrap_err().to_string();
        assert!(e.contains("not a regular file"), "{e}");
        std::fs::write(d.path().join("bin.dat"), [0u8, 1, 2]).unwrap();
        let e = root_list(d.path(), &[mk("bin.dat")]).unwrap_err().to_string();
        assert!(e.contains("not reviewable text"), "{e}");
        std::fs::write(d.path().join("big.txt"), vec![b'a'; gshank_core::rootfile::MAX_ROOT_FILE + 1]).unwrap();
        let e = root_list(d.path(), &[mk("big.txt")]).unwrap_err().to_string();
        assert!(e.contains("not reviewable text"), "{e}");
    }

    #[test]
    fn check_root_passes_the_servers_own_artifact_and_catches_tampering() {
        let d = tree();
        let src = d.path().join("src");
        std::fs::write(src.join("root.txt"), "one\n").unwrap();
        let bins = ["app".to_string()];
        let declared = br#"{"migrations": true}"#;
        let roots = ["root.txt".to_string()];
        let a = package(
            &src,
            &d.path().join("target"),
            &Contents { binaries: &bins, include: &[], declared: Some(declared), fetched: &[], root: &roots, machine: MACHINE_X86_64, max_glibc: None },
        )
        .unwrap();
        let good = [RootEntry { dest: "/x".into(), sha256: sha256_of(b"one\n") }];
        check_root(&a.bytes, &good).unwrap();
        let bad = [RootEntry { dest: "/x".into(), sha256: "0".repeat(64) }];
        let e = check_root(&a.bytes, &bad).unwrap_err().to_string();
        assert!(e.contains("not what the release declared"), "{e}");
        // Declaring a second root file that is not in the artifact.
        let two = [good[0].clone(), RootEntry { dest: "/y".into(), sha256: "1".repeat(64) }];
        let e = check_root(&a.bytes, &two).unwrap_err().to_string();
        assert!(e.contains("lacks .gshank/root/1"), "{e}");
    }

    #[test]
    fn check_root_refuses_what_the_release_does_not_declare() {
        let good = [RootEntry { dest: "/x".into(), sha256: sha256_of(b"one\n") }];
        let extra = check_root(&rawtarz(&[(".gshank/release.json", b"{}"), (".gshank/root/0", b"one\n"), (".gshank/extra", b"no")], &[]), &good).unwrap_err().to_string();
        assert!(extra.contains("does not declare"), "{extra}");
        let out_of_range = check_root(&rawtarz(&[(".gshank/release.json", b"{}"), (".gshank/root/1", b"one\n")], &[]), &good).unwrap_err().to_string();
        assert!(out_of_range.contains("does not declare"), "{out_of_range}");
        let spelled = check_root(&rawtarz(&[("./gshank", b"")], &[]), &[]).unwrap_err().to_string();
        assert!(spelled.contains("spelled"), "{spelled}");
        let self_named = check_root(&rawtarz(&[(".gshank/release.json", b"{}"), (".gshank", b"")], &[]), &good).unwrap_err().to_string();
        assert!(self_named.contains("lists .gshank itself"), "{self_named}");
        let no_declared = check_root(&rawtarz(&[(".gshank/root/0", b"one\n")], &[]), &good).unwrap_err().to_string();
        assert!(no_declared.contains("lacks .gshank/release.json"), "{no_declared}");
        let not_text =
            check_root(&rawtarz(&[(".gshank/release.json", b"{}"), (".gshank/root/0", &[0, 1, 2])], &[]), &[RootEntry { dest: "/x".into(), sha256: sha256_of(&[0, 1, 2]) }])
                .unwrap_err()
                .to_string();
        assert!(not_text.contains("not reviewable text"), "{not_text}");
        let linked = check_root(&rawtarz(&[], &[(".gshank/root/0", "/etc/passwd")]), &good).unwrap_err().to_string();
        assert!(linked.contains("isn't a regular file"), "{linked}");
    }

    #[test]
    fn the_root_files_have_their_numbered_paths() {
        assert_eq!(root_path(0), ".gshank/root/0");
        assert_eq!(root_path(3), ".gshank/root/3");
    }

    #[test]
    fn an_elf_machine_is_read_only_from_a_64_bit_little_endian_header() {
        assert_eq!(elf_machine(&fake_elf(MACHINE_X86_64)), Some(MACHINE_X86_64));
        assert_eq!(elf_machine(&fake_elf(MACHINE_AARCH64)), Some(MACHINE_AARCH64));
        // Anything that is not a 64-bit ELF has no machine: a script, a 32-bit file, a
        // header too short to hold the field.
        assert_eq!(elf_machine(b"#!/bin/sh\necho hi\n"), None);
        let mut v = fake_elf(MACHINE_X86_64);
        v[4] = 1; // 32-bit
        assert_eq!(elf_machine(&v), None);
        assert_eq!(elf_machine(&fake_elf(MACHINE_X86_64)[..19]), None, "the header must reach the field");
    }

    #[test]
    fn a_binary_must_be_a_plain_file() {
        let d = tree();
        let tdir = d.path().join("target");
        // A link where the binary should be is not the build's output, whatever it points at.
        std::os::unix::fs::symlink(tdir.join("release/app"), tdir.join("release/linked")).unwrap();
        let bins = ["linked".to_string()];
        let e = err_text(package(
            &d.path().join("src"),
            &tdir,
            &Contents { binaries: &bins, include: &[], declared: None, fetched: &[], root: &[], machine: MACHINE_X86_64, max_glibc: None },
        ));
        assert!(e.contains("plain file"), "{e}");
        // A FIFO where the binary should be must not block, and is not a regular file.
        let fifo = tdir.join("release/pipe");
        let cfifo = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        unsafe { assert_eq!(libc::mkfifo(cfifo.as_ptr(), 0o644), 0) };
        let bins = ["pipe".to_string()];
        let e = err_text(package(
            &d.path().join("src"),
            &tdir,
            &Contents { binaries: &bins, include: &[], declared: None, fetched: &[], root: &[], machine: MACHINE_X86_64, max_glibc: None },
        ));
        assert!(e.contains("not a regular file"), "{e}");
    }

    #[test]
    fn a_file_may_not_share_a_name_with_a_folder_in_the_release() {
        let d = tree();
        let none: [String; 0] = [];
        // `a`, `a-1/b` and `a/b`: the clashing pair is not next to each other in the sorted
        // list, so only the check of every parent folder catches it.
        let mk = |dir: &str, s: &str| {
            let f = d.path().join(dir);
            std::fs::create_dir_all(&f).unwrap();
            let p = f.join("file");
            std::fs::write(&p, b"x").unwrap();
            (p, s.to_string())
        };
        let (fa, _) = mk("f0", "a");
        let (f1, _) = mk("f1", "a-1/b");
        let (fb, _) = mk("f2", "a/b");
        let fetched = [(fa, "a".to_string()), (f1, "a-1/b".to_string()), (fb, "a/b".to_string())];
        let e = err_text(package(
            &d.path().join("src"),
            &d.path().join("target"),
            &Contents { binaries: &none, include: &[], declared: None, fetched: &fetched, root: &[], machine: MACHINE_X86_64, max_glibc: None },
        ));
        assert!(e.contains("a and a/b"), "{e}");
    }

    /// A raw tar entry of any type: `t` is the header's type byte (`0` a file, `5` a
    /// directory), `name` the exact raw path bytes, `data` the payload for a file.
    fn raw_entry_t(t: u8, name: &[u8], data: &[u8]) -> Vec<u8> {
        let mut h = [0u8; 512];
        let n = name.len().min(100);
        h[..n].copy_from_slice(&name[..n]);
        h[156] = t;
        h[100..108].copy_from_slice(b"0000644\0");
        h[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
        for b in h[148..156].iter_mut() {
            *b = b' ';
        }
        let sum = h.iter().map(|b| *b as u32).sum::<u32>();
        h[148..154].copy_from_slice(format!("{:06o}", sum).as_bytes());
        h[154] = 0;
        h[155] = b' ';
        let mut out = h.to_vec();
        out.extend_from_slice(data);
        out.resize(out.len() + (512 - data.len() % 512) % 512, 0);
        out
    }

    /// The zstd-compressed bytes of the given raw entries, plus the end-of-archive blocks.
    fn raw_raw(entries: Vec<Vec<u8>>) -> Vec<u8> {
        let mut out = entries.into_iter().flatten().collect::<Vec<u8>>();
        out.extend([0u8; 1024]);
        zstd::encode_all(&out[..], 3).unwrap()
    }

    #[test]
    fn the_artifact_checker_refuses_directories_and_bad_paths() {
        // A directory entry is not a regular file.
        let bad = raw_raw(vec![raw_entry_t(b'5', b"bin", &[])]);
        let e = check(&bad).unwrap_err().to_string();
        assert!(e.contains("isn't a regular file"), "{e}");
        // A path that is not UTF-8 is refused on its raw bytes.
        let bad = raw_raw(vec![raw_entry_t(b'0', &[b'b', b'i', b'n', 0xff, b'x'], b"x")]);
        let e = check(&bad).unwrap_err().to_string();
        assert!(e.contains("not UTF-8"), "{e}");
    }
}
