//! Attack tests for `unpack` (task t34): every archive is hostile by construction.
//! Raw tar headers are written by hand wherever `tar::Builder` would refuse or normalise
//! the bad value. Each test names its attack and says what a bad build would hand over.

use std::fs::File;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use gshank_receive::unpack::{Limits, open_artifact, unpack};

/// Small limits so every cap is reached with kilobytes, not gigabytes.
const LIM: Limits = Limits { max_entries: 64, max_total_bytes: 1 << 20, max_file_bytes: 1 << 20, max_path_len: 256 };

// ---- raw tar construction ----------------------------------------------------

/// Write `val` as the fixed-width octal field tar stores (zero-padded, NUL terminated).
fn octal(dst: &mut [u8], val: u64) {
    let s = format!("{:0width$o}\0", val, width = dst.len() - 1);
    assert!(s.len() <= dst.len(), "field too wide for {val:?}");
    dst[..s.len()].copy_from_slice(s.as_bytes());
}

/// One raw 512-byte tar header. The fields are written byte by byte because the
/// `tar` crate's own setters would reject or clean exactly the values under test.
fn header(name: &[u8], typeflag: u8, mode: u32, size: u64, linkname: &[u8], prefix: &[u8]) -> Vec<u8> {
    header_with(tar::Header::new_gnu(), name, typeflag, mode, size, linkname, prefix)
}

/// As `header`, but a USTAR header: only USTAR (and PAX) headers carry a `prefix` field.
fn header_ustar(name: &[u8], typeflag: u8, mode: u32, size: u64, linkname: &[u8], prefix: &[u8]) -> Vec<u8> {
    header_with(tar::Header::new_ustar(), name, typeflag, mode, size, linkname, prefix)
}

fn header_with(mut h: tar::Header, name: &[u8], typeflag: u8, mode: u32, size: u64, linkname: &[u8], prefix: &[u8]) -> Vec<u8> {
    let o = h.as_old_mut();
    // OldHeader's `pad` (offset 257..512) holds uname, gname, devmajor, devminor and prefix.
    assert!(name.len() <= 100 && linkname.len() <= 100 && prefix.len() <= 155);
    o.name[..name.len()].copy_from_slice(name);
    o.linkflag = [typeflag];
    octal(&mut o.mode, u64::from(mode));
    octal(&mut o.size, size);
    octal(&mut o.mtime, 0);
    o.linkname[..linkname.len()].copy_from_slice(linkname);
    o.pad[88..88 + prefix.len()].copy_from_slice(prefix);
    h.set_cksum();
    h.as_bytes().to_vec()
}

/// Overwrite the user/group name fields of a raw header and fix the checksum. The uid and
/// gid fields stay at 0, which is exactly what the zero-owner attack asks for.
fn set_owner(h: &mut [u8], user: &[u8], group: &[u8]) {
    h[265..265 + user.len()].copy_from_slice(user);
    h[297..297 + group.len()].copy_from_slice(group);
    h[148..156].copy_from_slice(&[b' '; 8]);
    let c: u32 = h.iter().map(|b| u32::from(*b)).sum();
    h[148..154].copy_from_slice(format!("{c:06o}").as_bytes());
    h[154] = 0;
    h[155] = b' ';
}

fn file(name: &[u8], data: &[u8], mode: u32) -> Vec<u8> {
    header(name, b'0', mode, data.len() as u64, b"", b"")
}

fn dir(name: &[u8]) -> Vec<u8> {
    header(name, b'5', 0o755, 0, b"", b"")
}

/// A header plus its data block, zero-padded to a 512-byte multiple.
fn entry(h: Vec<u8>, data: &[u8]) -> Vec<u8> {
    let mut v = h;
    v.extend_from_slice(data);
    v.resize(v.len().div_ceil(512) * 512, 0);
    v
}

/// Concatenate entries and add the two end-of-archive blocks.
fn tar_bytes(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut v: Vec<u8> = parts.iter().flatten().copied().collect();
    v.extend(std::iter::repeat_n(0u8, 1024));
    v
}

/// One PAX extended-header record: `LEN key=value\n`, where LEN counts the whole record
/// (POSIX pax records are newline terminated, as the tar crate's parser expects).
fn pax_record(key: &str, value: &str) -> Vec<u8> {
    let inner = format!("{key}={value}");
    let mut len = inner.len() + 2;
    loop {
        let t = inner.len() + len.to_string().len() + 2;
        if t == len {
            break;
        }
        len = t;
    }
    format!("{len} {inner}\n").into_bytes()
}

// ---- scaffolding -------------------------------------------------------------

fn mode_of(p: &Path) -> u32 {
    std::fs::metadata(p).unwrap().permissions().mode() & 0o7777
}

fn paths_under(p: &Path, out: &mut Vec<PathBuf>) {
    if p.symlink_metadata().is_err() {
        return;
    }
    out.push(p.to_path_buf());
    if let Ok(rd) = std::fs::read_dir(p) {
        for e in rd.flatten() {
            paths_under(&e.path(), out);
        }
    }
}

/// `<tmp>/app/releases` laid out the way the receiver sees a real target: real folders,
/// no group or other write, owned by whoever runs the test.
fn scaffold() -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    let r = d.path().join("app/releases");
    std::fs::create_dir_all(&r).unwrap();
    for p in [d.path().join("app"), r] {
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    d
}

fn out_of(d: &Path) -> PathBuf {
    d.join("app/releases/out")
}

/// Compress `raw` with zstd into a fresh releases folder and unpack it through the
/// public API (`open_artifact` then `unpack`). Returns the tempdir and the result.
fn run(raw: &[u8], limits: Limits) -> (tempfile::TempDir, Result<(), gshank_receive::Refused>) {
    let d = scaffold();
    let a = d.path().join("a.tar.zst");
    std::fs::write(&a, zstd::encode_all(raw, 3).unwrap()).unwrap();
    let f: File = open_artifact(&a).unwrap().0;
    let dest = out_of(d.path());
    (d, unpack(f, &dest, limits))
}

// ---- attacks -----------------------------------------------------------------

#[test]
fn dot_slash_then_upup_paths_are_refused() {
    // If these unpacked, the archive could drop a file anywhere the receiver can write.
    for name in [b"./a/../../b".as_slice(), b"./../../etc/cron.d/evil".as_slice(), b"/".as_slice()] {
        let (d, r) = run(&tar_bytes(&[entry(file(name, b"y", 0o644), b"y")]), LIM);
        assert!(r.is_err(), "{name:?} was accepted");
        assert!(!out_of(d.path()).exists(), "{name:?} left a release folder");
    }
}

#[test]
fn a_prefix_field_that_climbs_out_is_refused() {
    // prefix="../" + name would write the file into the folder above the release.
    let h = header_ustar(b"evil", b'0', 0o644, 1, b"", b"..");
    let (d, r) = run(&tar_bytes(&[entry(h, b"y")]), LIM);
    assert!(r.is_err());
    assert!(!d.path().join("app").join("evil").exists());
    assert!(!d.path().join("evil").exists());
}

#[test]
fn an_empty_name_is_refused() {
    // An empty path resolves to the release root itself and could clobber its entry.
    let h = header(b"", b'0', 0o644, 0, b"", b"");
    let (d, r) = run(&tar_bytes(&[entry(h, b"")]), LIM);
    assert!(r.is_err(), "empty name accepted");
    assert!(!out_of(d.path()).exists());
}

#[test]
fn a_nul_in_a_name_cannot_escape() {
    // If "a\0b" leaked to the disk un-trimmed, the file's real name hides from listing.
    let h = header(b"a\0b", b'0', 0o644, 1, b"", b"");
    let (d, r) = run(&tar_bytes(&[entry(h, b"y")]), LIM);
    if r.is_ok() {
        // Acceptable only if the tar library trimmed the name to the plain, safe part.
        let mut got = Vec::new();
        paths_under(&out_of(d.path()), &mut got);
        let out = out_of(d.path());
        assert_eq!(got, vec![out.clone(), out.join("a")], "a NUL reached the disk");
    }
}

#[test]
fn a_plain_symlink_is_refused() {
    // A planted symlink would redirect a later write or read to /etc, /dev or a home dir.
    let h = header(b"link", b'l', 0o777, 0, b"/etc", b"");
    let (d, r) = run(&tar_bytes(&[entry(h, b"")]), LIM);
    assert!(r.is_err(), "symlink accepted");
    assert!(!out_of(d.path()).join("link").exists());
}

#[test]
fn hardlinks_devices_and_fifos_are_refused() {
    // A hardlink to /etc/shadow, a device node, or a fifo would change what later
    // writes and reads touch, or hang anything opening the release.
    for (tf, link) in [(b'2', "../.."), (b'6', ""), (b'8', ""), (b'7', "")] {
        let h = header(b"n", tf, 0o644, 0, link.as_bytes(), b"");
        let (d, r) = run(&tar_bytes(&[entry(h, b"")]), LIM);
        assert!(r.is_err(), "entry type {tf:?} accepted");
        assert!(!out_of(d.path()).join("n").exists());
    }
}

#[test]
fn a_pax_path_that_escapes_is_refused() {
    // The plain header says "bin/tool"; only the PAX record carries "../../evil".
    let rec = pax_record("path", "../../evil");
    let pax = header(b"PaxHeaders.0", b'x', 0o644, rec.len() as u64, b"", b"");
    let (d, r) = run(&tar_bytes(&[entry(pax, &rec[..]), entry(file(b"bin/tool", b"y", 0o644), b"y")]), LIM);
    assert!(r.is_err(), "PAX path escape accepted");
    assert!(!out_of(d.path()).exists());
    assert!(!d.path().join("app").join("evil").exists());
}

#[test]
fn a_gnu_long_name_that_escapes_is_refused() {
    // A 'L' long-name entry carries the real path when the 100-byte field looks too short.
    let lname = header(b"./@LongLink", b'L', 0o644, 8, b"", b"");
    let (d, r) = run(&tar_bytes(&[entry(lname, b"../evil\0"), entry(file(b"z", b"y", 0o644), b"y")]), LIM);
    assert!(r.is_err(), "GNU long-name escape accepted");
    assert!(!out_of(d.path()).exists());
}

#[test]
fn duplicate_paths_are_refused() {
    // A second entry under an already claimed path could replace the first one on disk.
    for parts in [
        vec![entry(dir(b"a"), b""), entry(file(b"a", b"1", 0o644), b"1")],                 // dir then file
        vec![entry(file(b"a", b"1", 0o644), b"1"), entry(dir(b"a/"), b"")],                // file then dir
        vec![entry(file(b"a", b"1", 0o644), b"1"), entry(file(b"a/", b"2", 0o644), b"2")], // a then a/
    ] {
        let (d, r) = run(&tar_bytes(&parts), LIM);
        assert!(r.is_err(), "{parts:?} accepted");
        assert!(!out_of(d.path()).exists());
    }
}

#[test]
fn setuid_setgid_and_sticky_bits_are_dropped() {
    // A setuid or setgid binary would run with its owner's or group's rights; sticky would fight the operator.
    let (d, r) = run(&tar_bytes(&[entry(file(b"sg", b"x", 0o2755), b"1"), entry(file(b"st", b"x", 0o1644), b"2"), entry(file(b"su", b"x", 0o4755), b"3")]), LIM);
    r.unwrap();
    let out = out_of(d.path());
    // The receiver sets modes itself, whatever its umask: executables 0755, the rest 0644.
    let want_exec = 0o755;
    let want_plain = 0o644;
    assert_eq!(mode_of(&out.join("sg")), want_exec, "setgid survived");
    assert_eq!(mode_of(&out.join("st")), want_plain, "sticky survived");
    assert_eq!(mode_of(&out.join("sg")) & 0o7000, 0);
    assert_eq!(mode_of(&out.join("st")) & 0o7000, 0);
    assert_eq!(mode_of(&out.join("su")), want_exec, "setuid survived");
}

#[test]
fn zero_owner_and_group_are_ignored() {
    // Owner 0 in the header is inert: the file must belong to the receiver, not root.
    let mut h = header(b"owned", b'0', 0o644, 1, b"", b"");
    set_owner(&mut h, b"root", b"root");
    let (d, r) = run(&tar_bytes(&[entry(h, b"y")]), LIM);
    r.unwrap();
    let f = out_of(d.path()).join("owned");
    let me = std::fs::symlink_metadata(d.path().join("app/releases")).unwrap().uid();
    assert_eq!(std::fs::metadata(&f).unwrap().uid(), me, "archive owner was applied");
}

#[test]
fn a_zstd_bomb_stops_at_the_cap() {
    // A few compressed kilobytes expanding past the cap must stop at the cap, not fill disk.
    let cap: u64 = 1 << 20;
    let zeros = vec![0u8; cap as usize];
    let small = Limits { max_file_bytes: cap, ..LIM };
    let (d, r) = run(&tar_bytes(&[entry(file(b"bomb", &zeros[..], 0o644), &zeros[..])]), small);
    r.unwrap(); // exactly the cap is allowed
    let p = d.path().join("a.tar.zst");
    let m = std::fs::metadata(&p).unwrap();
    assert!(m.len() < 10_000, "bomb compressed to {}", m.len());
    assert_eq!(std::fs::metadata(out_of(d.path()).join("bomb")).unwrap().len(), cap);

    // One byte over the cap is refused before a single byte is written.
    let (d, r) = run(&tar_bytes(&[entry(file(b"bomb", &zeros[..], 0o644), &zeros[..])]), Limits { max_file_bytes: cap - 1, ..LIM });
    assert!(r.is_err(), "over-cap bomb accepted");
    assert!(!out_of(d.path()).exists());
}

#[test]
fn the_total_cap_stops_mid_stream() {
    // Filling the budget across many small files must stop the unpack, not keep going.
    let lim = Limits { max_total_bytes: 250, ..LIM };
    let big = [b'x'; 100];
    let (d, r) = run(&tar_bytes(&[entry(file(b"a", &big, 0o644), &big), entry(file(b"b", &big, 0o644), &big), entry(file(b"c", &big, 0o644), &big)]), lim);
    assert!(r.is_err(), "total cap not enforced");
    assert!(!out_of(d.path()).exists(), "partial release left behind");
}

#[test]
fn a_header_lying_about_size_is_contained() {
    // A short claim with a longer stream could make the bytes after it read as a header.
    let lie = header(b"lie", b'0', 0o644, 4, b"", b"");
    let (d, r) = run(&tar_bytes(&[entry(lie, &[0xffu8; 100])]), LIM);
    if r.is_ok() {
        assert_eq!(std::fs::metadata(out_of(d.path()).join("lie")).unwrap().len(), 4, "more bytes written than claimed");
    }
    assert!(!d.path().join("ff").exists());

    // The reverse: a big claim over a stream that ends early must fail cleanly.
    let big = header(b"big", b'0', 0o644, 64 * 1024, b"", b"");
    let (d, r) = run(&tar_bytes(&[entry(big, b"")]), LIM);
    assert!(r.is_err(), "truncated stream accepted");
    assert!(!out_of(d.path()).exists());
}

#[test]
fn a_truncated_archive_is_refused() {
    // A cut-off transfer must not leave a half release that looks complete.
    let full = zstd::encode_all(&tar_bytes(&[entry(file(b"a", b"hello world", 0o644), b"hello world")])[..], 3).unwrap();
    let (d, r) = run(&full[..full.len() / 2], LIM);
    assert!(r.is_err(), "truncated archive accepted");
    assert!(!out_of(d.path()).exists());
}

#[test]
fn trailing_garbage_after_the_end_blocks_is_ignored() {
    // Junk after the two zero blocks must not be parsed as an entry.
    let mut raw = tar_bytes(&[entry(file(b"x", b"1", 0o644), b"1")]);
    raw.extend(std::iter::repeat_n(0xABu8, 512));
    let (d, r) = run(&raw, LIM);
    r.unwrap();
    let mut got = Vec::new();
    paths_under(&out_of(d.path()), &mut got);
    let out = out_of(d.path());
    assert_eq!(got, vec![out.clone(), out.join("x")]);
}

#[test]
fn unpacking_into_an_existing_dest_is_refused_and_left_alone() {
    // A dest that already holds a release must not be clobbered by a failed unpack.
    let d = scaffold();
    let dest = out_of(d.path());
    std::fs::create_dir_all(&dest).unwrap();
    std::fs::write(dest.join("sentinel"), b"old release").unwrap();
    let a = d.path().join("a.tar.zst");
    std::fs::write(&a, zstd::encode_all(&tar_bytes(&[entry(file(b"new", b"1", 0o644), b"1")])[..], 3).unwrap()).unwrap();
    let f = open_artifact(&a).unwrap().0;
    assert!(unpack(f, &dest, LIM).is_err(), "existing dest accepted");
    assert_eq!(std::fs::read(dest.join("sentinel")).unwrap(), b"old release", "old release touched");
}

#[test]
fn a_symlinked_release_parent_or_dest_is_refused() {
    // If releases/ were a link to a writable place, a bad unpack could write anywhere.
    let d = scaffold();
    std::fs::remove_dir(d.path().join("app/releases")).unwrap();
    let target = d.path().join("somewhere");
    std::fs::create_dir(&target).unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::os::unix::fs::symlink(&target, d.path().join("app/releases")).unwrap();
    let a = d.path().join("a.tar.zst");
    std::fs::write(&a, zstd::encode_all(&tar_bytes(&[entry(file(b"x", b"1", 0o644), b"1")])[..], 3).unwrap()).unwrap();
    let f = open_artifact(&a).unwrap().0;
    // dest is reached through the symlink, so the receiver's owner check sees the link.
    let dest = d.path().join("app/releases/out");
    assert!(unpack(f, &dest, LIM).is_err(), "symlinked releases accepted");
    assert!(!target.join("out").exists(), "wrote through the link and left it");

    // And a dest path that is itself a link to a file must not be followed or replaced.
    let d = scaffold();
    let victim = d.path().join("victim");
    std::fs::write(&victim, b"keep me").unwrap();
    let dest = out_of(d.path());
    std::os::unix::fs::symlink(&victim, &dest).unwrap();
    let a = d.path().join("a.tar.zst");
    std::fs::write(&a, zstd::encode_all(&tar_bytes(&[entry(file(b"x", b"1", 0o644), b"1")])[..], 3).unwrap()).unwrap();
    let f = open_artifact(&a).unwrap().0;
    assert!(unpack(f, &dest, LIM).is_err(), "symlinked dest accepted");
    assert_eq!(std::fs::read(&victim).unwrap(), b"keep me", "the link target was touched");
}
