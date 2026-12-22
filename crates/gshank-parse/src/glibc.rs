//! The newest glibc a Linux binary needs (design §4.1: checked against each target before a
//! release can ship there). Read from the ELF version-needs table: every `GLIBC_x.y` a
//! symbol asks for from libc.so.6 (or libm, libpthread and friends, which share glibc's
//! versioning). Pure: takes the file's bytes.

use object::read::elf::{ElfFile64, FileHeader};
use object::{Endianness, FileKind};

/// The names of a 64-bit ELF file's sections (to check, for example, that a release carries
/// no `.debug_info`).
pub fn section_names(elf: &[u8]) -> Result<Vec<String>, String> {
    let (sections, endian) = open_sections(elf)?;
    sections.iter().map(|s| sections.section_name(endian, s).map(|n| String::from_utf8_lossy(n).into_owned()).map_err(|e| format!("bad section name: {e}"))).collect()
}

/// A glibc version, `(major, minor)`; ordered, so the newest wins.
pub type GlibcVersion = (u32, u32);

#[derive(Debug, PartialEq, Eq)]
pub enum Need {
    /// Not dynamically linked against glibc (static, musl, a script).
    None,
    Glibc(GlibcVersion),
}

type Sections64<'a> = object::read::elf::SectionTable<'a, object::elf::FileHeader64<Endianness>>;

/// A 64-bit ELF file's section table, for both readers.
fn open_sections(elf: &[u8]) -> Result<(Sections64<'_>, Endianness), String> {
    let file = ElfFile64::<Endianness>::parse(elf).map_err(|e| format!("bad ELF file: {e}"))?;
    let endian = file.endian();
    let sections = file.elf_header().sections(endian, elf).map_err(|e| format!("bad ELF sections: {e}"))?;
    Ok((sections, endian))
}

/// The newest glibc version `elf` needs. Errors only for a file that claims to be a
/// 64-bit ELF but is malformed; anything that isn't one is `Need::None`.
pub fn required(elf: &[u8]) -> Result<Need, String> {
    if !matches!(FileKind::parse(elf), Ok(FileKind::Elf64)) {
        return Ok(Need::None);
    }
    let (sections, endian) = open_sections(elf)?;
    let Some((mut needs, link)) = sections.gnu_verneed(endian, elf).map_err(|e| format!("bad version table: {e}"))? else {
        return Ok(Need::None);
    };
    let strings = sections.strings(endian, elf, link).map_err(|e| format!("bad string table: {e}"))?;
    let mut newest: Option<GlibcVersion> = None;
    while let Some((need, mut auxes)) = needs.next().map_err(|e| format!("bad version entry: {e}"))? {
        let lib = need.file(endian, strings).map_err(|e| format!("bad library name: {e}"))?;
        if !lib.starts_with(b"lib") {
            continue;
        }
        while let Some(aux) = auxes.next().map_err(|e| format!("bad version entry: {e}"))? {
            let name = aux.name(endian, strings).map_err(|e| format!("bad version name: {e}"))?;
            if let Some(v) = std::str::from_utf8(name).ok().and_then(parse_glibc) {
                newest = newest.max(Some(v));
            }
        }
    }
    Ok(newest.map_or(Need::None, Need::Glibc))
}

/// `GLIBC_2.34` → (2, 34). `GLIBC_PRIVATE` and other names are ignored.
pub fn parse_glibc(name: &str) -> Option<GlibcVersion> {
    let v = name.strip_prefix("GLIBC_")?;
    let mut parts = v.split('.');
    let major = digits(parts.next()?)?;
    let minor = parts.next().map_or(Some(0), digits)?;
    Some((major, minor))
}

/// Parse a run of ASCII digits; `str::parse::<u32>` would also accept a leading `+` and
/// surrounding whitespace.
fn digits(part: &str) -> Option<u32> {
    if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    part.parse().ok()
}

/// The version from `ldd --version`'s first line (`ldd (Ubuntu GLIBC 2.43-2ubuntu2.4) 2.43`).
pub fn parse_ldd_version(output: &str) -> Option<GlibcVersion> {
    let last = output.lines().next()?.split_whitespace().last()?;
    parse_glibc(&format!("GLIBC_{last}"))
}

/// Can a binary needing `need` run on a target with glibc `target`?
pub fn runs_on(need: &Need, target: GlibcVersion) -> bool {
    match need {
        Need::None => true,
        Need::Glibc(v) => *v <= target,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_parse() {
        assert_eq!(parse_glibc("GLIBC_2.34"), Some((2, 34)));
        assert_eq!(parse_glibc("GLIBC_2.2.5"), Some((2, 2)));
        assert_eq!(parse_glibc("GLIBC_PRIVATE"), None);
        assert_eq!(parse_ldd_version("ldd (Ubuntu GLIBC 2.43-2ubuntu2.4) 2.43\nCopyright"), Some((2, 43)));
        assert!(runs_on(&Need::Glibc((2, 39)), (2, 43)));
        assert!(!runs_on(&Need::Glibc((2, 43)), (2, 39)));
        assert!(runs_on(&Need::None, (2, 17)));
    }

    /// A minimal little-endian ELF64: four sections, a `.gnu.version_r` with the given
    /// bytes and a string table with `libc.so.6`, `GLIBC_2.17`, `GLIBC_2.34`, `ld.so` and
    /// `GLIBC_9.99` at offsets 1, 11, 22, 33 and 39.
    fn elf64(verneed: &[u8]) -> Vec<u8> {
        let shstrtab = b"\0.shstrtab\0.gnu.version_r\0.dynstr\0".to_vec();
        let dynstr = b"\0libc.so.6\0GLIBC_2.17\0GLIBC_2.34\0ld.so\0GLIBC_9.99\0".to_vec();
        let shoff = 64 + shstrtab.len() + verneed.len() + dynstr.len();
        let mut b = vec![0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        b.extend((3u16).to_le_bytes()); // ET_DYN
        b.extend((62u16).to_le_bytes()); // x86-64
        b.extend(1u32.to_le_bytes());
        b.extend(0u64.to_le_bytes()); // entry, phoff
        b.extend(0u64.to_le_bytes());
        b.extend((shoff as u64).to_le_bytes());
        b.extend(0u32.to_le_bytes());
        b.extend(64u16.to_le_bytes()); // ehsize
        b.extend([0u8, 0, 0, 0]); // phentsize, phnum
        b.extend((64u16).to_le_bytes()); // shentsize
        b.extend((4u16).to_le_bytes()); // shnum
        b.extend((1u16).to_le_bytes()); // shstrndx
        b.extend_from_slice(&shstrtab);
        b.extend_from_slice(verneed);
        b.extend_from_slice(&dynstr);
        let shdr = |name: u32, typ: u32, off: u64, size: u64, link: u32| {
            let mut s = Vec::new();
            s.extend(name.to_le_bytes());
            s.extend(typ.to_le_bytes());
            s.extend([0u8; 16]); // flags, addr
            s.extend(off.to_le_bytes());
            s.extend(size.to_le_bytes());
            s.extend(link.to_le_bytes());
            s.extend(1u32.to_le_bytes()); // info
            s.extend([0u8; 16]); // addralign, entsize
            s
        };
        b.extend(shdr(0, 0, 0, 0, 0));
        b.extend(shdr(1, 3, 64, shstrtab.len() as u64, 0)); // .shstrtab
        b.extend(shdr(11, 0x6ffffffe, 64 + shstrtab.len() as u64, verneed.len() as u64, 3)); // .gnu.version_r
        b.extend(shdr(26, 3, (64 + shstrtab.len() + verneed.len()) as u64, dynstr.len() as u64, 0)); // .dynstr
        b
    }

    fn verneed(file: u32, cnt: u16, aux: u32, next: u32) -> [u8; 16] {
        let mut e = [0u8; 16];
        e[0..2].copy_from_slice(&1u16.to_le_bytes()); // vn_version
        e[2..4].copy_from_slice(&cnt.to_le_bytes());
        e[4..8].copy_from_slice(&file.to_le_bytes());
        e[8..12].copy_from_slice(&aux.to_le_bytes());
        e[12..16].copy_from_slice(&next.to_le_bytes());
        e
    }

    fn vernaux(name: u32, next: u32) -> [u8; 16] {
        let mut e = [0u8; 16];
        e[8..12].copy_from_slice(&name.to_le_bytes());
        e[12..16].copy_from_slice(&next.to_le_bytes());
        e
    }

    #[test]
    fn a_hand_made_verneed_gives_the_newest_glibc_and_skips_non_libs() {
        // `vn_aux`/`vn_next` are offsets from the current entry. libc.so.6 asks for 2.17 and
        // 2.34; `ld.so` (not a lib) asks for 9.99 and must be skipped.
        let mut v = Vec::new();
        v.extend(verneed(1, 2, 16, 48)); // entry 0: two auxes at +16/+32, next entry at +48
        v.extend(vernaux(11, 16)); // GLIBC_2.17, next aux at +16
        v.extend(vernaux(22, 0)); // GLIBC_2.34, last aux
        v.extend(verneed(33, 1, 16, 0)); // entry 1: ld.so, one aux at +16 (=64)
        v.extend(vernaux(39, 0)); // GLIBC_9.99
        assert_eq!(required(&elf64(&v)).unwrap(), Need::Glibc((2, 34)));
    }

    #[test]
    fn a_verneed_pointer_past_the_end_is_an_error() {
        let mut v = Vec::new();
        v.extend(verneed(1, 1, 16, 1000)); // vn_next runs past the section
        v.extend(vernaux(11, 0));
        assert!(required(&elf64(&v)).is_err(), "vn_next past the end");
        let v: Vec<u8> = verneed(1, 1, 1000, 0).to_vec(); // vn_aux past the section
        assert!(required(&elf64(&v)).is_err(), "vn_aux past the end");
    }

    #[test]
    fn a_verneed_count_larger_than_the_auxes_terminates() {
        // vn_cnt claims 10 auxes but there is one (and it says `vna_next = 0`). The aux walk
        // is bounded by the count, so this re-reads the same aux and stops: no hang.
        let mut v = Vec::new();
        v.extend(verneed(1, 10, 16, 0));
        v.extend(vernaux(11, 0));
        assert_eq!(required(&elf64(&v)).unwrap(), Need::Glibc((2, 17)));
    }

    #[test]
    fn a_verneed_that_folds_back_into_its_own_bytes_terminates() {
        // The closest thing to a loop the format allows: `vn_next` points at this entry's own
        // aux bytes, which re-parse as a version entry with an empty library and `vn_next = 0`
        // (a true cycle is unrepresentable: offsets are relative and non-negative, and 0 means
        // end). The walk must terminate, not hang or panic.
        let mut v = Vec::new();
        v.extend(verneed(1, 1, 16, 16)); // next "entry" is my own aux at +16
        v.extend(vernaux(11, 0)); // re-parsed: version=0, cnt=0, file=0, aux=11, next=0
        assert_eq!(required(&elf64(&v)).unwrap(), Need::Glibc((2, 17)));
    }

    #[test]
    fn malformed_64_bit_elfs_error_or_give_none_never_a_version() {
        let me = std::fs::read(std::env::current_exe().unwrap()).unwrap();
        // Too short to even claim to be an ELF: `Need::None`.
        assert_eq!(required(&me[..4]).unwrap(), Need::None);
        // Claims ELF64 but is truncated (the header needs 64 bytes): an error.
        assert!(required(&me[..52]).is_err(), "52-byte truncation");
        assert!(required(&me[..64]).is_err(), "header only, no section table");
        // The wrong class (ELF32) or an unrecognised class: not a 64-bit ELF.
        let mut bad = me.clone();
        bad[4] = 1;
        assert_eq!(required(&bad).unwrap(), Need::None);
        for class in [0u8, 3] {
            bad[4] = class;
            assert_eq!(required(&bad).unwrap(), Need::None, "class {class}");
        }
        // A wrong byte order: the header is then read the wrong way round and must error.
        for data in [0u8, 2] {
            bad[4] = 2;
            bad[5] = data;
            assert!(required(&bad).is_err(), "EI_DATA={data}");
        }
        // Bytes that really are big-endian-encoded are garbage to it: error or None.
        let mut be_bytes = verneed(1, 1, 16, 0).to_vec();
        be_bytes.extend(vernaux(11, 0));
        let mut be = elf64(&be_bytes);
        for i in (16..be.len().saturating_sub(1)).step_by(2) {
            be.swap(i, i + 1); // byte-swap every multi-byte field after `e_ident`
        }
        be[5] = 2;
        assert!(matches!(required(&be), Err(_) | Ok(Need::None)), "big-endian bytes gave {:?}", required(&be));
        // Section table pointers past the end of the file.
        let mut bad = me.clone();
        bad[40..48].copy_from_slice(&u64::MAX.to_le_bytes()); // e_shoff
        assert!(required(&bad).is_err(), "e_shoff past the end");
        let mut bad = me.clone();
        bad[60..62].copy_from_slice(&0xFFFFu16.to_le_bytes()); // e_shnum
        assert!(required(&bad).is_err(), "e_shnum past the end");
        let mut bad = me.clone();
        bad[58..60].copy_from_slice(&4u16.to_le_bytes()); // e_shentsize too small
        assert!(required(&bad).is_err(), "e_shentsize too small");
    }

    #[test]
    fn real_binaries_on_this_machine() {
        // The test binary itself is dynamically linked against glibc on the build host.
        let me = std::fs::read(std::env::current_exe().unwrap()).unwrap();
        match required(&me).unwrap() {
            Need::Glibc((2, minor)) => assert!((17..=60).contains(&minor), "2.{minor}"),
            other => panic!("expected a glibc need, got {other:?}"),
        }
        assert_eq!(required(b"#!/bin/sh\necho hi\n").unwrap(), Need::None);
        assert_eq!(required(b"").unwrap(), Need::None);
        let mut broken = me[..200].to_vec();
        broken.resize(4096, 0xff);
        assert!(required(&broken).is_err() || required(&broken) == Ok(Need::None));
    }
}
