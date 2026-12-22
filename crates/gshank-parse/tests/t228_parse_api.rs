//! t228 (open): the glibc and JUnit readers (`gshank_parse::glibc`, `gshank_parse::junit`),
//! from outside the crate. `t200_glibc_damage` and `t199_junit_cut` already hammer `required`
//! and `parse_junit` with damaged and cut-short inputs; this file checks the promises they
//! leave: versions compare as numbers, `section_names`, a hand-made version table, the last
//! failure's output cut to 40 lines, CDATA, nested suites and `tail`'s edges.

use gshank_core::summary::MAX_TAIL_LINES;
use gshank_parse::glibc::{self, Need};
use gshank_parse::junit::{parse_junit, tail};

#[test]
fn versions_compare_as_numbers_not_strings() {
    // As strings "2.17" sorts before "2.9"; the reader must not.
    assert!(glibc::runs_on(&Need::Glibc((2, 9)), (2, 17)));
    assert!(!glibc::runs_on(&Need::Glibc((2, 17)), (2, 9)));
    assert!(!glibc::runs_on(&Need::Glibc((2, 10)), (2, 9)));
    assert!(glibc::runs_on(&Need::Glibc((2, 17)), (2, 17)), "the same version runs");
    assert!(!glibc::runs_on(&Need::Glibc((3, 0)), (2, 43)));
    assert!(glibc::runs_on(&Need::Glibc((2, 43)), (3, 0)));
}

#[test]
fn parse_glibc_takes_major_and_minor_and_refuses_the_rest() {
    assert_eq!(glibc::parse_glibc("GLIBC_2.34"), Some((2, 34)));
    assert_eq!(glibc::parse_glibc("GLIBC_2"), Some((2, 0)), "a bare major means minor zero");
    assert_eq!(glibc::parse_glibc("GLIBC_2.2.5"), Some((2, 2)), "the third part is ignored");
    for bad in ["GLIBC_", "GLIBC_x", "GLIBC_2.x", "glibc_2.17", "GLIBC", ""] {
        assert_eq!(glibc::parse_glibc(bad), None, "{bad:?}");
    }
}

#[test]
fn parse_glibc_refuses_signs_and_spaces_in_its_parts() {
    for bad in ["GLIBC_+2.+3", "GLIBC_+2.3", "GLIBC_2.+3", "GLIBC_2.", "GLIBC_.3", "GLIBC_ 2.3"] {
        assert_eq!(glibc::parse_glibc(bad), None, "{bad:?}");
    }
    assert_eq!(glibc::parse_glibc("GLIBC_2.34"), Some((2, 34)));
    assert_eq!(glibc::parse_glibc("GLIBC_2"), Some((2, 0)));
    assert_eq!(glibc::parse_glibc("GLIBC_2.2.5"), Some((2, 2)));
}

#[test]
fn parse_ldd_version_reads_only_the_first_line_and_refuses_garbage() {
    assert_eq!(glibc::parse_ldd_version("ldd (Ubuntu GLIBC 2.43-2ubuntu2.4) 2.43\nCopyright (C) Free Software Foundation"), Some((2, 43)));
    assert_eq!(glibc::parse_ldd_version("GNU C Library (GNU/libc) stable release version 2.39"), Some((2, 39)));
    assert_eq!(glibc::parse_ldd_version(""), None);
    assert_eq!(glibc::parse_ldd_version("ldd (Debian 1:2.36-9+deb12u2)\n2.36"), None, "a version later in the output is not the answer");
}

#[test]
fn section_names_reads_the_table_and_refuses_what_is_not_an_elf() {
    let me = std::fs::read(std::env::current_exe().unwrap()).unwrap();
    let names = glibc::section_names(&me).unwrap();
    assert!(!names.is_empty() && names.iter().any(|n| n == ".text"), "{names:?}");
    assert!(glibc::section_names(&me[..52]).is_err(), "cut short inside the header");
    for bytes in [b"" as &[u8], b"#!/bin/sh\necho hi\n" as &[u8], b"\x7fELF" as &[u8]] {
        assert!(glibc::section_names(bytes).is_err(), "{bytes:?}");
    }
}

/// A minimal little-endian ELF64 with a `.gnu.version_r` holding the given bytes and a
/// string table with the libs and versions below. (The crate's inline tests build the same
/// shape; this is the reader's contract as seen from outside.)
fn elf64(verneed: &[u8]) -> Vec<u8> {
    let shstrtab = b"\0.shstrtab\0.gnu.version_r\0.dynstr\0".to_vec();
    let dynstr = b"\0libc.so.6\0GLIBC_2.17\0GLIBC_2.34\0libm.so.6\0GLIBC_2.27\0ld.so\0GLIBC_9.99\0".to_vec();
    let shoff = 64 + shstrtab.len() + verneed.len() + dynstr.len();
    let mut b = vec![0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    b.extend([3u16.to_le_bytes(), 62u16.to_le_bytes()].concat());
    b.extend(1u32.to_le_bytes());
    b.extend(0u64.to_le_bytes());
    b.extend(0u64.to_le_bytes());
    b.extend((shoff as u64).to_le_bytes());
    b.extend(0u32.to_le_bytes());
    b.extend(64u16.to_le_bytes()); // ehsize
    b.extend([0u8; 4]); // phentsize, phnum
    b.extend(64u16.to_le_bytes()); // shentsize
    b.extend(4u16.to_le_bytes()); // shnum
    b.extend(1u16.to_le_bytes()); // shstrndx
    b.extend_from_slice(&shstrtab);
    b.extend_from_slice(verneed);
    b.extend_from_slice(&dynstr);
    let shdr = |name: u32, typ: u32, off: u64, size: u64, link: u32| {
        let mut s = Vec::new();
        s.extend(name.to_le_bytes());
        s.extend(typ.to_le_bytes());
        s.extend([0u8; 16]);
        s.extend(off.to_le_bytes());
        s.extend(size.to_le_bytes());
        s.extend(link.to_le_bytes());
        s.extend(1u32.to_le_bytes());
        s.extend([0u8; 16]);
        s
    };
    b.extend(shdr(0, 0, 0, 0, 0));
    b.extend(shdr(1, 3, 64, shstrtab.len() as u64, 0));
    b.extend(shdr(11, 0x6ffffffe, 64 + shstrtab.len() as u64, verneed.len() as u64, 3));
    b.extend(shdr(26, 3, (64 + shstrtab.len() + verneed.len()) as u64, dynstr.len() as u64, 0));
    b
}

fn verneed(file: u32, cnt: u16, aux: u32, next: u32) -> [u8; 16] {
    let mut e = [0u8; 16];
    e[0..2].copy_from_slice(&1u16.to_le_bytes());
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
fn required_picks_the_newest_glibc_across_libs_and_skips_non_libs() {
    let mut v = Vec::new();
    v.extend(verneed(1, 2, 16, 48)); // libc.so.6: 2.17 and 2.34, next entry at +48
    v.extend(vernaux(11, 16));
    v.extend(vernaux(22, 0));
    v.extend(verneed(33, 1, 16, 32)); // libm.so.6: 2.27, next entry at +32
    v.extend(vernaux(43, 0));
    v.extend(verneed(54, 1, 16, 0)); // ld.so: 9.99, but it is not a lib
    v.extend(vernaux(60, 0));
    assert_eq!(glibc::required(&elf64(&v)).unwrap(), Need::Glibc((2, 34)));
}

#[test]
fn the_output_is_the_last_failures_cut_to_forty_lines() {
    let xml =
        r#"<testsuites><testsuite name="b"><testcase name="t" classname="b"><failure>FIRST-FAILURE</failure><failure>SECOND-FAILURE</failure></testcase></testsuite></testsuites>"#;
    let r = parse_junit(xml).unwrap();
    assert_eq!(r.tests.failed.len(), 1, "two failures are one failed test");
    assert_eq!(r.tests.failed[0].output_tail, "SECOND-FAILURE", "the last failure's output wins");
    let many: String = (1..=50).map(|i| format!("line{i}\n")).collect();
    let xml = format!("<testsuites><testsuite name=\"b\"><testcase name=\"t\" classname=\"b\"><failure>{many}</failure></testcase></testsuite></testsuites>");
    let r = parse_junit(&xml).unwrap();
    let t = &r.tests.failed[0].output_tail;
    let n = t.lines().count();
    assert_eq!(n, MAX_TAIL_LINES, "cut to the last 40 lines");
    assert!(t.starts_with("line11\n") && t.ends_with("line50"), "{t:?}");
}

#[test]
fn cdata_and_a_failure_beating_a_skip_come_back_as_written() {
    let xml = r#"<testsuites><testsuite name="b"><testcase name="t" classname="b"><failure>head
      <system-err><![CDATA[detail <tag> & stuff]]></system-err>
    </failure></testcase></testsuite></testsuites>"#;
    let r = parse_junit(xml).unwrap();
    assert!(r.tests.failed[0].output_tail.contains("detail <tag> & stuff"), "{:?}", r.tests.failed[0].output_tail);
    let xml = r#"<testsuites><testsuite name="b"><testcase name="t" classname="b"><failure>boom</failure><skipped/></testcase></testsuite></testsuites>"#;
    let r = parse_junit(xml).unwrap();
    assert_eq!(r.tests.failed.len(), 1, "a failure is a failure even if also skipped");
    assert_eq!(r.tests.skipped, 0);
}

#[test]
fn a_case_with_no_classname_takes_its_nearest_suite() {
    let xml = r#"<testsuites><testsuite name="outer"><testsuite name="inner"><testcase name="t"><failure>boom</failure></testcase></testsuite></testsuite></testsuites>"#;
    let r = parse_junit(xml).unwrap();
    assert_eq!(r.tests.failed[0].binary, "inner", "the nearest suite stands in");
    let xml = r#"<testsuites><testsuite name="outer"><testcase name="t" classname="explicit"><failure>boom</failure></testcase></testsuite></testsuites>"#;
    let r = parse_junit(xml).unwrap();
    assert_eq!(r.tests.failed[0].binary, "explicit", "the classname wins over the suite");
}

#[test]
fn a_self_closing_failure_marks_the_case_and_keeps_its_streams() {
    for tag in ["failure message=\"m\"", "error"] {
        let xml = format!("<testsuite name=\"s\"><testcase name=\"a\"><{tag}/><system-out>boom</system-out></testcase><testcase name=\"b\"/></testsuite>");
        let r = parse_junit(&xml).unwrap();
        assert_eq!(r.tests.passed, 1, "{tag}: case b is unaffected: {r:?}");
        assert_eq!(r.tests.failed.len(), 1, "{tag}: case a failed: {r:?}");
        assert_eq!(r.tests.failed[0].name, "a");
        assert!(r.tests.failed[0].output_tail.contains("boom"), "{tag}: the stream after the empty failure is the case's output: {:?}", r.tests.failed[0].output_tail);
    }
}

#[test]
fn a_self_closing_failure_does_not_steal_the_next_cases_output() {
    let xml = r#"<testsuite name="s"><testcase name="a"><failure/></testcase><testcase name="b"><failure>text</failure></testcase></testsuite>"#;
    let r = parse_junit(xml).unwrap();
    assert_eq!(r.tests.failed.len(), 2, "{r:?}");
    assert_eq!(r.tests.failed[0].name, "a");
    assert_eq!(r.tests.failed[1].name, "b");
    assert_eq!(r.tests.failed[1].output_tail, "text", "case b's output is exactly its own failure text: {:?}", r.tests.failed[1].output_tail);
}

#[test]
fn tail_handles_the_edges() {
    assert_eq!(tail("", 3), "");
    assert_eq!(tail("a\nb", 0), "", "zero lines is nothing");
    assert_eq!(tail("abc", 1), "abc");
    assert_eq!(tail("a\nb\nc", 5), "a\nb\nc");
}
