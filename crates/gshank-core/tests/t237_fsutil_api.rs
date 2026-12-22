//! Named cases for `fsutil` that the inline tests and t207's random trees leave out:
//! the exact bytes `write_json_atomic` leaves, its no-parent error, and
//! `open_base_dir`'s three refusals.

use std::os::unix::fs::symlink;
use std::path::Path;

use gshank_core::fsutil::{open_base_dir, read_json, write_json_atomic};

#[test]
fn an_atomic_write_leaves_the_value_plus_a_final_newline_and_no_temp_file() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("x.json");
    write_json_atomic(&p, &vec![1, 2]).unwrap();
    let text = std::fs::read_to_string(&p).unwrap();
    assert!(text.ends_with('\n') && !text.ends_with("\n\n"), "{text:?}");
    assert_eq!(serde_json::from_str::<Vec<u32>>(&text).unwrap(), vec![1, 2]);
    // Replacing an existing file leaves no temp file beside it.
    write_json_atomic(&p, &vec![3]).unwrap();
    assert_eq!(read_json::<Vec<u32>>(&p).unwrap(), vec![3]);
    let names: Vec<_> = std::fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert_eq!(names, ["x.json"]);
}

#[test]
fn a_path_with_no_parent_directory_is_an_error() {
    assert!(write_json_atomic(Path::new(""), &vec![1]).is_err());
}

#[test]
fn open_base_dir_refuses_a_symlink_a_regular_file_and_a_missing_path() {
    let d = tempfile::tempdir().unwrap();
    let real = d.path().join("real");
    std::fs::create_dir(&real).unwrap();
    let link = d.path().join("link");
    symlink(&real, &link).unwrap();
    assert!(open_base_dir(&link).is_err(), "a symlink to a folder must not be opened");
    let file = d.path().join("f");
    std::fs::write(&file, b"x").unwrap();
    assert!(open_base_dir(&file).is_err(), "a regular file is not a folder");
    assert!(open_base_dir(&d.path().join("never-was")).is_err());
    assert!(open_base_dir(&real).is_ok());
}
