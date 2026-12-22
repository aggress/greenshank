//! t226 (open): the `tmpfiles` record, saved and loaded (`gshank_receive::roottmp`), from
//! outside the crate. The inline tests cover `reached`, the put-back's identity checks and
//! the save/load round trip through the API; this file checks the record as *JSON* (what is
//! really on disk), `load` on a record that is damaged or foreign,
//! and `save_notes` replacing old notes. The put-back is left to the inline tests.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use gshank_receive::roottmp::{TMPFILES_BEFORE, TMPFILES_LEFT, TmpEntry, load, rules_for, save_notes};
use gshank_receive::settings::Settings;

fn entry(path: &str) -> TmpEntry {
    TmpEntry { path: path.into(), was: None, dir: true, dev: 0, ino: 0, btime: None }
}

#[test]
fn the_record_on_disk_is_json_that_round_trips_and_refuses_foreign_keys() {
    let rec = vec![
        entry("/var/lib/awiki"),
        TmpEntry {
            path: "/var/lib/awiki/b.txt".into(),
            was: Some(gshank_receive::rootinstall::Meta { uid: 1, gid: 2, mode: 0o640 }),
            dir: false,
            dev: 9,
            ino: 10,
            btime: Some((5, 6)),
        },
    ];
    let text = serde_json::to_string(&rec).unwrap();
    assert_eq!(serde_json::from_str::<Vec<TmpEntry>>(&text).unwrap(), rec);
    let with_extra = serde_json::to_string(&rec[1]).unwrap().replace("\"dir\":false", "\"dir\":false,\"extra\":1");
    let e = serde_json::from_str::<Vec<TmpEntry>>(&format!("[{with_extra}]")).unwrap_err().to_string();
    assert!(e.contains("extra"), "an unknown field is a foreign record: {e}");
    assert_eq!(serde_json::from_str::<Vec<TmpEntry>>("[{\"path\":\"/x\",\"was\":null,\"dir\":true,\"dev\":0,\"ino\":0,\"btime\":null}]").unwrap(), vec![entry("/x")]);
    // The birth time is a `[seconds, nanos]` pair on disk.
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v[1]["btime"], serde_json::json!([5, 6]));
}

#[test]
fn load_refuses_a_record_that_is_damaged_or_the_wrong_shape() {
    let d = tempfile::tempdir().unwrap();
    std::fs::write(d.path().join(TMPFILES_BEFORE), b"not json").unwrap();
    let e = load(d.path()).unwrap_err().0;
    assert!(e.contains(TMPFILES_BEFORE), "{e}");
    std::fs::write(d.path().join(TMPFILES_BEFORE), b"[1, 2]").unwrap();
    assert!(load(d.path()).is_err(), "a list of numbers is not a record");
    let d2 = tempfile::tempdir().unwrap();
    assert_eq!(load(d2.path()).unwrap(), Vec::<TmpEntry>::new(), "no record file is an empty record");
}

#[test]
fn save_notes_replaces_the_old_notes() {
    let d = tempfile::tempdir().unwrap();
    assert_eq!(save_notes(d.path(), &["a was left".into(), "b was left".into()]), 2);
    assert_eq!(save_notes(d.path(), &["c was left".into()]), 1, "the count is the new notes'");
    assert_eq!(std::fs::read_to_string(d.path().join(TMPFILES_LEFT)).unwrap(), "c was left\n", "old notes do not linger");
}

#[test]
fn rules_for_adds_the_envs_accounts_in_order() {
    let pk = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
    let k = format!("es256:{}", URL_SAFE_NO_PAD.encode(pk.verifying_key().to_sec1_point(false).as_bytes()));
    let o = "https://greenshank.example.com";
    let s = Settings::parse(&format!(
        "host = \"build1\"\n[env.a]\napp = \"a\"\napp_dir = \"/services/a\"\napp_user = \"appu\"\ngated = true\npasskeys = [\"{k}\"]\norigin = \"{o}\"\nfile_prefix = \"awiki-\"\naccounts = [\"awiki-svc1\", \"awiki-svc2\"]\ntmpfiles_dirs = [\"/var/lib/awiki\"]",
    ))
    .unwrap();
    let e = s.env("a").unwrap();
    let (users, groups, secret) = rules_for(e);
    assert_eq!(users, vec!["root".to_string(), "appu".to_string(), "awiki-svc1".to_string(), "awiki-svc2".to_string()], "root, the app user, then the env's accounts");
    assert_eq!(groups, users);
    assert!(secret.is_empty(), "no secret paths, no secret dirs");
}
