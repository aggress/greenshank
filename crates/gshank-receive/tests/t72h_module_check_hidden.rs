//! Held out from whoever writes the code: hostile cases for the module check (module envs, step 2).

use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use gshank_receive::modulecheck::{MAX_BYTES, check_argv, copy_once, env_only_keys_set, judge, parse_report, stage};
use gshank_receive::settings::ModuleSettings;

/// The example program's env-only keys (a module env's `env_only`).
fn keys() -> Vec<String> {
    ["MON_METRICS_URL", "MON_BIND", "MON_DATA_DIR", "MON_PUBLIC_URL", "MON_METRICS_AUTH_FILE"].map(String::from).to_vec()
}

fn m() -> ModuleSettings {
    ModuleSettings {
        service: "auth".into(),
        modules_dir: PathBuf::from("/etc/mon/modules.d"),
        program: PathBuf::from("/usr/local/bin/mon"),
        program_env: None,
        unit: "mon.service".into(),
        release_dir: "mon".into(),
        config: PathBuf::from("/etc/mon/mon.toml"),
        check_net: vec![],
        health: "http://127.0.0.1:8787/healthz".into(),
        pass_metric: "mon_last_pass_timestamp_seconds".into(),
        env_only: vec![],
    }
}

fn doc(v: serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(&v).unwrap()
}

#[test]
fn judge_is_strict_about_what_counts_as_ok() {
    // "ok" must be the JSON boolean true, every entry's level is read exactly, and a FAIL
    // hidden under another key or spelled differently still counts as unknown → refused.
    for (out, why) in [
        (doc(serde_json::json!({"ok": "true", "lines": []})), "ok as a string"),
        (doc(serde_json::json!({"ok": 1, "lines": []})), "ok as a number"),
        (doc(serde_json::json!({"ok": true, "lines": {}})), "lines not an array"),
        (doc(serde_json::json!({"ok": true, "lines": [{"level": "FAIL ", "key": "x", "text": "t"}]})), "an unknown level"),
        (doc(serde_json::json!({"ok": true, "lines": [{"key": "x", "text": "t"}]})), "a line with no level"),
        (doc(serde_json::json!([{"ok": true, "lines": []}])), "an array, not an object"),
        (b"{\"ok\": true, \"lines\": [], \"ok\": false}".to_vec(), "a duplicate key"),
        (b"{\"ok\": true, \"lines\": [{\"level\": \"ok\", \"key\": \"k\"}]}".to_vec(), "a line with no text"),
    ] {
        assert!(judge(0, &out, b"").is_err(), "{why}");
    }
    // A clean run with a non-zero exit is still refused (doctor's exit is authoritative).
    assert!(judge(1, &doc(serde_json::json!({"ok": true, "lines": []})), b"").is_err(), "exit 1");
    // Leading/trailing whitespace and one trailing newline are fine.
    assert!(judge(0, &[b"\n".to_vec(), doc(serde_json::json!({"ok": true, "lines": []})), b"\n".to_vec()].concat(), b"").is_ok());
}

#[test]
fn judge_never_echoes_control_characters() {
    let e = judge(1, &doc(serde_json::json!({"ok": false, "lines": [{"level": "FAIL", "key": "k", "text": "a\u{1b}[2Jb\nc"}]})), b"").unwrap_err().0;
    assert!(!e.contains('\u{1b}'), "{e:?}");
    let e = judge(1, &doc(serde_json::json!({"ok": false, "lines": [{"level": "FAIL", "key": "\u{1b}k\u{202e}", "text": "t"}]})), b"").unwrap_err().0;
    assert!(!e.contains('\u{1b}') && !e.contains('\u{202e}'), "{e:?}");
    let e = judge(0, b"\x1bx", b"").unwrap_err().0;
    assert!(!e.contains('\u{1b}'), "{e:?}");
    let e = judge(1, b"", b"Error: \x1b]0;evil\x07 bad\n").unwrap_err().0;
    assert!(!e.contains('\u{1b}') && !e.contains('\u{7}'), "{e:?}");
}

#[test]
fn stage_never_writes_outside_the_staged_folder_or_follows_a_staged_link() {
    let t = tempfile::tempdir().unwrap();
    let live = t.path().join("live");
    std::fs::create_dir(&live).unwrap();
    std::fs::write(live.join("shop.toml"), "shop").unwrap();
    std::fs::set_permissions(live.join("shop.toml"), std::fs::Permissions::from_mode(0o644)).unwrap();
    // The staged folder already has a link where a file will go: refused, target untouched.
    let staged = t.path().join("staged");
    std::fs::create_dir(&staged).unwrap();
    let target = t.path().join("victim");
    std::fs::write(&target, "keep").unwrap();
    symlink(&target, staged.join("shop.toml")).unwrap();
    assert!(stage(&live, &m(), b"x", &staged).is_err());
    assert_eq!(std::fs::read(&target).unwrap(), b"keep");
    // A name with a newline or a leading dot in the live folder is skipped, never copied.
    let t2 = tempfile::tempdir().unwrap();
    let live2 = t2.path().join("live");
    std::fs::create_dir(&live2).unwrap();
    for n in ["a\nb.txt", "-x.toml", "notes"] {
        let p = live2.join(n);
        std::fs::write(&p, "x").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    let st2 = t2.path().join("staged");
    std::fs::create_dir(&st2).unwrap();
    let skipped = stage(&live2, &m(), b"x", &st2).unwrap();
    assert!(skipped.iter().any(|n| n.contains("txt")) && skipped.iter().any(|n| n == "notes"), "{skipped:?}");
    let names: Vec<String> = std::fs::read_dir(&st2).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    assert_eq!(names.len(), 2, "auth.toml and -x.toml only (a plain name may start with -): {names:?}");
    // A newline in a .toml name: refused (the program would load it).
    let t4 = tempfile::tempdir().unwrap();
    let l4 = t4.path().join("live");
    std::fs::create_dir(&l4).unwrap();
    std::fs::write(l4.join("a\nb.toml"), "x").unwrap();
    std::fs::set_permissions(l4.join("a\nb.toml"), std::fs::Permissions::from_mode(0o644)).unwrap();
    let s4 = t4.path().join("staged");
    std::fs::create_dir(&s4).unwrap();
    assert!(stage(&l4, &m(), b"x", &s4).is_err());
    // The live module file itself being a link doesn't matter: it is replaced from `module`.
    let t3 = tempfile::tempdir().unwrap();
    let live3 = t3.path().join("live");
    std::fs::create_dir(&live3).unwrap();
    symlink("/etc/shadow", live3.join("auth.toml")).unwrap();
    let st3 = t3.path().join("staged");
    std::fs::create_dir(&st3).unwrap();
    stage(&live3, &m(), b"new", &st3).unwrap();
    assert_eq!(std::fs::read(st3.join("auth.toml")).unwrap(), b"new");
}

#[test]
fn copy_once_stops_at_the_size_limit_without_reading_everything() {
    let t = tempfile::tempdir().unwrap();
    let rel = t.path().join("rel");
    std::fs::create_dir_all(rel.join("mon")).unwrap();
    // A fifo where the file should be: refused at once, never blocks.
    let fifo = rel.join("mon/auth.toml");
    assert!(std::process::Command::new("mkfifo").arg(&fifo).status().unwrap().success());
    let started = std::time::Instant::now();
    assert!(copy_once(&rel, &m(), &t.path().join("d")).is_err());
    assert!(started.elapsed() < std::time::Duration::from_secs(5), "a fifo must not block");
    std::fs::remove_file(&fifo).unwrap();
    std::fs::write(&fifo, vec![b'a'; MAX_BYTES as usize]).unwrap();
    assert!(copy_once(&rel, &m(), &t.path().join("e")).is_ok(), "exactly the limit is fine");
}

#[test]
fn the_check_names_no_path_from_the_release() {
    let a = check_argv("mon1-auth-module", &m(), Path::new("/run/gshank-apply/x/staged"), true).unwrap();
    assert!(!a.iter().any(|x| x.contains("/services/") && !x.starts_with("--property=TemporaryFileSystem=/services")), "{a:?}");
    assert!(!a.iter().any(|x| x.contains("IPAddressAllow=any")));
    // A check_net entry can't smuggle a second property.
    let mut bad = m();
    bad.check_net = vec!["1.2.3.4 --property=User=root".into()];
    assert!(check_argv("mon1", &bad, Path::new("/run/x"), true).is_err());
    bad.check_net = vec!["1.2.3.4 any".into()];
    assert!(check_argv("mon1", &bad, Path::new("/run/x"), true).is_err());
}

#[test]
fn env_file_parsing_is_line_based_and_exact() {
    assert!(env_only_keys_set("MON_BINDX=1\nXMON_BIND=1\n#MON_BIND=1\n", &keys()).is_empty());
    assert_eq!(env_only_keys_set("MON_BIND=\n", &keys()), ["MON_BIND"], "set to empty still counts");
}

#[test]
fn copy_once_reads_the_file_it_checked_even_while_it_is_swapped() {
    let t = tempfile::tempdir().unwrap();
    let rel = t.path().join("rel");
    std::fs::create_dir_all(rel.join("mon")).unwrap();
    let secret = t.path().join("secret");
    std::fs::write(&secret, "SECRET").unwrap();
    let good = rel.join("mon/good");
    std::fs::write(&good, "GOOD").unwrap();
    let link = rel.join("mon/link");
    symlink(&secret, &link).unwrap();
    let dest = rel.join("mon/auth.toml");
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let s2 = stop.clone();
    let (g, l, d) = (good.clone(), link.clone(), dest.clone());
    let h = std::thread::spawn(move || {
        let mut i = 0u32;
        while !s2.load(std::sync::atomic::Ordering::Relaxed) {
            let tmp = d.with_extension(format!("t{i}"));
            if i.is_multiple_of(2) {
                let _ = std::fs::copy(&g, &tmp);
            } else {
                let _ = std::os::unix::fs::symlink(std::fs::read_link(&l).unwrap(), &tmp);
            }
            let _ = std::fs::rename(&tmp, &d);
            i += 1;
        }
    });
    for n in 0..2000 {
        if let Ok(b) = copy_once(&rel, &m(), &t.path().join(format!("out{n}"))) {
            assert_ne!(b, b"SECRET", "followed the link it was swapped for");
        }
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    h.join().unwrap();
}

#[test]
fn a_huge_sparse_file_is_refused_quickly_and_hard_links_are_refused() {
    let t = tempfile::tempdir().unwrap();
    let rel = t.path().join("rel");
    std::fs::create_dir_all(rel.join("mon")).unwrap();
    let f = std::fs::File::create(rel.join("mon/auth.toml")).unwrap();
    f.set_len(8 << 30).unwrap();
    let started = std::time::Instant::now();
    assert!(copy_once(&rel, &m(), &t.path().join("d")).is_err());
    assert!(started.elapsed() < std::time::Duration::from_secs(2), "read too much");
    std::fs::remove_file(rel.join("mon/auth.toml")).unwrap();
    std::fs::write(t.path().join("other"), "x").unwrap();
    std::fs::hard_link(t.path().join("other"), rel.join("mon/auth.toml")).unwrap();
    assert!(copy_once(&rel, &m(), &t.path().join("e")).is_err(), "two links");
}

#[test]
fn stage_never_writes_the_module_through_a_link_and_skips_non_utf8_names() {
    let t = tempfile::tempdir().unwrap();
    let live = t.path().join("live");
    std::fs::create_dir(&live).unwrap();
    use std::os::unix::ffi::OsStrExt;
    std::fs::write(live.join(std::ffi::OsStr::from_bytes(b"\xffnotes")), "x").unwrap();
    let staged = t.path().join("staged");
    std::fs::create_dir(&staged).unwrap();
    let victim = t.path().join("victim");
    std::fs::write(&victim, "keep").unwrap();
    symlink(&victim, staged.join("auth.toml")).unwrap();
    assert!(stage(&live, &m(), b"new", &staged).is_err());
    assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
    let staged2 = t.path().join("staged2");
    std::fs::create_dir(&staged2).unwrap();
    assert!(stage(&live, &m(), b"new", &staged2).is_ok(), "a non-UTF-8 non-.toml name is skipped, no panic");
}

#[test]
fn parse_report_accepts_mons_real_shape() {
    let real = br#"{"ok":true,"lines":[{"level":"ok","key":"backend metrics","text":"reachable","module":null},{"level":"warn","key":"budget","text":"40 of 160"},{"level":"ignored","key":"rule:shop:x","text":"no sample","module":"shop"}]}"#;
    assert!(parse_report(real).unwrap().0);
    assert!(judge(0, real, b"").is_ok());
}
