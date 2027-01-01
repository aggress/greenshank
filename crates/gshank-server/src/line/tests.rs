use super::*;

fn req() -> LineRequest {
    LineRequest { build: 7, project: "shop".into(), commit: "a".repeat(40), release: "v1".into(), test_minutes: 30, test_jobs: 4, test_tz: "UTC".into(), bases: vec![] }
}

#[test]
fn a_signature_verifies_only_over_its_own_line() {
    let (pkcs8, public) = new_key().unwrap();
    let kp = ring::signature::Ed25519KeyPair::from_pkcs8(&pkcs8).unwrap();
    let sig = format!("ed25519:{}\n", URL_SAFE_NO_PAD.encode(kp.sign(b"line\n").as_ref()));
    verify(&public, "line\n", &sig).unwrap();
    assert!(verify(&public, "line2\n", &sig).is_err());
    assert!(verify(&public, "line\n", sig.trim_end()).is_err());
    let (_, other) = new_key().unwrap();
    assert!(verify(&other, "line\n", &sig).is_err());
    assert_eq!(key_id(&public).len(), 16);
    assert_ne!(key_id(&public), key_id(&other));
}

#[test]
fn only_a_request_the_build_host_would_take_is_taken() {
    check_request(&req(), "7-0123456789ab").unwrap();
    // The tag must be this build's.
    for tag in ["8-0123456789ab", "7-0123456789AB", "7-0123456789a", "7-0123456789abc", "7_0123456789ab"] {
        assert!(check_request(&req(), tag).is_err(), "{tag}");
    }
    let bad = [
        LineRequest { build: 0, ..req() },
        LineRequest { commit: "A".repeat(40), ..req() },
        LineRequest { commit: "a".repeat(39), ..req() },
        LineRequest { release: "../v1".into(), ..req() },
        LineRequest { project: "../shop".into(), ..req() },
        LineRequest { test_minutes: 0, ..req() },
        LineRequest { test_jobs: 999, ..req() },
        LineRequest { test_tz: "UTC;x".into(), ..req() },
        LineRequest { bases: vec![Base { env: "Live".into(), last: None, last_build: None }], ..req() },
        LineRequest { bases: vec![Base { env: "live".into(), last: Some("a".repeat(39)), last_build: None }], ..req() },
    ];
    for r in bad {
        let tag = format!("{}-0123456789ab", r.build);
        assert!(check_request(&r, &tag).is_err(), "{r:?}");
    }
    // Unknown fields are refused.
    assert!(serde_json::from_str::<LineRequest>(r#"{"build":7,"project":"shop","commit":"","release":"v1","test_minutes":30,"test_jobs":4,"test_tz":"UTC","envs":[]}"#).is_err());
}
