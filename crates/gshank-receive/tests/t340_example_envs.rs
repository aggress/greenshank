//! The example target settings in examples/deploy/target/envs.toml parse as the receiver reads
//! them, once its placeholder passkey is replaced by a real one, and say what they claim.

use base64::Engine;
use gshank_receive::settings::Settings;

#[test]
fn the_example_envs_toml_parses_with_a_real_key() {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples/deploy/target/envs.toml")).unwrap();
    assert!(Settings::parse(&text).is_err(), "the placeholder key must not pass as a key");
    let k = p256::ecdsa::SigningKey::from_slice(&[7; 32]).unwrap();
    let pt = k.verifying_key().to_sec1_point(false);
    let key = format!("es256:{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(pt.as_bytes()));
    let s = Settings::parse(&text.replace("es256:PASTE-THE-KEY-FROM-THE-PASSKEYS-PAGE", &key)).unwrap_or_else(|e| panic!("{e:?}"));
    assert_eq!(s.host, "web1");
    let e = &s.env["shop"];
    assert!(e.gated && e.passkeys == [key] && e.origin.as_deref() == Some("https://greenshank.example.com"));
    assert_eq!((e.app.as_str(), e.app_user.as_str()), ("shop", "shop"));
}
