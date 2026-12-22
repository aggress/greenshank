//! The public example deploy (examples/deploy/) is one the server accepts: its server.toml parses,
//! with the operator as the one owner and the web UI's approver.

use std::path::Path;

use gshank_server::config::Config;

#[test]
fn the_example_server_settings_parse() {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/deploy/server/server.toml");
    let c = Config::parse(&std::fs::read_to_string(p).unwrap()).unwrap();
    assert_eq!(c.web.as_ref().map(|w| w.approver.as_str()), Some("alice"));
    assert!(c.web.as_ref().unwrap().every_session_projects.is_empty());
}
