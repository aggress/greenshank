//! `gshank-server demo`: it listens on loopback only, seeds what it says, serves every
//! page, refuses every change, and writes only inside its own folder, which goes on stop.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};

use gshank_server::demo;

/// One request over plain HTTP/1.1: (status, body).
async fn call(addr: SocketAddr, method: &'static str, path: String, host: Option<String>, extra: &'static str) -> (u16, String) {
    tokio::task::spawn_blocking(move || {
        let mut s = TcpStream::connect(addr).unwrap();
        let host = host.unwrap_or_else(|| addr.to_string());
        write!(s, "{method} {path} HTTP/1.1\r\nHost: {host}\r\n{extra}Content-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).unwrap();
        let out = String::from_utf8_lossy(&out).to_string();
        let code = out.split(' ').nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
        let body = out.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default();
        (code, body)
    })
    .await
    .unwrap()
}

async fn get(addr: SocketAddr, path: &str) -> (u16, String) {
    call(addr, "GET", path.to_string(), None, "").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_demo_is_loopback_only_read_only_and_keeps_to_its_folder() {
    let parent = tempfile::tempdir().unwrap();
    let d = demo::start(Some(parent.path()), 0).await.unwrap();
    let a = d.addr;
    assert_eq!(a.ip(), Ipv4Addr::LOCALHOST, "the demo listens on 127.0.0.1 alone");
    assert!(d.dir().starts_with(parent.path()));

    // Every page answers, each with the Demo bar and no real host name at its foot.
    let pages = d.seeded.pages();
    assert!(pages.len() >= 15);
    for p in &pages {
        let (code, body) = get(a, p).await;
        assert_eq!(code, 200, "{p}: {body}");
        assert!(body.contains("class=\"demo-bar\""), "{p} has no Demo bar");
        assert!(body.contains("· demo</span>"), "{p}'s foot must not name this machine");
    }
    // localhost works as well as 127.0.0.1.
    assert_eq!(call(a, "GET", "/".into(), Some(format!("localhost:{}", a.port())), "").await.0, 200);

    // What it seeds: deploys in each state, builds in each state.
    let (_, deploys) = get(a, "/deploys").await;
    for want in ["Waiting for you", "Healthy", "Rolled back", "Refused", "Hub1", "Edge1", "web <span class=\"mono nobr\">v2.4.1", "docs <span class=\"mono nobr\">v0.13.0"] {
        assert!(deploys.contains(want), "Deploys lacks {want:?}");
    }
    let (_, builds) = get(a, "/builds").await;
    for want in ["v2.4.1", "v0.13.1", "v1.10.0"] {
        assert!(builds.contains(want), "Builds lacks {want:?}");
    }
    let (_, running) = get(a, &format!("/b/{}", d.seeded.build_running)).await;
    assert!(running.contains("cargo nextest run"), "the running build shows its log so far");
    let (_, failed) = get(a, &format!("/b/{}", d.seeded.build_failed)).await;
    assert!(failed.contains("FAIL"), "the failed build shows the failing test");
    let (_, filtered) = get(a, "/deploys?project=api").await;
    assert!(filtered.contains(">api <") && !filtered.contains(">docs <"), "the project filter cuts the list");

    // The waiting page: the statement is ready, and Approve is off and says why.
    let wait = format!("/d/{}", d.seeded.waiting);
    let (_, page) = get(a, &wait).await;
    assert!(page.contains("Demo: approving is off"), "{page}");
    assert!(page.contains("greenshank-deploy/1"), "the exact statement is shown");
    assert!(!page.contains("id=\"approveBtn\"") && !page.contains("data-challenge="), "no live Approve in the demo");
    let (_, api) = get(a, &format!("/d/{}", d.seeded.waiting_api)).await;
    assert!(api.contains("MemoryMax=1G") && api.contains("Migrates:"), "the api deploy shows its root file and its migration");

    // Changes are refused before any page sees them, whoever claims to be signed in.
    for path in [format!("{wait}/approve"), format!("{wait}/reject"), format!("{wait}/cancel"), "/passkeys/code".into(), "/locks/prepare".into()] {
        let (code, body) = call(a, "POST", path.clone(), None, "Origin: http://127.0.0.1\r\nSec-Fetch-Site: same-origin\r\n").await;
        assert_eq!(code, 403, "{path}: {body}");
        assert!(body.contains("This is a demo"));
    }
    assert!(get(a, &wait).await.1.contains("Waiting for you"), "still waiting after the refused approve");
    // Another name for the address (a site that renamed itself to 127.0.0.1) gets nothing.
    let (code, body) = call(a, "GET", "/".into(), Some("demo.example.com".into()), "").await;
    assert_eq!(code, 421);
    assert!(!body.contains("demo-bar"));
    // A sent sign-in header changes nothing: the demo's own user is signed in.
    let (code, body) = call(a, "GET", "/".into(), None, "Remote-User: mallory\r\n").await;
    assert_eq!(code, 200);
    assert!(body.contains("Alice") && !body.contains("Mallory"));

    // Everything it wrote is inside its own folder, and the folder goes on stop.
    let entries: Vec<_> = std::fs::read_dir(parent.path()).unwrap().map(|e| e.unwrap().path()).collect();
    assert_eq!(entries, vec![d.dir().to_path_buf()], "only the demo's own folder in its parent");
    let names: Vec<String> = std::fs::read_dir(d.dir()).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    assert!(names.iter().all(|n| n == "artifacts" || n.starts_with("demo.db")), "{names:?}");
    d.stop().await.unwrap();
    assert_eq!(std::fs::read_dir(parent.path()).unwrap().count(), 0, "the demo's folder is removed on stop");
}

#[tokio::test]
async fn the_demo_refuses_any_address_but_its_own() {
    for args in [&["--bind", "0.0.0.0"][..], &["--host", "::"], &["--port", "8090", "--listen", "0.0.0.0:8090"]] {
        let a: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let e = demo::parse_args(&a).unwrap_err().to_string();
        assert!(e.contains("127.0.0.1 only"), "{args:?}: {e}");
    }
}
