//! The project filter on Builds and Deploys: `?project=` cuts each list to one known project,
//! the form shows which is picked, an unknown name shows every project, and the nav's badge
//! still counts everything waiting.

#[path = "common/answer.rs"]
mod answer;
use std::io::Write;
use std::os::unix::net::UnixStream;

#[path = "common/ui_world.rs"]
mod ui_world;
use gshank_server::db;
use ui_world::*;

fn ok(w: &World, path: &str) -> String {
    let mut s = UnixStream::connect(&w.web).unwrap();
    write!(s, "GET {path} HTTP/1.1\r\nHost: g\r\nConnection: close\r\nRemote-User: alice\r\n\r\n").unwrap();
    let out = answer::answer(&mut s);
    assert_eq!(&out[9..12], "200", "{path}: {out}");
    out
}

/// The default world (project `hello`, two builds, deploys waiting) plus a second project,
/// `notes-with-a-long-name`, with one build and one finished deploy.
fn two_projects() -> World {
    let w = world(Cfg::default());
    let c = db::open(&w._d.path().join("g.db")).unwrap();
    db::add_project(&c, "notes-with-a-long-name", "git@x:notes.git", now_ms(), "alice").unwrap();
    db::add_env(&c, &env("notes-with-a-long-name", "notes-prod", false)).unwrap();
    let b = db::new_build(&c, "notes-with-a-long-name", &"ab".repeat(20), "notes-v9.9.9", "alice", now_ms()).unwrap();
    db::finish_build(&c, b, true, Some(&format!("blake3:{}", "cd".repeat(32))), None, "ok", now_ms()).unwrap();
    let build = db::builds(&c, Some(b), 1).unwrap().remove(0);
    db::new_deployment(&c, "notes-prod", &build, false, "finished", "alice", now_ms()).unwrap();
    drop(c);
    w
}

/// Where a page's `<main>` starts and ends.
fn main_at(p: &str) -> (usize, usize) {
    let i = p.find("<main class=\"house-page\" id=\"content\"").expect("a main");
    (i, i + p[i..].find("</main>").expect("its end"))
}

/// The `<main>` of a page, so the navs don't count.
fn main_of(p: &str) -> &str {
    let (i, j) = main_at(p);
    &p[i..j]
}

/// Everything but the `<main>`: the top nav and the phone's bottom nav, with their badges.
fn navs_of(p: &str) -> String {
    let (i, j) = main_at(p);
    format!("{}{}", &p[..i], &p[j..])
}

#[test]
fn builds_are_cut_to_the_picked_project() {
    let w = two_projects();
    let all = ok(&w, "/builds");
    let m = main_of(&all);
    assert!(m.contains("notes-v9.9.9") && m.contains("trial5-20261030"), "every project by default");
    assert!(m.contains("<form class=\"gs-filter\" method=\"get\" action=\"/builds\">"), "{m}");
    assert!(m.contains("<option value=\"\" selected>All projects</option>"));
    assert!(m.contains("<option value=\"hello\">hello</option>") && m.contains("<option value=\"notes-with-a-long-name\">notes-with-a-long-name</option>"));

    let one = ok(&w, "/builds?project=notes-with-a-long-name");
    let m = main_of(&one);
    assert!(m.contains("notes-v9.9.9"), "{m}");
    assert!(!m.contains("trial5-20261030") && !m.contains("trial4-20261029"), "hello's builds are cut");
    assert!(m.contains("<option value=\"notes-with-a-long-name\" selected>"), "the pick is shown");
    assert!(m.contains("notes-with-a-long-name's builds, newest first") && m.contains("href=\"/builds\">all projects</a>"));

    let hello = ok(&w, "/builds?project=hello");
    let m = main_of(&hello);
    assert!(m.contains("trial5-20261030") && !m.contains("notes-v9.9.9"));
}

#[test]
fn deploys_are_cut_and_the_badge_still_counts_everything() {
    let w = two_projects();
    let all = ok(&w, "/deploys");
    let one = ok(&w, "/deploys?project=notes-with-a-long-name");
    let m = main_of(&one);
    assert!(m.contains("<form class=\"gs-filter\" method=\"get\" action=\"/deploys\">"));
    assert!(m.contains("notes-v9.9.9"), "{m}");
    assert!(!m.contains("trial5-20261030") && !m.contains("Waiting for you ·"), "hello's waiting deploys are cut: {m}");
    // The nav (outside <main>) is the same as on the whole page: hello's waiting deploys count.
    let strip = |p: &str| navs_of(p).split("\r\n\r\n").nth(1).unwrap_or_default().to_string();
    assert_eq!(strip(&one), strip(&all));
    assert!(navs_of(&all).contains("waiting for you</span>"), "the nav has a count to compare");
    assert!(main_of(&all).contains("Waiting for you ·"), "the whole page lists them");
}

#[test]
fn an_unknown_or_empty_project_shows_every_project() {
    let w = two_projects();
    for q in ["?project=", "?project=nobody", "?project=%3Cscript%3E", "?other=1"] {
        for page in ["/builds", "/deploys"] {
            let p = ok(&w, &format!("{page}{q}"));
            let m = main_of(&p);
            assert!(m.contains("<option value=\"\" selected>All projects</option>"), "{page}{q}");
            assert!(m.contains("notes-v9.9.9"), "{page}{q}");
            assert!(!m.contains("<script>") && !m.contains("nobody"), "{page}{q}: the name isn't echoed");
        }
    }
}

#[test]
fn a_project_with_nothing_yet_says_so() {
    let w = world(Cfg::default());
    let c = db::open(&w._d.path().join("g.db")).unwrap();
    db::add_project(&c, "empty", "git@x:empty.git", now_ms(), "alice").unwrap();
    drop(c);
    assert!(main_of(&ok(&w, "/builds?project=empty")).contains("No builds of empty yet."));
    assert!(main_of(&ok(&w, "/deploys?project=empty")).contains("No deploys of empty yet."));
}
