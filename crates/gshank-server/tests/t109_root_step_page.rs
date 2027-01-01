//! The root step's approval page (design/directions/root-step.html), read as HTML in the
//! shared test world: what it shows (all from the statement the approver signs), the phone order
//! The approver chose (what runs as root first, then the window and what happens after, then
//! Approve), where it is listed, and that hostile values in the server's record are escaped.
//! The browser flows (approve signs the RootStep challenge, reject) are in tests/ui/ui.test.js.

#[path = "common/answer.rs"]
mod answer;
use std::io::Write;
use std::os::unix::net::UnixStream;

#[path = "common/ui_world.rs"]
mod ui_world;
use ui_world::*;

fn get(w: &World, path: &str) -> (u16, String) {
    let mut s = UnixStream::connect(&w.web).unwrap();
    write!(s, "GET {path} HTTP/1.1\r\nHost: g\r\nConnection: close\r\nRemote-User: alice\r\n\r\n").unwrap();
    let out = answer::answer(&mut s);
    (out[9..12].parse().unwrap(), out)
}

fn ok(w: &World, path: &str) -> String {
    let (code, out) = get(w, path);
    assert_eq!(code, 200, "{path}: {out}");
    out
}

fn attr(html: &str, name: &str) -> String {
    let k = format!("data-{name}=\"");
    let i = html.find(&k).unwrap_or_else(|| panic!("no data-{name} in page")) + k.len();
    html[i..].split('"').next().unwrap().to_string()
}

fn look() -> World {
    world(Cfg { key: true, root_step: Some(RootStepCfg::Look), ..Default::default() })
}

fn db(w: &World) -> rusqlite::Connection {
    rusqlite::Connection::open(w._d.path().join("g.db")).unwrap()
}

fn statement(w: &World, id: i64) -> String {
    db(w).query_row("SELECT statement FROM root_steps WHERE id = ?1", [id], |r| r.get(0)).unwrap()
}

#[test]
fn the_page_shows_the_step_from_its_statement_with_the_passkey_challenge() {
    let w = look();
    let id = w.root.unwrap();
    let p = ok(&w, &format!("/r/{id}"));
    let st = statement(&w, id);
    assert!(p.contains(&format!("<h1>Run <span class=\"mono\">{ROOT_SCRIPT}</span> as root on Build1</h1>")), "{p}");
    assert!(p.contains("Waiting for you"));
    assert!(p.contains("An agent (api) asked for this at") && p.contains(&format!("Root step #{id} for shop.")), "{p}");
    for fact in [
        "<span class=\"muted\">Project</span><span>shop</span>".to_string(),
        "<span class=\"muted\">Host</span><span>Build1</span>".to_string(),
        format!("<span class=\"mono\">{}</span>", ROOT_ARGS.join(" ")),
        "<a href=\"https://github.com/example/shop/commit/a91e3c24e3257fb6677e111ac1c179b028581415\"><span class=\"mono nobr\">a91e3c24e325</span></a>".to_string(),
        "<a href=\"https://github.com/example/shop/compare/5d02be71c90a44e1b7f3a6c2d8e9f0a1b2c3d4e5...a91e3c24e3257fb6677e111ac1c179b028581415\">What changed since".to_string(),
        // A run-line, so it gets the Copy button.
        format!("<code class=\"run-line short-code\">{}</code>", gshank_receive::rootstep::short_code(&st)),
        "<span class=\"mono\">sudo gshank-apply-root run</span>. Build1 checks your passkey".to_string(),
        "runs the script once when you type the short code from this page there".to_string(),
    ] {
        assert!(p.contains(&fact), "missing {fact}");
    }
    // The approval signs the statement shown; the reject touch signs a text no machine takes.
    assert_eq!(attr(&p, "challenge"), gshank_receive::passkey::challenge_for(&st));
    assert_ne!(attr(&p, "reject-challenge"), attr(&p, "challenge"));
    assert_eq!(attr(&p, "approve-url"), format!("/r/{id}/approve"));
    assert_eq!(attr(&p, "reject-url"), format!("/r/{id}/reject"));
    assert_eq!(attr(&p, "state-url"), format!("/r/{id}/state"));
    assert_eq!(attr(&p, "ok-outcome"), "root_step_waiting");
    assert!(p.contains("Approve with passkey") && p.contains("id=\"rejectBtn\""));
    // The exact statement, folded, escaped as text.
    let shown = p.split("<details class=\"stmt\">").nth(1).expect("the statement fold");
    assert!(shown.contains(&st), "the statement as signed");
    assert!(p.contains("<noscript>"), "says approving needs JavaScript");
}

#[test]
fn the_decision_comes_first_then_what_runs_as_root_then_the_window() {
    let w = look();
    let p = ok(&w, &format!("/r/{}", w.root.unwrap()));
    let at = |m: &str| p.find(m).unwrap_or_else(|| panic!("no {m}"));
    // Whose it is and what it says it does, then Approve, above the script, on every screen.
    assert!(at("<p class=\"ap-for\">") < at("<h1>") && at("<h1>") < at("class=\"says"));
    assert!(p.contains("<span class=\"says-who\">Shop says:</span> <bdi>Gives the shop"), "the asker's sentence");
    assert!(at("class=\"ap-head\"") < at("<section class=\"decide\"") && at("<section class=\"decide\"") < at("id=\"approveBtn\""));
    assert!(at("id=\"approveBtn\"") < at("<div class=\"ap-main\">") && at("<div class=\"ap-main\">") < at("id=\"step-h\""));
    assert!(at("id=\"step-h\"") < at("<aside class=\"ap-side\"") && at("<aside class=\"ap-side\"") < at("<h2>Approval window</h2>"));
    // Phone: the order classes for the rest (app.css lays the columns out by them below 960 px).
    assert!(p.contains("<section class=\"panel o1\" aria-labelledby=\"step-h\">"), "the step first on a phone");
    assert!(p.contains("<section class=\"panel side-panel o2\">"), "then the window and what happens after");
    assert!(p.contains("<div class=\"actions panel unpinned\""), "Approve not pinned over the script");
}

#[test]
fn it_is_listed_where_waiting_deploys_are_and_counts_in_the_badge() {
    let w = look();
    let id = w.root.unwrap();
    let href = format!("href=\"/r/{id}\"");
    let o = ok(&w, "/");
    assert!(o.contains(&href), "the overview's Needs you");
    assert!(o.contains("One deploy and one root step are waiting for you."), "the overview's line");
    let d = ok(&w, "/deploys");
    let waiting = d.split("id=\"wait-h\"").nth(1).unwrap().split("</section>").next().unwrap();
    assert!(waiting.contains(&href) && waiting.contains("<span class=\"count\">2</span>"), "{waiting}");
    // The earlier step, sent to the host, is in the root steps history.
    assert!(d.contains("id=\"roots-h\"") && d.contains("Sent to Build1; its window has closed"), "history");
    for path in ["/builds", "/passkeys", "/locks", &format!("/r/{id}")] {
        assert!(ok(&w, path).contains("<span class=\"sr\">, 2 waiting for you</span>"), "{path}'s badge");
    }
    assert_eq!(get(&w, "/r/999").0, 404);
    // No [mesh] here: no Mesh in the menu, and /mesh says so inside the page, badge and all.
    assert!(!o.contains("href=\"/mesh\""), "no dead-end Mesh link");
    let (code, m) = get(&w, "/mesh");
    assert_eq!(code, 404);
    assert!(m.contains("has no mesh peer table") && m.contains("<span class=\"sr\">, 2 waiting for you</span>"), "{m}");
}

#[test]
fn hostile_values_in_the_record_are_escaped_and_an_unreadable_statement_cannot_be_approved() {
    let w = look();
    let id = w.root.unwrap();
    let c = db(&w);
    let bad_script = "<script>alert(1)</script>";
    let bad_args = "\"><img src=x onerror=alert(2)>";
    // The record says one thing; the page shows the statement the approver signs.
    c.execute("UPDATE root_steps SET script = ?2, args = ?3, requested_by = '<b>me</b>' WHERE id = ?1", rusqlite::params![id, bad_script, bad_args]).unwrap();
    let p = ok(&w, &format!("/r/{id}"));
    assert!(p.contains(ROOT_SCRIPT) && !p.contains("<script>alert") && !p.contains("<img src=x"), "{p}");
    assert!(p.contains("An agent (&lt;b&gt;me&lt;/b&gt;)"), "the asker, escaped");
    let d = ok(&w, "/deploys");
    assert!(d.contains("&lt;script&gt;alert(1)&lt;/script&gt;") && !d.contains("<script>alert"), "the list shows the record, escaped");

    // A statement that can't be read: the record is shown, escaped, and there is no Approve.
    c.execute("UPDATE root_steps SET statement = ?2 WHERE id = ?1", rusqlite::params![id, format!("greenshank-rootstep/1\nscript={bad_script}\n")]).unwrap();
    let p = ok(&w, &format!("/r/{id}"));
    assert!(!p.contains("<script>alert") && !p.contains("<img src=x"), "{p}");
    assert!(p.contains("&lt;script&gt;alert(1)&lt;/script&gt;") && p.contains("&quot;&gt;&lt;img src=x onerror=alert(2)&gt;"), "{p}");
    assert!(p.contains("can't be read, so it can't be approved"));
    assert!(!p.contains("id=\"approveBtn\"") && !p.contains("data-challenge=") && p.contains("id=\"rejectBtn\""), "reject only");

    // A host's message about a finished step is text too.
    c.execute("UPDATE root_steps SET state = 'finished', outcome = 'refused', message = '<iframe src=//x>' WHERE id = ?1", [id]).unwrap();
    for path in [format!("/r/{id}"), "/deploys".into()] {
        let p = ok(&w, &path);
        assert!(p.contains("&lt;iframe src=//x&gt;") && !p.contains("<iframe"), "{path}");
    }
}

#[test]
fn a_step_sent_to_its_host_says_how_to_run_it_there() {
    let w = look();
    let id = w.root.unwrap();
    db(&w).execute("UPDATE root_steps SET state = 'finished', outcome = 'root_step_waiting', message = 'waiting on build1', decided_by = 'web:alice' WHERE id = ?1", [id]).unwrap();
    let p = ok(&w, &format!("/r/{id}"));
    assert!(p.contains("Waiting for you on Build1") && p.contains("<code class=\"run-line\">sudo gshank-apply-root run</code>"), "{p}");
    assert!(!p.contains("id=\"approveBtn\""), "nothing to approve");
    // It waits for the approver: in Needs you, with the line to run, and in the badge.
    let o = ok(&w, "/");
    let needs = o.split("id=\"needs-h\"").nth(1).unwrap().split("</section>").next().unwrap();
    assert!(
        needs.contains("<code class=\"run-line\">sudo gshank-apply-root run</code>")
            && needs.contains("type the short code below there")
            && needs.contains("<span class=\"count\">2</span>"),
        "{needs}"
    );
    assert!(o.contains("<span class=\"sr\">, 2 waiting for you</span>"), "the badge");
    // "I've run it" takes it off; it moves to the history as run.
    let post = |path: &str| {
        let mut s = UnixStream::connect(&w.web).unwrap();
        write!(s, "POST {path} HTTP/1.1\r\nHost: g\r\nConnection: close\r\nRemote-User: alice\r\nOrigin: {ORIGIN}\r\nSec-Fetch-Site: same-origin\r\nContent-Length: 0\r\n\r\n")
            .unwrap();
        answer::answer(&mut s)
    };
    let out = post(&format!("/r/{id}/done"));
    assert!(out.starts_with("HTTP/1.1 303") && out.contains(&format!("location: /r/{id}")), "{out}");
    // A second tap changes nothing and lands on the step's page, which says it ran (not an error page).
    let again = post(&format!("/r/{id}/done"));
    assert!(again.starts_with("HTTP/1.1 303") && again.contains(&format!("location: /r/{id}")), "{again}");
    let o = ok(&w, "/");
    assert!(!o.contains("<code class=\"run-line\">") && o.contains("<span class=\"sr\">, 1 waiting for you</span>"), "off Needs you");
    assert!(ok(&w, &format!("/r/{id}")).contains("Run on Build1"));
}

// After its window the host refuses it, so it no longer waits for the approver.
#[test]
fn a_sent_step_whose_window_closed_waits_no_more() {
    let w = look();
    let id = w.root.unwrap();
    // The earlier step in the look world was sent two days ago.
    let d = ok(&w, "/deploys");
    let hist = d.split("id=\"roots-h\"").nth(1).unwrap();
    assert!(hist.contains("Sent to Build1; its window has closed"), "{hist}");
    assert!(d.contains("<span class=\"sr\">, 2 waiting for you</span>"), "the deploy and step {id} only");
    // And "I've run it" can't mark it run: it no longer waits on its host.
    let old: i64 = db(&w).query_row("SELECT id FROM root_steps WHERE id <> ?1", [id], |r| r.get(0)).unwrap();
    let mut s = UnixStream::connect(&w.web).unwrap();
    write!(s, "POST /r/{old}/done HTTP/1.1\r\nHost: g\r\nConnection: close\r\nRemote-User: alice\r\nOrigin: {ORIGIN}\r\nSec-Fetch-Site: same-origin\r\nContent-Length: 0\r\n\r\n")
        .unwrap();
    let out = answer::answer(&mut s);
    // It lands on the step's own page, which says its window closed; nothing is recorded.
    assert!(out.starts_with("HTTP/1.1 303") && out.contains(&format!("location: /r/{old}")), "{out}");
    let done: Option<i64> = db(&w).query_row("SELECT done_ms FROM root_steps WHERE id = ?1", [old], |r| r.get(0)).unwrap();
    assert_eq!(done, None, "not marked run");
    assert!(!ok(&w, &format!("/r/{old}")).contains("Run on Build1"));
}

fn flow() -> World {
    world(Cfg { key: true, root_step: Some(RootStepCfg::Flow), ..Default::default() })
}

fn script_panel(p: &str) -> &str {
    p.split("id=\"script-h\"").nth(1).unwrap_or_else(|| panic!("no script panel: {p}")).split("</section>").next().unwrap()
}

// If this failed, the approver would approve a script that runs as root without seeing it.
#[test]
fn the_page_shows_the_script_itself_with_hidden_characters_made_visible() {
    let w = flow();
    let id = w.root.unwrap();
    let p = ok(&w, &format!("/r/{id}"));
    let s = script_panel(&p);
    assert!(s.contains("and deploy/ and scripts/, whole: its first run here"), "{s}");
    assert!(s.contains("set -euo pipefail"), "the script's lines: {s}");
    assert!(s.contains("echo &quot;two — \\$HOME&quot;\\u{d}"), "a carriage return shows, the rest reads as written: {s}");
    // A NUL makes git call the file binary; it is shown as text anyway, NUL and all, and what follows it.
    assert!(s.contains("# \\u{0}") && s.contains("echo HIDDEN"), "a NUL and the line after it show: {s}");
    assert!(!s.contains("Binary files"), "{s}");
    // Zero-width, bidi, tag and odd spaces show as escapes.
    assert!(s.contains("a\\u{200b}b\\u{2066}c\\u{e0041}d\\u{a0}e\\u{2028}f"), "{s}");
    // On a phone it comes straight after what runs, before the window; Approve is above it all.
    assert!(p.contains("<section class=\"panel diff-panel o1\" aria-labelledby=\"script-h\">"));
    assert!(p.find("id=\"approveBtn\"").unwrap() < p.find("id=\"script-h\"").unwrap());
}

#[test]
fn a_second_run_shows_what_changed_in_the_script_since_the_last_one_sent() {
    let w = flow();
    let first = w.root.unwrap();
    let c = db(&w);
    let repo = w._d.path().join("repo");
    let c1 = String::from_utf8(std::process::Command::new("git").args(["-C", repo.to_str().unwrap(), "rev-parse", "HEAD~1"]).output().unwrap().stdout).unwrap();
    let (c1, c2): (String, String) = (c1.trim().into(), c.query_row("SELECT commit_id FROM root_steps WHERE id = ?1", [first], |r| r.get(0)).unwrap());
    // The first step ran c1 and was sent; a new step asks for c2.
    c.execute("UPDATE root_steps SET commit_id = ?2, state = 'finished', outcome = 'root_step_waiting' WHERE id = ?1", rusqlite::params![first, c1]).unwrap();
    let project: String = c.query_row("SELECT project FROM root_steps WHERE id = ?1", [first], |r| r.get(0)).unwrap();
    let made = now_ms();
    let (id, _) =
        gshank_server::db::new_root_step(&c, &project, "build1", &c2, ROOT_SCRIPT, "--check", "api", made, |id| root_statement(id, &project, &c2, ROOT_SCRIPT, &["--check"], made))
            .unwrap()
            .unwrap();
    let p = ok(&w, &format!("/r/{id}"));
    let s = script_panel(&p);
    assert!(s.contains(&format!("what changed since <span class=\"mono nobr\">{}</span>", &c1[..12])), "{s}");
    assert!(s.contains("<span class=\"ln del\" data-s=\"−\">echo &quot;one"), "{s}");
    assert!(s.contains("<span class=\"ln add\" data-s=\"+\">echo &quot;two"), "{s}");
}

// If this failed, the approver could approve a root script the page couldn't show them without
// saying they had read it some other way.
#[test]
fn approve_waits_for_the_tick_when_the_script_could_not_be_shown() {
    let w = look();
    let id = w.root.unwrap();
    let p = ok(&w, &format!("/r/{id}"));
    assert!(script_panel(&p).contains("couldn't be shown here"), "the look world's project is private: {p}");
    assert!(p.contains("<input type=\"checkbox\" id=\"ack\">") && p.contains("id=\"approveBtn\" disabled>"), "{p}");
}

#[test]
fn a_script_shown_in_full_needs_no_tick() {
    let w = flow();
    let p = ok(&w, &format!("/r/{}", w.root.unwrap()));
    assert!(!p.contains("id=\"ack\"") && p.contains("id=\"approveBtn\">"), "{p}");
}

#[test]
fn a_deploy_held_for_apply_root_says_so_with_the_full_line() {
    // It is `running` to the server, but it waits for the approver, not for the machine.
    let w = look();
    let msg = "waiting for you on web1 (seq 7): run sudo /services/greenshank-receive/bin/gshank-apply-root prod";
    db(&w).execute("UPDATE deployments SET state = 'running', message = ?2 WHERE id = ?1", rusqlite::params![w.wait, msg]).unwrap();
    for path in [format!("/d/{}", w.wait), "/deploys".into()] {
        let p = ok(&w, &path);
        assert!(p.contains("Waiting for your root step") && !p.contains(">Applying<") && p.contains(msg), "{path}: {p}");
    }
}

#[test]
fn a_deploy_held_for_apply_root_shows_the_seq_to_type() {
    // Apply-root asks for the machine's seq; the approver once typed the deployment's number.
    let w = look();
    let msg = "waiting for you on web1 (seq 7): run sudo /services/greenshank-receive/bin/gshank-apply-root prod";
    db(&w).execute("UPDATE deployments SET state = 'running', watch_seq = 7, message = ?2 WHERE id = ?1", rusqlite::params![w.wait, msg]).unwrap();
    let p = ok(&w, &format!("/d/{}", w.wait));
    let want = format!("type <strong class=\"mono\">7</strong> (not {}, the deployment's number)", w.wait);
    assert!(p.contains(&want) && p.contains("<code class=\"run-line\">sudo /services/greenshank-receive/bin/gshank-apply-root prod-hello</code>"), "{p}");
    // Once it is no longer waiting for him, the box goes.
    db(&w).execute("UPDATE deployments SET message = 'applying seq 7: switch' WHERE id = ?1", [w.wait]).unwrap();
    assert!(!ok(&w, &format!("/d/{}", w.wait)).contains("when it asks for the seq"));
}
