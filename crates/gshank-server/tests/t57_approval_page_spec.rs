//! Spec tests for task t57 (Claude): one test per promise of
//! docs/deploy-model.md §6 "What you see on the approval page". Each test
//! runs a server in the shared test world (`common/ui_world.rs`): a temp socket, a real git
//! mirror, finished build and deployment rows, and a scripted machine whose only allowed
//! reply is its status report. Where the page does not keep a
//! promise the test fails on purpose; the message says what is missing.
//! (Passkey registration itself is t39's attack-surface job.)

#[path = "common/answer.rs"]
mod answer;
use std::io::Write;
use std::os::unix::net::UnixStream;

#[path = "common/ui_world.rs"]
mod ui_world;
use ui_world::*;

/// The approval page itself, fetched the way t39 fetches it: over the web
/// socket, signed in as the approver.
fn page(w: &World, id: i64) -> String {
    let mut s = UnixStream::connect(&w.web).unwrap();
    write!(s, "GET /d/{id} HTTP/1.1\r\nHost: g\r\nConnection: close\r\nRemote-User: alice\r\n\r\n").unwrap();
    let out = answer::answer(&mut s);
    assert!(out.starts_with("HTTP/1.1 200"), "page {id}: {out}");
    out
}

/// The waiting pages of two worlds: a flagged one and a routine one.
fn pair(a: Cfg, b: Cfg) -> (String, String) {
    let p = {
        let w = world(a);
        page(&w, w.wait)
    };
    let p2 = {
        let w = world(b);
        page(&w, w.wait)
    };
    (p, p2)
}

/// The value of `data-<name>="..."` in a page.
fn attr(html: &str, name: &str) -> String {
    let k = format!("data-{name}=\"");
    let i = html.find(&k).unwrap_or_else(|| panic!("no data-{name} in page")) + k.len();
    html[i..].split('"').next().unwrap().to_string()
}

/// Is `marker` inside a <details> element — folded as the browser first paints it?
fn folded(html: &str, marker: &str) -> bool {
    let i = html.find(marker).unwrap_or_else(|| panic!("marker {marker:?} not on the page"));
    // Offsets are into the whole page, so every <details> is compared against `i`.
    let mut from = 0;
    while let Some(o) = html[from..].find("<details").map(|o| from + o) {
        if let Some(c) = html[o..].find("</details>")
            && o < i
            && i < o + c + "</details>".len()
        {
            return true;
        }
        from = o + 1;
    }
    false
}

/// The page with everything hidden stripped: <details> bodies and data-hash values.
fn visible(html: &str) -> String {
    let mut out = String::new();
    let mut rest = html;
    while let Some(o) = rest.find("<details") {
        out.push_str(&rest[..o]);
        rest = match rest[o..].find("</details>") {
            Some(c) => &rest[o + c + "</details>".len()..],
            None => {
                rest = "";
                break;
            }
        };
    }
    out.push_str(rest);
    let mut s = String::new();
    for (i, part) in out.split("data-hash=\"").enumerate() {
        if i % 2 == 0 {
            s.push_str(part);
        } else {
            let q = part.find('"').unwrap_or(part.len());
            s.push('"');
            s.push_str(&part[q..]);
        }
    }
    s
}

/// Every top-level <h1>…</h1> or <p>…</p> in the region, in order.
fn top_tags(region: &str, tag: &str) -> Vec<String> {
    let (open, close) = (format!("<{tag}>"), format!("</{tag}>"));
    let mut out = vec![];
    let mut i = 0;
    while let Some(o) = region[i..].find(&open) {
        let s = i + o;
        match region[s + open.len()..].find(&close) {
            Some(c) => {
                out.push(region[s..s + open.len() + c + close.len()].to_string());
                i = s + c;
            }
            None => break,
        }
    }
    out
}

// ============================================================================
// The promises, one test each.
// ============================================================================

/// §6 line 1: "shop v40 → Web1, now (quiet hours start 01:30 UTC)" —
/// release, target, when, and the machine's quiet hours in ONE line. If this
/// fails, the approver reads separate lines and has to assemble them.
#[test]
fn the_summary_is_one_line_with_release_target_when_and_quiet_hours() {
    let w = world(Cfg { quiet: true, ..Default::default() });
    let p = page(&w, w.wait);
    let main = p.find("<main").unwrap();
    let flags = p[main..].find("<div class=\"warn-box mt-12\">").or_else(|| p[main..].find("<div class=\"mt-10\">")).map(|i| main + i).unwrap();
    let lines: Vec<String> = top_tags(&p[main..flags], "h1").into_iter().chain(top_tags(&p[main..flags], "p")).collect();
    assert!(
        lines.iter().any(|l| l.contains("trial5-20261030") && l.contains("Build1") && l.contains("UTC") && l.contains("quiet hours")),
        "no single line has the release, the target, the when and the quiet hours.\nThe page shows instead:\n{}",
        lines.join("\n")
    );
}

/// §6 line 2: each red flag on its own line, shown ONLY when true. A flag that
/// shows when false wastes attention on every routine deploy; one missing when
/// true hides real risk.
#[test]
fn the_root_change_flag_is_shown_only_when_root_files_change() {
    let (p, p2) = pair(Cfg { root: true, ..Default::default() }, Cfg::default());
    assert!(p.contains("Root change: you&#39;ll apply it on the machine with apply-root"), "shown when true: {p}");
    assert!(!p2.contains("Root change"), "hidden when false: {p2}");
}

#[test]
fn the_migrates_flag_is_shown_only_when_the_release_declares_it() {
    let (p, p2) = pair(Cfg { migrations: Some("moves the vault index"), ..Default::default() }, Cfg::default());
    assert!(p.contains("Migrates: moves the vault index"), "shown when true: {p}");
    assert!(p.contains("rollback restores the database and loses what was written since"), "the rollback warning: {p}");
    assert!(!p2.contains("Migrates:"), "hidden when false: {p2}");
}

#[test]
fn the_clean_run_clock_flag_is_shown_only_when_the_release_says_so() {
    let (p, p2) = pair(Cfg { notes: &["resets shop's 20-day clean-run clock"], ..Default::default() }, Cfg::default());
    assert!(p.contains("resets shop&#39;s 20-day clean-run clock"), "shown when declared: {p}");
    assert!(!p2.contains("clean-run"), "hidden when undeclared: {p2}");
}

#[test]
fn the_new_fetched_source_flag_is_shown_only_when_the_download_is_new() {
    let (p, p2) = pair(Cfg { fetch: true, ..Default::default() }, Cfg::default());
    assert!(p.contains("New or changed third-party download"), "shown when true: {p}");
    assert!(!p2.contains("third-party"), "hidden when false: {p2}");
}

/// The "needs" gates must say whether they are MET or NOT, not just exist.
#[test]
fn the_needs_flag_says_met_or_not_met() {
    let w = world(Cfg { gate_same: true, gate_least: true, ..Default::default() });
    let p1 = page(&w, w.wait);
    let p2 = page(&w, w.wait2.unwrap());
    assert!(p1.contains("Needs the same build healthy on build1-hello:"), "same-build gate line: {p1}");
    assert!(p1.contains("met (deployed"), "the met gate says so: {p1}");
    assert!(!p1.contains("&lt;time"), "the met time is text, not an escaped tag: {p1}");
    assert!(p2.contains("Needs build 3 or newer running on build1-hello"), "at-least gate line: {p2}");
    assert!(p2.contains("not met"), "the unmet gate says so: {p2}");
}

#[test]
fn the_replaces_tool_flag_is_shown_only_for_agent_projects() {
    let (p, p2) = pair(Cfg { project: "notes", ..Default::default() }, Cfg::default());
    assert!(p.contains("Replaces a tool every agent session runs"), "shown for notes: {p}");
    assert!(!p2.contains("Replaces a tool"), "hidden for other projects: {p2}");
}

/// "Routine: app files only." is the good headline — and it may appear
/// exactly when no red flag applies, never alongside one.
#[test]
fn routine_is_said_exactly_when_no_flags_apply() {
    let (p, p2) = pair(Cfg::default(), Cfg { migrations: Some("moves the vault index"), ..Default::default() });
    let flags = p.find("Routine: app files only.").expect("the routine headline is on the routine page");
    assert!(p.find("<h1>").unwrap() < flags, "summary before the flags: {p}");
    assert!(!p2.contains("Routine"), "no routine headline once a flag applies: {p2}");
}

/// A release whose only flag is a note (such as resetting the clean-run clock) is not
/// routine: the flags block counts the note even though its text sits further down.
#[test]
fn a_note_alone_is_a_flag_not_routine() {
    let w = world(Cfg { notes: &["resets shop's 20-day clean-run clock"], ..Default::default() });
    let p = page(&w, w.wait);
    assert!(!p.contains("Routine"), "a note-only release says routine: {p}");
    assert!(p.contains("The release has 1 note"), "the flags block does not count the note: {p}");
}

/// §6 order: summary, red flags, root-change diffs (never folded), notes,
/// Approve — always open.
#[test]
fn the_page_is_in_the_design_order_summary_flags_diffs_notes_approve() {
    // The one key the page needs for an Approve button; registering one for
    // real is t39's job.
    let w = world(Cfg { root: true, migrations: Some("moves the vault index"), notes: &["resets shop's 20-day clean-run clock"], key: true, ..Default::default() });
    let p = page(&w, w.wait);
    let at = |m: &str| p.find(m).unwrap_or_else(|| panic!("missing {m:?}: {p}"));
    let summary = at("<div class=\"ap-head\">");
    let flags = at("<div class=\"warn-box mt-12\">");
    let root = at("<h2>Root files");
    let notes = at("resets shop&#39;s 20-day clean-run clock");
    let approve = at("id=\"approveBtn\"");
    assert!(summary < flags, "summary before the red flags");
    assert!(flags < root, "the root diffs after the red flags: {p}");
    assert!(root < notes, "the notes after the diffs: {p}");
    assert!(notes < approve, "Approve after the notes");
    assert!(p[approve..].contains("<noscript><p class=\"warn-box\">Approving needs JavaScript and your passkey"), "says so with scripts off: {p}");
}

/// The root-change diff is what the approver is approving — never folded.
#[test]
fn root_change_diffs_are_never_folded() {
    let w = world(Cfg { root: true, ..Default::default() });
    let p = page(&w, w.wait);
    let s = p.find("<h2>Root files").unwrap();
    let e = s + p[s..].find("</section>").unwrap() + "</section>".len();
    let sec = &p[s..e];
    assert!(sec.contains("confirm these again on the machine"), "the root section: {sec}");
    assert!(!sec.contains("<details"), "the root diff is folded: {sec}");
    assert!(sec.contains("ln add") && sec.contains("ln del") && sec.contains("User=root"), "the diff lines: {sec}");
}

/// §6 folded list: "v1…v2: one line per commit (folded)".
#[test]
fn the_commits_are_folded() {
    let w = world(Cfg::default());
    let p = page(&w, w.wait);
    assert!(p.contains("class=\"commits\"") && p.contains(">v2<"), "the commit list is on the page: {p}");
    assert!(folded(&p, "class=\"commits\""), "the commits sit open in a plain section");
}

/// Shipped-file diffs are folded (the flag line carries the headline).
#[test]
fn shipped_file_diffs_are_folded() {
    let w = world(Cfg { shipped: true, ..Default::default() });
    let p = page(&w, w.wait);
    assert!(p.contains("The install scripts and shipped files</h2>"), "the shipped section: {p}");
    assert!(p.contains("version"), "the changed shipped file is in it: {p}");
    assert!(folded(&p, "The install scripts and shipped files</h2>"), "the shipped diff sits open in a plain section");
}

/// Cargo.lock changes are folded.
#[test]
fn cargo_lock_changes_are_folded() {
    let w = world(Cfg { shipped: true, ..Default::default() });
    let p = page(&w, w.wait);
    assert!(p.contains("<h2>Dependencies") && p.contains("foo") && p.contains("New"), "the dependency change: {p}");
    assert!(folded(&p, "<h2>Dependencies"), "the Cargo.lock section sits open in a plain section");
}

/// Sizes and fingerprints are folded — and the artifact's fingerprint is not
/// shown at all until requested.
#[test]
fn sizes_and_fingerprints_are_folded() {
    let (p, p2) = pair(Cfg { fetch: true, ..Default::default() }, Cfg::default());
    assert!(p.contains("Third-party downloads: 1 file"), "the fetch list: {p}");
    assert!(folded(&p, "Third-party downloads: 1 file"), "the fetch list sits open");
    assert!(folded(&p, ">1234<"), "the file size is open on the page");
    assert!(folded(&p, "cccccccccccccccccccc"), "the download&#39;s fingerprint is open");
    let hexs = attr(&p2, "hash");
    assert!(!hexs.is_empty() && hexs.chars().all(|c| c.is_ascii_hexdigit()), "the artifact fingerprint is on the page: {p2}");
    assert!(!visible(&p2).contains(&hexs), "the artifact fingerprint is visible before anyone asks");
}

/// The design folds "the machine's last report" under the page.
#[test]
fn the_machines_last_report_is_folded() {
    let w = world(Cfg::default());
    let p = page(&w, w.wait);
    assert!(p.to_lowercase().contains("last report"), "the machine&#39;s last report is not on the approval page at all (deploy-model.md §6 lists it as folded)");
}

// If this failed, a phone would keep Approve on screen over notes or root files that say to
// read them first.
#[test]
fn approve_is_pinned_on_a_phone_only_when_there_is_nothing_to_read_first() {
    let (p, p2) = pair(Cfg { notes: &["resets shop's 20-day clean-run clock"], key: true, ..Default::default() }, Cfg { key: true, ..Default::default() });
    assert!(p.contains("<div class=\"actions panel o7 unpinned\""), "notes: Approve follows them");
    assert!(p2.contains("<div class=\"actions panel o7\""), "nothing to read first: pinned");
    let (r, _) = pair(Cfg { root: true, key: true, ..Default::default() }, Cfg::default());
    assert!(r.contains("<div class=\"actions panel o7 unpinned\""), "root files: Approve follows them");
}

/// A gated env whose machine is in quiet hours is refused when it is
/// asked for, naming when they end, so the approver is never asked for a passkey it would refuse.
#[test]
fn a_gated_deploy_in_quiet_hours_is_refused_before_the_passkey_is_asked() {
    let ask = |w: &World, env: &str| {
        let body = format!(r#"{{"env":"{env}","build":2}}"#);
        let mut s = UnixStream::connect(&w.cli).unwrap();
        write!(s, "POST /v1/deployments HTTP/1.1\r\nHost: g\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
        answer::answer(&mut s)
    };
    let w = world(Cfg { quiet: true, ..Default::default() });
    let r = ask(&w, "prod-hello");
    assert!(r.starts_with("HTTP/1.1 409"), "{r}");
    assert!(r.contains("build1 is in quiet hours until ") && r.contains("so the approver wasn't asked"), "{r}");
    // One world at a time: each holds the tests' serial lock.
    drop(w);
    let w = world(Cfg::default());
    let r = ask(&w, "prod-hello");
    assert!(r.starts_with("HTTP/1.1 202") && r.contains("waiting_approval"), "no quiet hours, asked as before: {r}");
}
