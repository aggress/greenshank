//! What a person compares: a key's fingerprint, a statement's short code, and how one table
//! differs from the next.

use crate::statement::{hex, sha256};
use crate::table::{Grant, Kind, Open};
use crate::table::{Peer, Table};

/// A key's short fingerprint, `xxxx-xxxx-xxxx`: the first 6 bytes of SHA-256 of its text, the
/// same form as greenshank's passkey fingerprint. For display only: 48 bits can collide, so
/// nothing compares keys by it.
pub fn fingerprint(public_key: &str) -> String {
    let h = sha256(public_key.as_bytes());
    h[..6].chunks(2).map(|c| format!("{:02x}{:02x}", c[0], c[1])).collect::<Vec<_>>().join("-")
}

/// The code the approver's page shows for a statement, eight groups of four: the first 32 hex
/// digits of the SHA-256 of its exact bytes. 128 bits, since a coordinator that serves one table
/// here and another to the page picks both, so it needs only a collision: 64 bits falls to a
/// birthday search of about 2^32 hashes.
pub fn short_code(statement: &[u8]) -> String {
    short_code_of(&sha256(statement))
}

/// The short code of a statement whose SHA-256 is `sha`.
pub fn short_code_of(sha: &[u8; 32]) -> String {
    let h = hex(sha);
    (0..8).map(|i| &h[i * 4..i * 4 + 4]).collect::<Vec<_>>().join("-")
}

/// One row's difference between two tables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    Added {
        name: String,
        peer: Peer,
    },
    Removed {
        name: String,
    },
    /// Each field whose raw value differs, as (field, old, new); a key is its full text.
    Changed {
        name: String,
        fields: Vec<(&'static str, String, String)>,
    },
}

/// The rows of `next` that differ from `own`, in name order, compared by their raw values.
pub fn diff(own: &Table, next: &Table) -> Vec<Change> {
    let mut names: Vec<&String> = own.peers().keys().chain(next.peers().keys()).collect();
    names.sort();
    names.dedup();
    names
        .into_iter()
        .filter_map(|name| match (own.peers().get(name), next.peers().get(name)) {
            (None, Some(p)) => Some(Change::Added { name: name.clone(), peer: p.clone() }),
            (Some(_), None) => Some(Change::Removed { name: name.clone() }),
            (Some(a), Some(b)) => {
                let fields: Vec<_> = [
                    ("key", a.public_key().to_string(), b.public_key().to_string()),
                    ("address", a.address().to_string(), b.address().to_string()),
                    ("endpoint", a.endpoint().to_string(), b.endpoint().to_string()),
                    ("kind", a.kind().as_str().into(), b.kind().as_str().into()),
                ]
                .into_iter()
                .filter(|(_, old, new)| old != new)
                .collect();
                (!fields.is_empty()).then(|| Change::Changed { name: name.clone(), fields })
            }
            (None, None) => None,
        })
        .collect()
}

/// What a grant lets happen, in the words the page and `review` both show. Only names and numbers
/// the table's rules have checked.
fn effect(next: &Table, g: &Grant) -> String {
    let Some(t) = next.access().transports.get(&g.transport) else {
        return format!("{} {} may use unknown transport {}", g.from, g.user, g.transport);
    };
    // A Windows host has no skuid rules: any user on it can use what it is granted.
    let user = match next.peers().get(&g.from).map(|p| p.kind()) {
        Some(Kind::Windows) => format!("{} (user not enforced)", g.user),
        _ => g.user.clone(),
    };
    format!("{} {user} may {} {} tcp/{} ({})", g.from, t.mode.as_str(), t.host, t.port, g.transport)
}

/// What an open lets in, with its sources worked out to addresses, so a change to a net or to a
/// peer's LAN address shows as a change to every open that names it. `why` comes last, quoted:
/// `check_access` keeps quotes out of it.
fn open_effect(next: &Table, o: &Open) -> String {
    let from = match (next.access().nets.get(&o.from), next.peers().get(&o.from)) {
        (Some(n), _) => {
            let c: Vec<String> = n.cidrs.iter().map(ToString::to_string).collect();
            format!("{} ({}, on {})", o.from, c.join(", "), n.iface)
        }
        (None, Some(p)) => format!("{}'s LAN address {} (not authenticated)", o.from, p.endpoint().ip()),
        (None, None) => format!("{} (no row yet: nothing until it has one)", o.from),
    };
    format!("{from} may reach {} {}/{} from the LAN \"{}\"", o.host, o.proto.as_str(), o.port, o.why)
}

/// Who may now reach what that could not before, and the reverse, as lines starting `+ ` or `- `:
/// grants and opens, the declared hosts, transports and nets, then the policy's own lines. Empty only if nothing
/// in these sections changed: a policy's order and its last newline count, so lines there are
/// compared by position.
pub fn access_diff(own: &Table, next: &Table) -> Vec<String> {
    let effects = |t: &Table| -> Vec<String> {
        let a = t.access();
        let grants = a.grants.iter().map(|g| effect(t, g));
        grants.chain(a.opens.iter().map(|o| open_effect(t, o))).collect()
    };
    let declared = |t: &Table| -> Vec<String> {
        let a = t.access();
        let hosts = a.hosts.iter().map(|(h, u)| format!("host {h}: users {}", u.iter().map(String::as_str).collect::<Vec<_>>().join(" ")));
        let transports = a.transports.iter().map(|(n, t)| format!("transport {n}: on {}, tcp/{}, mode {}", t.host, t.port, t.mode.as_str()));
        let nets = a.nets.iter().map(|(n, net)| {
            let c: Vec<String> = net.cidrs.iter().map(ToString::to_string).collect();
            format!("net {n}: {} on {}", c.join(" "), net.iface)
        });
        hosts.chain(transports).chain(nets).collect()
    };
    let lines = |old: Vec<String>, new: Vec<String>| {
        let gone = old.iter().filter(|l| !new.contains(l)).map(|l| format!("- {l}"));
        let came = new.iter().filter(|l| !old.contains(l)).map(|l| format!("+ {l}"));
        gone.chain(came).collect::<Vec<_>>()
    };
    let mut out = lines(effects(own), effects(next));
    out.extend(lines(declared(own), declared(next)));
    let (old, new): (Vec<&str>, Vec<&str>) = (own.access().cedar.split('\n').collect(), next.access().cedar.split('\n').collect());
    if old != new {
        let head = old.iter().zip(&new).take_while(|(a, b)| a == b).count();
        let tail = old[head..].iter().rev().zip(new[head..].iter().rev()).take_while(|(a, b)| a == b).count();
        out.extend(old[head..old.len() - tail].iter().map(|l| format!("- policy: {l}")));
        out.extend(new[head..new.len() - tail].iter().map(|l| format!("+ policy: {l}")));
    }
    out
}

/// The grants that a row new or re-keyed in `next` switches on: approved earlier, and live for
/// whoever holds this key from now on. Never routine, so the page and `review` show them.
pub fn switched_on(own: &Table, next: &Table) -> Vec<String> {
    let moved = |name: &str| match (own.peers().get(name), next.peers().get(name)) {
        (None, Some(_)) => true,
        (Some(a), Some(b)) => a.public_key() != b.public_key(),
        _ => false,
    };
    next.access().grants.iter().filter(|g| moved(&g.from) || next.access().transports.get(&g.transport).is_some_and(|t| moved(&t.host))).map(|g| effect(next, g)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::table::parse;
    use crate::table::tests::{ACCESS, key, mesh, row};

    fn t(s: &str) -> Table {
        parse(s.as_bytes(), &mesh()).unwrap()
    }

    #[test]
    fn access_diff_shows_the_effect_and_the_policy() {
        let g = "[[grant]]\nfrom = \"build1\"\nuser = \"root\"\ntransport = \"certs\"\n";
        let before = t(&(row("build1", 17) + &ACCESS.replace(g, "").replace("resource);", "resource); ")));
        let after = t(&(row("build1", 17) + ACCESS));
        let d = access_diff(&before, &after);
        assert_eq!(d, ["+ build1 root may read hub1 tcp/873 (certs)", "- policy: permit(principal, action, resource); ", "+ policy: permit(principal, action, resource);",]);
        assert!(access_diff(&after, &after).is_empty());
    }

    #[test]
    fn any_change_to_the_policy_or_declarations_shows() {
        let two = "permit(principal, action, resource);\nforbid(principal, action, resource);";
        let swapped = "forbid(principal, action, resource);\npermit(principal, action, resource);";
        let old = "permit(principal, action, resource);";
        let with = |c: &str, extra: &str| {
            let base = ACCESS.split("cedar = ").next().unwrap();
            let rest = ACCESS.split_once("[host.").unwrap().1;
            t(&format!("{}{base}cedar = {:?}\n{extra}[host.{rest}", row("build1", 17), c))
        };
        let (a, b) = (with(&format!("{two}\n{old}"), ""), with(&format!("{swapped}\n{old}"), ""));
        assert!(access_diff(&a, &b).iter().any(|l| l.starts_with("+ policy: forbid")), "{:?}", access_diff(&a, &b));
        assert!(!access_diff(&with(old, ""), &with(&format!("{old}\n"), "")).is_empty());
        let ghost = access_diff(&with(old, ""), &with(old, "[host.aaa]\nusers = [\"root\"]\n"));
        assert_eq!(ghost, ["+ host aaa: users root"]);
    }

    #[test]
    fn opens_show_their_sources_worked_out_and_follow_a_moved_endpoint() {
        let lan = crate::table::tests::LAN;
        let g = "[[grant]]\nfrom = \"build1\"\nuser = \"root\"\ntransport = \"certs\"\n";
        let before = t(&(row("build1", 17) + ACCESS));
        let after = t(&(row("build1", 17) + &ACCESS.replace(g, "") + lan));
        let d = access_diff(&before, &after);
        assert_eq!(d.len(), 3, "{d:?}");
        assert!(d.contains(&"+ build1's LAN address 192.0.2.17 (not authenticated) may reach hub1 tcp/22 from the LAN \"ssh from build1\"".to_string()), "{d:?}");
        assert!(d.contains(&"+ lan (192.0.2.0/24, 2001:db8:0:1::/64, on lan) may reach hub1 tcp/443 from the LAN \"nginx: the browser\"".to_string()), "{d:?}");
        assert!(d.contains(&"+ net lan: 192.0.2.0/24 2001:db8:0:1::/64 on lan".to_string()), "{d:?}");
        // The peer's LAN address moved: its open shows as gone and come, though the row is the same.
        let moved = t(&(row("build1", 17).replace("192.0.2.17", "192.0.2.99") + &ACCESS.replace(g, "") + lan));
        let d = access_diff(&after, &moved);
        assert_eq!(d.len(), 2, "{d:?}");
        assert!(d[0].starts_with("- build1's LAN address 192.0.2.17") && d[1].starts_with("+ build1's LAN address 192.0.2.99"), "{d:?}");
    }

    #[test]
    fn a_moved_port_shows_though_the_grant_is_the_same() {
        let before = t(&(row("build1", 17) + ACCESS));
        let after = t(&(row("build1", 17) + &ACCESS.replace("873", "874").replace("resource);", "resource); ")));
        assert!(access_diff(&before, &after).contains(&"+ build1 root may read hub1 tcp/874 (certs)".to_string()));
    }

    #[test]
    fn a_new_or_rekeyed_row_lists_what_it_switches_on() {
        let none = t(&format!("[peer]\n{ACCESS}"));
        let caller = t(&(row("build1", 17) + ACCESS));
        let on = ["build1 root may read hub1 tcp/873 (certs)"];
        assert_eq!(switched_on(&none, &caller), on);
        let rekeyed = t(&(row("build1", 17).replace(&key(17), &key(18)) + ACCESS));
        assert_eq!(switched_on(&caller, &rekeyed), on);
        assert!(switched_on(&caller, &caller).is_empty());
        // The service's host enrolling switches it on too.
        let both = t(&(row("build1", 17) + &row("hub1", 16) + ACCESS));
        assert_eq!(switched_on(&caller, &both), on);
    }

    #[test]
    fn a_windows_callers_user_is_marked_unenforced() {
        let w = t(&(row("build1", 17).replace("linux", "windows") + ACCESS));
        assert_eq!(switched_on(&Table::empty(), &w), ["build1 root (user not enforced) may read hub1 tcp/873 (certs)"]);
    }

    #[test]
    fn fingerprint_matches_a_fixed_vector() {
        // python3 -c "import base64;print(base64.b64encode(bytes([17]*32)).decode(),end='')" | sha256sum
        assert_eq!(key(17), "ERERERERERERERERERERERERERERERERERERERERERE=");
        assert_eq!(fingerprint(&key(17)), "7ab7-b6c0-dc55");
        assert_eq!(fingerprint("abc"), "ba78-16bf-8f01");
    }

    #[test]
    fn short_code_matches_a_fixed_vector() {
        // printf 'abc' | sha256sum: ba7816bf8f01cfea...
        assert_eq!(short_code(b"abc"), "ba78-16bf-8f01-cfea-4141-40de-5dae-2223");
        assert_eq!(short_code(b""), "e3b0-c442-98fc-1c14-9afb-f4c8-996f-b924");
    }
}
