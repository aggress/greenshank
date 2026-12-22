//! The peer table: its TOML form and every rule a table must meet before a host uses it.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;

use crate::{Refused, refuse};

/// The overlay range, from config: every peer's address is one host address inside it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mesh {
    net: Ipv4Addr,
    prefix: u8,
}

impl Mesh {
    /// A private (RFC 1918) range from /16 to /30: never a public range, never so wide it
    /// swallows the LAN, and with host addresses besides its network and broadcast ones.
    pub fn new(net: Ipv4Addr, prefix: u8) -> Result<Mesh, Refused> {
        if !(16..=30).contains(&prefix) {
            return refuse(format!("mesh prefix /{prefix} must be from /16 to /30"));
        }
        let mesh = Mesh { net, prefix };
        if u32::from(net) & !mesh.mask() != 0 {
            return refuse(format!("mesh {net}/{prefix} has host bits set"));
        }
        let private = [([10, 0, 0, 0], 8), ([172, 16, 0, 0], 12), ([192, 168, 0, 0], 16)];
        let inside = |(base, len): ([u8; 4], u8)| u32::from(net) & (u32::MAX << (32 - len)) == u32::from_be_bytes(base);
        if !private.into_iter().any(inside) {
            return refuse(format!("mesh {net}/{prefix} is not inside a private (RFC 1918) range"));
        }
        Ok(mesh)
    }

    pub fn net(&self) -> Ipv4Addr {
        self.net
    }

    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    fn mask(&self) -> u32 {
        u32::MAX << (32 - self.prefix)
    }

    fn contains(&self, addr: Ipv4Addr) -> bool {
        u32::from(addr) & self.mask() == u32::from(self.net)
    }

    /// Inside the range, and neither its network nor its broadcast address.
    fn holds_host(&self, addr: Ipv4Addr) -> bool {
        let a = u32::from(addr);
        self.contains(addr) && a != u32::from(self.net) && a | self.mask() != u32::MAX
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Linux,
    Windows,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Linux => "linux",
            Kind::Windows => "windows",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Peer {
    public_key: String,
    address: Ipv4Addr,
    endpoint: SocketAddrV4,
    kind: Kind,
}

impl Peer {
    pub fn public_key(&self) -> &str {
        &self.public_key
    }

    pub fn address(&self) -> Ipv4Addr {
        self.address
    }

    pub fn endpoint(&self) -> SocketAddrV4 {
        self.endpoint
    }

    pub fn kind(&self) -> Kind {
        self.kind
    }
}

/// What a transport's grant lets its caller do. nft enforces only the connection; `read` and
/// `write` are what the transport's owner declares in its own service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Connect,
    Read,
    Write,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Connect => "connect",
            Mode::Read => "read",
            Mode::Write => "write",
        }
    }
}

/// One thing that can be reached: a port on a host.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Transport {
    pub host: String,
    pub port: u16,
    pub mode: Mode,
}

/// One user on one host may use one transport. It names the transport and repeats nothing, so
/// what a reviewer reads and what is enforced can't differ.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub from: String,
    pub user: String,
    pub transport: String,
}

/// An address range, its host bits zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Cidr {
    pub addr: IpAddr,
    pub len: u8,
}

impl Cidr {
    pub fn parse(s: &str) -> Result<Cidr, Refused> {
        let bad = || Refused(format!("cidr {s:?} is not an address/length with its host bits zero"));
        let (a, l) = s.split_once('/').ok_or_else(bad)?;
        let addr: IpAddr = a.parse().map_err(|_| bad())?;
        let len: u8 = l.parse().map_err(|_| bad())?;
        let bits = if addr.is_ipv4() { 32 } else { 128 };
        // A /0 is everyone, which no row should say by accident.
        if len == 0 || len > bits {
            return Err(bad());
        }
        let zero = match addr {
            IpAddr::V4(v) => u32::from(v).checked_shl(u32::from(len)).unwrap_or(0) == 0,
            IpAddr::V6(v) => u128::from(v).checked_shl(u32::from(len)).unwrap_or(0) == 0,
        };
        if !zero {
            return Err(bad());
        }
        // Under `ip6 saddr` a mapped address never meets an IPv4 packet: it would keep nothing.
        if let IpAddr::V6(v) = addr
            && v.to_ipv4_mapped().is_some()
        {
            return refuse(format!("cidr {s:?} is IPv4-mapped: write it as IPv4"));
        }
        Ok(Cidr { addr, len })
    }

    /// The shorter holds the other's first address. nft may refuse overlapping ranges in one set,
    /// and that would take the whole firewall's load down with it.
    pub fn overlaps(&self, o: &Cidr) -> bool {
        let len = u32::from(self.len.min(o.len));
        match (self.addr, o.addr) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                let m = u32::MAX.checked_shl(32 - len).unwrap_or(0);
                u32::from(a) & m == u32::from(b) & m
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                let m = u128::MAX.checked_shl(128 - len).unwrap_or(0);
                u128::from(a) & m == u128::from(b) & m
            }
            _ => false,
        }
    }

    /// One or more, in order, and no two overlapping.
    pub fn check_set(cidrs: &[Cidr]) -> Result<(), Refused> {
        if cidrs.is_empty() || !cidrs.windows(2).all(|w| w[0] < w[1]) {
            return refuse("cidrs must be one or more, in order, none twice");
        }
        for (i, a) in cidrs.iter().enumerate() {
            if let Some(b) = cidrs[i + 1..].iter().find(|b| a.overlaps(b)) {
                return refuse(format!("cidrs {a} and {b} overlap"));
            }
        }
        Ok(())
    }
}

impl std::fmt::Display for Cidr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

/// A group of LAN sources an `[[open]]` can name: its ranges, and the interface it must arrive on
/// (`lan` for the host's own LAN interfaces, from its root config).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Net {
    pub cidrs: Vec<Cidr>,
    pub iface: String,
}

/// The protocol of an opened port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    pub fn as_str(self) -> &'static str {
        match self {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
        }
    }
}

/// A host's port that a net or a peer's LAN address may reach from the LAN. `why` is for the
/// reviewer only and never reaches nft.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Open {
    pub host: String,
    pub port: u16,
    pub proto: Proto,
    pub from: String,
    pub why: String,
}

/// Who may reach what: the policy's source, what it is asked about and its answers. The grants
/// and opens are what hosts enforce. Only the policy tool that writes the table reads the Cedar
/// text; hosts never parse it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Access {
    pub cedar: String,
    /// Each host's users, in name order.
    pub hosts: BTreeMap<String, BTreeSet<String>>,
    pub transports: BTreeMap<String, Transport>,
    pub nets: BTreeMap<String, Net>,
    /// In order, none twice.
    pub grants: Vec<Grant>,
    /// In order, none twice.
    pub opens: Vec<Open>,
}

impl Access {
    /// The answers' inputs are unchanged.
    fn same_inputs(&self, other: &Access) -> bool {
        self.cedar == other.cedar && self.hosts == other.hosts && self.transports == other.transports && self.nets == other.nets
    }
}

/// A table that has passed every check that needs only the table itself. Only `parse` makes one
/// with rows, so holding a `Table` means holding checked rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Table {
    peers: BTreeMap<String, Peer>,
    access: Access,
}

impl Table {
    /// What a host with no table compares statement 1's table against.
    pub fn empty() -> Table {
        Table { peers: BTreeMap::new(), access: Access::default() }
    }

    /// The rows, in name order.
    pub fn peers(&self) -> &BTreeMap<String, Peer> {
        &self.peers
    }

    pub fn access(&self) -> &Access {
        &self.access
    }

    /// This table with `access` in place of its own. Unchecked: the caller emits it and parses
    /// the result, as with `with`.
    pub fn with_access(&self, access: Access) -> Table {
        Table { peers: self.peers.clone(), access }
    }

    /// This table with `name`'s row set to `peer`, added or replaced. Unchecked against the
    /// rest: the caller emits it and parses the result, which checks it whole.
    pub fn with(&self, name: &str, peer: Peer) -> Table {
        let mut peers = self.peers.clone();
        peers.insert(name.to_string(), peer);
        Table { peers, access: self.access.clone() }
    }
}

impl Peer {
    /// This row with another key.
    pub fn with_key(&self, key: &str) -> Peer {
        Peer { public_key: key.to_string(), ..self.clone() }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    peer: BTreeMap<String, Peer>,
    policy: Option<Policy>,
    #[serde(default)]
    host: BTreeMap<String, HostRow>,
    #[serde(default)]
    transport: BTreeMap<String, Transport>,
    #[serde(default)]
    net: BTreeMap<String, NetRow>,
    #[serde(default)]
    grant: Vec<Grant>,
    #[serde(default)]
    open: Vec<Open>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NetRow {
    cidrs: Vec<String>,
    iface: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    cedar: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HostRow {
    users: BTreeSet<String>,
}

/// The most the access sections may take. A table is carried whole by every statement: at this
/// size, with a few peer rows, about 600 statements stay inside the inbox's 16 MiB.
pub const ACCESS_MAX: usize = 24 * 1024;

/// Parse a table and check its grammar, its range and that no key or address appears twice.
/// A name can't appear twice: the TOML parser refuses a table defined twice. Only the canonical
/// spelling (`emit`'s) is taken, so the approved bytes are the bytes anyone reviewing them reads:
/// no comments, escapes or reordering that a reviewer and a parser could see differently.
pub fn parse(bytes: &[u8], mesh: &Mesh) -> Result<Table, Refused> {
    let text = std::str::from_utf8(bytes).map_err(|_| Refused("table is not UTF-8".into()))?;
    let file: File = toml::from_str(text).map_err(|e| Refused(parse_error(text, e.span())))?;
    let mut keys = BTreeSet::new();
    let mut addresses = BTreeSet::new();
    for (name, peer) in &file.peer {
        check_name(name)?;
        check_key(&peer.public_key).map_err(|Refused(e)| Refused(format!("peer {name}: {e}")))?;
        if !mesh.holds_host(peer.address) {
            return refuse(format!("peer {name}: address {} is not a host address in {}/{}", peer.address, mesh.net, mesh.prefix));
        }
        let ip = *peer.endpoint.ip();
        if peer.endpoint.port() == 0 {
            return refuse(format!("peer {name}: endpoint {} has port 0", peer.endpoint));
        }
        // The tunnel must run over the underlay: an endpoint inside the mesh would route through itself.
        if ip.is_unspecified() || ip.is_broadcast() || ip.is_multicast() || mesh.contains(ip) {
            return refuse(format!("peer {name}: endpoint {} is unspecified, broadcast, multicast or inside the mesh", peer.endpoint));
        }
        if !keys.insert(&peer.public_key) {
            return refuse(format!("peer {name}: public key {} appears twice", peer.public_key));
        }
        if !addresses.insert(peer.address) {
            return refuse(format!("peer {name}: address {} appears twice", peer.address));
        }
    }
    let mut nets = BTreeMap::new();
    for (name, n) in file.net {
        let cidrs = n.cidrs.iter().map(|c| Cidr::parse(c)).collect::<Result<_, _>>()?;
        nets.insert(name, Net { cidrs, iface: n.iface });
    }
    let access = Access {
        cedar: file.policy.map_or(String::new(), |p| p.cedar),
        hosts: file.host.into_iter().map(|(n, h)| (n, h.users)).collect(),
        transports: file.transport,
        nets,
        grants: file.grant,
        opens: file.open,
    };
    check_access(&access, &file.peer, mesh)?;
    let table = Table { peers: file.peer, access };
    if emit(&table).as_bytes() != bytes {
        return refuse("table is not in canonical form: rows in name order, fields in order, plain strings, nothing else");
    }
    Ok(table)
}

/// Where a table failed to parse, without the parser's own text: that quotes the input, and the
/// input may be unapproved bytes holding terminal escapes.
fn parse_error(text: &str, span: Option<std::ops::Range<usize>>) -> String {
    match span.and_then(|s| text.get(..s.start)) {
        Some(before) => {
            let line = before.matches('\n').count() + 1;
            let column = before.rsplit('\n').next().map_or(0, |l| l.chars().count()) + 1;
            format!("table does not parse at line {line}, column {column}")
        }
        None => "table does not parse".into(),
    }
}

/// Everything a host can check about who may reach what, with no Cedar: each grant's names are
/// declared and a transport's port can't be bound by a local user. Hosts run this too, so a
/// table made by hand and approved in a hurry meets the same rules as one from the policy tool.
fn check_access(a: &Access, peers: &BTreeMap<String, Peer>, mesh: &Mesh) -> Result<(), Refused> {
    // Newline and printable ASCII only: bidi or control characters could make a policy read
    // differently on a page or terminal from what Cedar sees.
    if !a.cedar.bytes().all(|b| b == b'\n' || (0x20..0x7f).contains(&b)) {
        return refuse("policy: cedar must be printable ASCII and newlines");
    }
    for (host, users) in &a.hosts {
        check_name(host)?;
        users.iter().try_for_each(|u| check_user(u))?;
    }
    let mut ports = BTreeSet::new();
    for (name, t) in &a.transports {
        check_name(name)?;
        if !a.hosts.contains_key(&t.host) {
            return refuse(format!("transport {name}: host {} is not declared", t.host));
        }
        if t.port == 0 {
            return refuse(format!("transport {name}: port 0"));
        }
        // A local user can bind a higher port while the service is down, then receive what the
        // caller sends or answer in its place. A Windows host enforces none of this anyway.
        let windows = peers.get(&t.host).is_some_and(|p| p.kind == Kind::Windows);
        if t.port >= 1024 && !windows {
            return refuse(format!("transport {name}: port {} is not below 1024", t.port));
        }
        // skuid rules open a port, so two transports on one port would each reach the other.
        if !ports.insert((&t.host, t.port)) {
            return refuse(format!("transport {name}: {}:{} has another transport", t.host, t.port));
        }
    }
    for g in &a.grants {
        let at = format!("grant {} {} {}", g.from, g.user, g.transport);
        if !a.hosts.get(&g.from).is_some_and(|u| u.contains(&g.user)) {
            return refuse(format!("{at}: user is not declared on that host"));
        }
        if !a.transports.contains_key(&g.transport) {
            return refuse(format!("{at}: transport is not declared"));
        }
    }
    if !a.grants.windows(2).all(|w| w[0] < w[1]) {
        return refuse("grants must be in order, none twice");
    }
    for (name, n) in &a.nets {
        check_name(name)?;
        // A peer's name is a source too, so one name can't mean both.
        if peers.contains_key(name) || a.hosts.contains_key(name) {
            return refuse(format!("net {name}: a host has that name"));
        }
        check_iface(&n.iface).map_err(|Refused(e)| Refused(format!("net {name}: {e}")))?;
        Cidr::check_set(&n.cidrs).map_err(|Refused(e)| Refused(format!("net {name}: {e}")))?;
        // The mesh is judged by its own chains, never as a LAN source.
        let m = Cidr { addr: IpAddr::V4(mesh.net), len: mesh.prefix };
        if let Some(c) = n.cidrs.iter().find(|c| c.overlaps(&m)) {
            return refuse(format!("net {name}: {c} overlaps the mesh"));
        }
    }
    for o in &a.opens {
        let at = format!("open {} {}/{} from {}", o.host, o.proto.as_str(), o.port, o.from);
        if !a.hosts.contains_key(&o.host) {
            return refuse(format!("{at}: host is not declared"));
        }
        if o.port == 0 {
            return refuse(format!("{at}: port 0"));
        }
        // A declared host, not a row: removing a row alone must still revoke it, as for grants.
        if !a.nets.contains_key(&o.from) && !a.hosts.contains_key(&o.from) {
            return refuse(format!("{at}: source is neither a net nor a declared host"));
        }
        // Printed quoted on the review: no quote, backslash or control character can end it early.
        let ok = (1..=120).contains(&o.why.len()) && o.why.bytes().all(|b| (0x20..0x7f).contains(&b) && b != b'"' && b != b'\\');
        if !ok {
            return refuse(format!("{at}: why must be 1 to 120 printable ASCII characters, no quote or backslash"));
        }
    }
    if !a.opens.windows(2).all(|w| w[0] < w[1]) {
        return refuse("opens must be in order, none twice");
    }
    // One port and source opened twice, under two whys, would read as two rows for one rule.
    let mut opened = BTreeSet::new();
    if let Some(o) = a.opens.iter().find(|o| !opened.insert((&o.host, o.port, o.proto, &o.from))) {
        return refuse(format!("open {} {}/{} from {} appears twice", o.host, o.proto.as_str(), o.port, o.from));
    }
    let size = emit_access(a).len();
    if size > ACCESS_MAX {
        return refuse(format!("the access sections are {size} bytes, over {ACCESS_MAX}"));
    }
    Ok(())
}

/// The sections after the rows. Each is left out when empty.
fn emit_access(a: &Access) -> String {
    let mut out = String::new();
    if !a.cedar.is_empty() {
        let c = a.cedar.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n");
        out += &format!("[policy]\ncedar = \"{c}\"\n");
    }
    for (host, users) in &a.hosts {
        let u: Vec<String> = users.iter().map(|u| format!("\"{u}\"")).collect();
        out += &format!("[host.{host}]\nusers = [{}]\n", u.join(", "));
    }
    for (name, t) in &a.transports {
        out += &format!("[transport.{name}]\nhost = \"{}\"\nport = {}\nmode = \"{}\"\n", t.host, t.port, t.mode.as_str());
    }
    for (name, n) in &a.nets {
        let c: Vec<String> = n.cidrs.iter().map(|c| format!("\"{c}\"")).collect();
        out += &format!("[net.{name}]\ncidrs = [{}]\niface = \"{}\"\n", c.join(", "), n.iface);
    }
    for g in &a.grants {
        out += &format!("[[grant]]\nfrom = \"{}\"\nuser = \"{}\"\ntransport = \"{}\"\n", g.from, g.user, g.transport);
    }
    for o in &a.opens {
        out += &format!("[[open]]\nhost = \"{}\"\nport = {}\nproto = \"{}\"\nfrom = \"{}\"\nwhy = \"{}\"\n", o.host, o.port, o.proto.as_str(), o.from, o.why);
    }
    out
}

/// An interface name as the kernel takes it: 1 to 15 of a-z, A-Z, 0-9, `.`, `_` and `-`.
pub fn check_iface(name: &str) -> Result<(), Refused> {
    let ok = (1..=15).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
    if !ok {
        return refuse(format!("interface {name:?} must be 1 to 15 of a-z, A-Z, 0-9, ., _ and -"));
    }
    Ok(())
}

/// The one spelling of a table: rows in name order, an empty table as `[peer]`, then the access
/// sections.
pub fn emit(table: &Table) -> String {
    if table.peers.is_empty() {
        return format!("[peer]\n{}", emit_access(&table.access));
    }
    let rows: String = table
        .peers
        .iter()
        .map(|(name, p)| format!("[peer.{name}]\npublic_key = \"{}\"\naddress = \"{}\"\nendpoint = \"{}\"\nkind = \"{}\"\n", p.public_key, p.address, p.endpoint, p.kind.as_str()))
        .collect();
    rows + &emit_access(&table.access)
}

pub fn check_name(name: &str) -> Result<(), Refused> {
    let ok = (1..=32).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if !ok {
        return refuse(format!("peer name {name:?} must be 1 to 32 of a-z, 0-9 and -"));
    }
    Ok(())
}

/// A system user's name, which may hold `_` (`_chrony`, `node_exporter`). It reaches nft only as
/// a uid, but a reviewer reads it.
fn check_user(name: &str) -> Result<(), Refused> {
    let b = name.as_bytes();
    let ok =
        (1..=32).contains(&b.len()) && (b[0].is_ascii_lowercase() || b[0] == b'_') && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-');
    if !ok {
        return refuse(format!("user {name:?} must be 1 to 32 of a-z, 0-9, _ and -, not starting with a digit or -"));
    }
    Ok(())
}

/// A WireGuard public key: 44 standard base64 characters, padded, for exactly 32 bytes.
/// The decoder refuses non-zero trailing bits, so each key has one spelling and keys compare as text.
pub fn check_key(key: &str) -> Result<(), Refused> {
    match STANDARD.decode(key) {
        Ok(bytes) if key.len() == 44 && bytes.len() == 32 => Ok(()),
        _ => refuse(format!("public key {key:?} is not 44 base64 characters for 32 bytes")),
    }
}

/// Every name, address and key that has appeared in any table this host accepted.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Used {
    pub names: BTreeSet<String>,
    pub addresses: BTreeSet<Ipv4Addr>,
    pub keys: BTreeSet<String>,
}

impl Used {
    pub fn add(&mut self, table: &Table) {
        for (name, peer) in &table.peers {
            self.names.insert(name.clone());
            self.addresses.insert(peer.address);
            self.keys.insert(peer.public_key.clone());
        }
    }
}

/// Check `next` against the table before it. A row whose name was in `prev` keeps its address and
/// either keeps its key or brings one never seen (a rotation). Any other row is new: its name,
/// address and key must all be unseen. So no value ever moves to another name or comes back.
/// Grants are answers, so they can change only if what they answer changed.
pub fn check_history(prev: &Table, next: &Table, used: &Used) -> Result<(), Refused> {
    if prev.access.same_inputs(&next.access) && (prev.access.grants != next.access.grants || prev.access.opens != next.access.opens) {
        return refuse("the grants or opens changed but the policy, hosts, transports and nets did not");
    }
    for (name, peer) in &next.peers {
        match prev.peers.get(name) {
            Some(old) => {
                if peer.address != old.address {
                    return refuse(format!("peer {name}: address changed from {} to {}", old.address, peer.address));
                }
                if peer.public_key != old.public_key && used.keys.contains(&peer.public_key) {
                    return refuse(format!("peer {name}: new key {} has been used before", peer.public_key));
                }
            }
            None => {
                if used.names.contains(name) {
                    return refuse(format!("peer {name}: name has been used before"));
                }
                if used.addresses.contains(&peer.address) {
                    return refuse(format!("peer {name}: address {} has been used before", peer.address));
                }
                if used.keys.contains(&peer.public_key) {
                    return refuse(format!("peer {name}: key {} has been used before", peer.public_key));
                }
            }
        }
    }
    Ok(())
}

/// This host: its name in the table, its public key and, during a rotation, key.next's public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Me {
    pub name: String,
    pub key: String,
    pub next: Option<String>,
}

/// Which of this host's keys its row carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Own {
    Absent,
    Current,
    Next,
}

/// The host's own row may carry only its own key or its key.next.
pub fn check_own(table: &Table, me: &Me) -> Result<Own, Refused> {
    let Some(peer) = table.peers.get(&me.name) else {
        return Ok(Own::Absent);
    };
    if peer.public_key == me.key {
        Ok(Own::Current)
    } else if me.next.as_ref() == Some(&peer.public_key) {
        Ok(Own::Next)
    } else {
        refuse(format!("own row {}: key {} is neither this host's key nor its key.next", me.name, peer.public_key))
    }
}

/// The peer that owns `addr`. Valid only for connections that came in on the mesh interface,
/// where WireGuard accepts a source address only from the peer it belongs to.
pub fn peer_of(table: &Table, addr: Ipv4Addr) -> Option<&str> {
    table.peers.iter().find(|(_, p)| p.address == addr).map(|(name, _)| name.as_str())
}

/// Helpers for tests, here and in crates that use this one (feature `testkit`).
#[cfg(any(test, feature = "testkit"))]
// Some helpers serve only the tests here.
#[cfg_attr(not(test), allow(dead_code))]
pub mod tests {
    use super::*;

    pub fn mesh() -> Mesh {
        Mesh::new(Ipv4Addr::new(10, 0, 0, 0), 24).unwrap()
    }

    pub fn key(n: u8) -> String {
        STANDARD.encode([n; 32])
    }

    /// A row for `name` whose key, address and endpoint all derive from `n`.
    pub fn row(name: &str, n: u8) -> String {
        format!("[peer.{name}]\npublic_key = \"{}\"\naddress = \"10.0.0.{n}\"\nendpoint = \"192.0.2.{n}:51820\"\nkind = \"linux\"\n", key(n))
    }

    pub const ACCESS: &str = concat!(
        "[policy]\ncedar = \"permit(principal, action, resource);\\n\"\n",
        "[host.build1]\nusers = [\"_chrony\", \"root\"]\n",
        "[host.hub1]\nusers = [\"root\"]\n",
        "[transport.certs]\nhost = \"hub1\"\nport = 873\nmode = \"read\"\n",
        "[[grant]]\nfrom = \"build1\"\nuser = \"root\"\ntransport = \"certs\"\n",
    );

    fn parse_str(s: &str) -> Result<Table, Refused> {
        parse(s.as_bytes(), &mesh())
    }

    fn refused(s: &str, why: &str) {
        let e = parse_str(s).unwrap_err();
        assert!(e.0.contains(why), "{e} does not say {why:?}");
    }

    /// Canonical table text with these rows, put in name order.
    pub fn rows(rows: &[(&str, u8)]) -> String {
        let mut rows = rows.to_vec();
        rows.sort();
        rows.iter().map(|(n, k)| row(n, *k)).collect()
    }

    pub fn table(r: &[(&str, u8)]) -> Table {
        parse_str(&rows(r)).unwrap()
    }

    fn used(tables: &[&Table]) -> Used {
        let mut u = Used::default();
        tables.iter().for_each(|t| u.add(t));
        u
    }

    #[test]
    fn parses_a_good_table() {
        let t = parse_str(&format!("{}{}", row("build1", 17), row("hub1", 20))).unwrap();
        assert_eq!(t.peers.len(), 2);
        let a = &t.peers["build1"];
        assert_eq!(a.public_key, key(17));
        assert_eq!(a.address, Ipv4Addr::new(10, 0, 0, 17));
        assert_eq!(a.endpoint, "192.0.2.17:51820".parse().unwrap());
        assert_eq!(a.kind, Kind::Linux);
    }

    #[test]
    fn parses_windows_kind_and_an_empty_peer_table() {
        let t = parse_str(&row("desk1", 30).replace("linux", "windows")).unwrap();
        assert_eq!(t.peers["desk1"].kind, Kind::Windows);
        assert!(parse_str("[peer]\n").unwrap().peers.is_empty());
    }

    #[test]
    fn emit_gives_back_the_parsed_bytes() {
        let windows = row("desk1", 30).replace("linux", "windows");
        for text in [rows(&[("build1", 17), ("hub1", 20), ("desk1", 30)]), "[peer]\n".into(), windows] {
            assert_eq!(emit(&parse_str(&text).unwrap()), text);
        }
    }

    #[test]
    fn refuses_every_other_spelling_of_a_good_table() {
        let good = row("build1", 17);
        let k = key(17);
        let quoted = format!("\"{k}\"");
        let inline = format!("peer = {{ build1 = {{ public_key = {quoted}, address = \"10.0.0.17\", endpoint = \"192.0.2.17:51820\", kind = \"linux\" }} }}\n");
        let swapped = good.replace("address = \"10.0.0.17\"\nendpoint = \"192.0.2.17:51820\"", "endpoint = \"192.0.2.17:51820\"\naddress = \"10.0.0.17\"");
        let bad = [
            inline,
            good.replace("[peer.build1]", r#"[peer."\u0062uild1"]"#),
            good.replace("[peer.build1]", "[peer.\"build1\"]"),
            good.replace("[peer.build1]", "[peer.'build1']"),
            good.replace("[peer.build1]", "[peer . build1]"),
            good.replace(&quoted, &format!("'''{k}'''")),
            good.replace(&quoted, &format!("'{k}'")),
            good.replace("\"linux\"", r#""\u006cinux""#),
            good.replace(":51820", ":051820"),
            good.replace("public_key = ", "public_key="),
            format!("# the mesh\n{good}"),
            good.replace("kind = \"linux\"", "kind = \"linux\" # here"),
            format!("{good}\n"),
            format!("[peer]\n{good}"),
            good.replace('\n', "\r\n"),
            format!("{}{}", row("hub1", 20), row("build1", 17)),
            swapped,
            "peer = {}\n".into(),
        ];
        for b in bad {
            // Refused as non-canonical, so it got through every other check: only the spelling is wrong.
            refused(&b, "canonical");
        }
    }

    #[test]
    fn refuses_a_duplicate_name() {
        refused(&format!("{}{}", row("build1", 17), row("build1", 18)), "does not parse");
    }

    #[test]
    fn refuses_a_duplicate_key() {
        let second = row("hub1", 20).replace(&key(20), &key(17));
        refused(&format!("{}{second}", row("build1", 17)), "appears twice");
    }

    #[test]
    fn refuses_a_duplicate_address() {
        let second = row("hub1", 20).replace("10.0.0.20", "10.0.0.17");
        refused(&format!("{}{second}", row("build1", 17)), "appears twice");
    }

    #[test]
    fn refuses_unknown_fields() {
        refused(&format!("{}allowed_ips = \"0.0.0.0/0\"\n", row("build1", 17)), "does not parse at line 6");
        refused(&format!("version = 2\n{}", row("build1", 17)), "does not parse at line 1");
    }

    #[test]
    fn refuses_a_missing_field() {
        refused(&row("build1", 17).replace("kind = \"linux\"\n", ""), "does not parse");
        refused("", "does not parse");
    }

    #[test]
    fn a_parse_error_does_not_echo_the_input() {
        let e = parse_str("[peer.build1]\n\"\\u001b[2J\" = 1\n").unwrap_err().0;
        assert!(e.starts_with("table does not parse"), "{e}");
        assert!(!e.contains("u001b") && !e.contains('\u{1b}'), "{e}");
        assert!(e.bytes().all(|b| (b' '..=b'~').contains(&b)), "{e}");
    }

    #[test]
    fn refuses_addresses_outside_the_mesh_or_not_a_single_host() {
        for bad in ["10.1.0.17", "192.0.2.17", "10.0.0.0", "10.0.0.255"] {
            refused(&row("build1", 17).replace("10.0.0.17", bad), "not a host address");
        }
        for bad in ["10.0.0.17/32", "10.0.0.0/24", "10.0.0.017", "10.0.0", "::1", ""] {
            refused(&row("build1", 17).replace("10.0.0.17", bad), "does not parse");
        }
    }

    #[test]
    fn access_round_trips_in_its_one_spelling() {
        let text = rows(&[("build1", 17)]) + ACCESS;
        let t = parse_str(&text).unwrap();
        assert_eq!(emit(&t), text);
        assert_eq!(t.access().grants[0].transport, "certs");
        assert_eq!(t.access().cedar, "permit(principal, action, resource);\n");
        // The same with no rows at all.
        let text = format!("[peer]\n{ACCESS}");
        assert_eq!(emit(&parse_str(&text).unwrap()), text);
    }

    #[test]
    fn cedar_keeps_quotes_and_backslashes_through_emit() {
        let c = "permit(principal == User::\"a\\\\b\", action, resource);\\n";
        let text = format!("[peer]\n[policy]\ncedar = \"{}\"\n", c.replace('"', "\\\""));
        let t = parse_str(&text).unwrap();
        assert_eq!(emit(&t), text);
    }

    #[test]
    fn access_is_refused_in_any_other_spelling() {
        let base = rows(&[("build1", 17)]) + ACCESS;
        for (a, b) in [
            // A literal string for the same text.
            ("cedar = \"permit(principal, action, resource);\\n\"", "cedar = \"\"\"permit(principal, action, resource);\n\"\"\""),
            ("users = [\"_chrony\", \"root\"]", "users = [\"root\", \"_chrony\"]"),
            ("port = 873\nmode = \"read\"", "mode = \"read\"\nport = 873"),
        ] {
            assert!(base.contains(a), "{a}");
            refused(&base.replace(a, b), "canonical");
        }
    }

    #[test]
    fn access_refuses_what_a_host_can_check() {
        let base = rows(&[("build1", 17)]) + ACCESS;
        for (a, b, why) in [
            ("from = \"build1\"", "from = \"nowhere\"", "not declared"),
            ("user = \"root\"", "user = \"mallory\"", "not declared"),
            ("transport = \"certs\"", "transport = \"other\"", "not declared"),
            ("host = \"hub1\"", "host = \"nowhere\"", "not declared"),
            ("port = 873", "port = 8873", "below 1024"),
            ("port = 873", "port = 0", "port 0"),
            ("port = 873", "port = 70000", "does not parse"),
            ("mode = \"read\"", "mode = \"admin\"", "does not parse"),
            ("[\"_chrony\", \"root\"]", "[\"Root\", \"root\"]", "user"),
            ("[\"_chrony\", \"root\"]", "[\"1x\", \"root\"]", "user"),
            ("[transport.certs]", "[transport.Certs]", "peer name"),
            ("[host.hub1]", "[host.Hub1]", "peer name"),
            ("permit(", "permit\\u0007(", "printable"),
            ("permit(", "\\u202epermit(", "printable"),
            ("transport = \"certs\"\n", "transport = \"certs\"\nport = 22\n", "does not parse"),
        ] {
            assert!(base.contains(a), "{a}");
            refused(&base.replace(a, b), why);
        }
    }

    #[test]
    fn a_high_port_is_taken_only_to_a_windows_row() {
        let text = |kind: &str| {
            (rows(&[("build1", 17)]) + ACCESS).replace("kind = \"linux\"", &format!("kind = \"{kind}\"")).replace("host = \"hub1\"\nport = 873", "host = \"build1\"\nport = 8080")
        };
        assert!(parse_str(&text("windows")).is_ok());
        refused(&text("linux"), "below 1024");
    }

    #[test]
    fn one_port_holds_one_transport() {
        let second = "[transport.backup]\nhost = \"hub1\"\nport = 873\nmode = \"write\"\n";
        let text = (rows(&[("build1", 17)]) + ACCESS).replace("[transport.certs]", &format!("{second}[transport.certs]"));
        refused(&text, "has another transport");
    }

    #[test]
    fn grants_are_in_order_and_once() {
        let g = "[[grant]]\nfrom = \"build1\"\nuser = \"root\"\ntransport = \"certs\"\n";
        refused(&format!("{}{ACCESS}{g}", rows(&[("build1", 17)])), "in order");
    }

    /// ACCESS with a LAN net and two opens: one from the net, one from a peer's LAN address.
    pub const LAN: &str = concat!(
        "[net.lan]\ncidrs = [\"192.0.2.0/24\", \"2001:db8:0:1::/64\"]\niface = \"lan\"\n",
        "[[grant]]\nfrom = \"build1\"\nuser = \"root\"\ntransport = \"certs\"\n",
        "[[open]]\nhost = \"hub1\"\nport = 22\nproto = \"tcp\"\nfrom = \"build1\"\nwhy = \"ssh from build1\"\n",
        "[[open]]\nhost = \"hub1\"\nport = 443\nproto = \"tcp\"\nfrom = \"lan\"\nwhy = \"nginx: the browser\"\n",
    );

    fn lan_table() -> String {
        let grant = "[[grant]]\nfrom = \"build1\"\nuser = \"root\"\ntransport = \"certs\"\n";
        rows(&[("build1", 17)]) + &ACCESS.replace(grant, "") + LAN
    }

    #[test]
    fn nets_and_opens_round_trip_in_their_one_spelling() {
        let text = lan_table();
        let t = parse_str(&text).unwrap();
        assert_eq!(emit(&t), text);
        let lan = &t.access().nets["lan"];
        assert_eq!(lan.iface, "lan");
        assert_eq!(lan.cidrs[1].to_string(), "2001:db8:0:1::/64");
        assert_eq!(t.access().opens[1].proto, Proto::Tcp);
        // A peer named as a source is revoked by its row alone, as a grant's is.
        let gone = text.replace(&rows(&[("build1", 17)]), &rows(&[("hub1", 20)]));
        assert!(!gone.contains("[peer.build1]"));
        parse_str(&gone).unwrap();
        // Kernel interface names can have capitals.
        parse_str(&text.replace("iface = \"lan\"", "iface = \"enP4p65s0\"")).unwrap();
    }

    #[test]
    fn nets_and_opens_are_refused_in_any_other_spelling_or_out_of_bounds() {
        let base = lan_table();
        for (a, b, why) in [
            ("[\"192.0.2.0/24\", \"2001:db8:0:1::/64\"]", "[\"2001:db8:0:1::/64\", \"192.0.2.0/24\"]", "in order"),
            ("2001:db8:0:1::/64", "2001:DB8:0:1::/64", "canonical"),
            ("2001:db8:0:1::/64", "2001:db8:0:0001::/64", "canonical"),
            ("192.0.2.0/24", "192.0.2.1/24", "host bits"),
            ("192.0.2.0/24", "0.0.0.0/0", "host bits"),
            ("192.0.2.0/24", "192.0.2.0/33", "host bits"),
            ("192.0.2.0/24", "192.0.2.0", "host bits"),
            ("192.0.2.0/24", "10.0.0.0/16", "overlaps the mesh"),
            ("192.0.2.0/24", "10.0.0.5/32", "overlaps the mesh"),
            ("\"192.0.2.0/24\", \"2001", "\"192.0.0.0/16\", \"192.0.2.0/24\", \"2001", "overlap"),
            ("2001:db8:0:1::/64", "::ffff:192.0.2.0/120", "IPv4-mapped"),
            ("[\"192.0.2.0/24\", \"2001:db8:0:1::/64\"]", "[]", "one or more"),
            ("iface = \"lan\"", "iface = \"la n\"", "interface"),
            ("iface = \"lan\"", "iface = \"a-very-long-interface\"", "interface"),
            ("from = \"lan\"", "from = \"nowhere\"", "neither a net nor a declared host"),
            ("host = \"hub1\"\nport = 443", "host = \"nowhere\"\nport = 443", "not declared"),
            ("port = 443", "port = 0", "port 0"),
            ("proto = \"tcp\"\nfrom = \"lan\"", "proto = \"sctp\"\nfrom = \"lan\"", "does not parse"),
            ("why = \"nginx: the browser\"", "why = \"\"", "why must be"),
            ("why = \"nginx: the browser\"", "why = \"a\\\" + b\"", "why must be"),
            ("why = \"nginx: the browser\"", "why = \"\\u001b[2J\"", "why must be"),
            ("why = \"nginx: the browser\"", "why = \"caf\u{e9}\"", "why must be"),
        ] {
            assert!(base.contains(a), "{a}");
            refused(&base.replace(a, b), why);
        }
        let long = format!("why = \"{}\"", "x".repeat(121));
        refused(&base.replace("why = \"nginx: the browser\"", &long), "why must be");
        // A net named as a peer would make `from` mean two things.
        let named = base.replace("[net.lan]", "[net.build1]").replace("from = \"lan\"", "from = \"build1\"");
        refused(&named, "a host has that name");
    }

    #[test]
    fn opens_are_in_order_and_once() {
        let base = lan_table();
        let first = "[[open]]\nhost = \"hub1\"\nport = 22\nproto = \"tcp\"\nfrom = \"build1\"\nwhy = \"ssh from build1\"\n";
        refused(&format!("{base}{first}"), "in order");
        let again = first.replace("ssh from build1", "ssh again");
        refused(&base.replace(first, &format!("{again}{first}")), "appears twice");
    }

    #[test]
    fn opens_change_only_with_their_inputs() {
        let prev = parse_str(&lan_table()).unwrap();
        let next = parse_str(&lan_table().replace("port = 443", "port = 444")).unwrap();
        let e = check_history(&prev, &next, &used(&[&prev])).unwrap_err();
        assert!(e.0.contains("opens changed"), "{e}");
        let wider = lan_table().replace("port = 443", "port = 444").replace("\"192.0.2.0/24\", ", "\"192.0.0.0/16\", ");
        assert!(check_history(&prev, &parse_str(&wider).unwrap(), &used(&[&prev])).is_ok());
    }

    #[test]
    fn access_has_a_size_limit() {
        let big = "x".repeat(ACCESS_MAX);
        let text = format!("[peer]\n[policy]\ncedar = \"{big}\"\n");
        refused(&text, "over");
    }

    #[test]
    fn a_grant_to_a_host_with_no_row_is_inert_but_taken() {
        assert!(parse_str(&format!("[peer]\n{ACCESS}")).is_ok());
    }

    #[test]
    fn grants_change_only_with_their_inputs() {
        let with = parse_str(&(rows(&[("build1", 17)]) + ACCESS)).unwrap();
        let g = "[[grant]]\nfrom = \"build1\"\nuser = \"root\"\ntransport = \"certs\"\n";
        let without = parse_str(&(rows(&[("build1", 17)]) + &ACCESS.replace(g, ""))).unwrap();
        let e = check_history(&without, &with, &used(&[&without])).unwrap_err();
        assert!(e.0.contains("grants or opens changed"), "{e}");
        // Changing the policy may change them.
        let policy = (rows(&[("build1", 17)]) + ACCESS).replace("resource);", "resource);  ");
        let moved = parse_str(&policy).unwrap();
        assert!(check_history(&without, &moved, &used(&[&without])).is_ok());
    }

    #[test]
    fn refuses_bad_names() {
        for bad in ["Build1", "at_las", "\"at las\"", "\"\"", "\"build1.\"", &"a".repeat(33)] {
            refused(&row("build1", 17).replace("peer.build1", &format!("peer.{bad}")), "peer name");
        }
        assert!(parse_str(&row(&"a".repeat(32), 17)).is_ok());
        assert!(parse_str(&row("edge-4", 17)).is_ok());
    }

    #[test]
    fn refuses_bad_keys() {
        let k = key(17);
        let bad = [
            k.trim_end_matches('=').to_string(), // 43 characters, unpadded
            format!("{k}A"),                     // 45 characters
            STANDARD.encode([17u8; 31]),         // 31 bytes
            STANDARD.encode([17u8; 33]),         // 33 bytes
            format!("{}B=", &k[..42]),           // non-zero trailing bits
            k.replace('E', "-"),                 // URL-safe alphabet
            format!("{}!=", &k[..42]),           // not base64
        ];
        for b in bad {
            assert_ne!(b, k);
            refused(&row("build1", 17).replace(&k, &b), "not 44 base64");
        }
    }

    #[test]
    fn refuses_bad_endpoints() {
        for bad in ["192.0.2.17", "[::1]:51820", "host:51820", "192.0.2.17:65536", "192.0.2.017:51820"] {
            refused(&row("build1", 17).replace("192.0.2.17:51820", bad), "does not parse");
        }
        refused(&row("build1", 17).replace(":51820", ":0"), "port 0");
        for bad in ["0.0.0.0", "255.255.255.255", "224.0.0.1", "239.1.2.3", "10.0.0.20", "10.0.0.0", "10.0.0.255"] {
            refused(&row("build1", 17).replace("192.0.2.17", bad), "inside the mesh");
        }
        assert!(parse_str(&row("build1", 17).replace("192.0.2.17", "10.1.0.1")).is_ok());
    }

    #[test]
    fn refuses_bad_kinds() {
        for bad in ["Linux", "macos", ""] {
            refused(&row("build1", 17).replace("\"linux\"", &format!("\"{bad}\"")), "does not parse");
        }
    }

    #[test]
    fn refuses_bytes_that_are_not_utf8() {
        assert_eq!(parse(b"\xff", &mesh()).unwrap_err().0, "table is not UTF-8");
    }

    #[test]
    fn mesh_needs_an_aligned_range_with_hosts() {
        assert!(Mesh::new(Ipv4Addr::new(10, 0, 0, 1), 24).is_err());
        assert!(Mesh::new(Ipv4Addr::new(10, 0, 0, 0), 31).is_err());
        assert!(Mesh::new(Ipv4Addr::new(0, 0, 0, 0), 0).is_err());
        assert!(Mesh::new(Ipv4Addr::new(10, 0, 0, 0), 8).is_err());
        assert!(Mesh::new(Ipv4Addr::new(10, 0, 0, 0), 15).is_err());
        for public in [[11, 86, 0, 0], [172, 32, 0, 0], [172, 15, 0, 0], [192, 169, 0, 0], [100, 64, 0, 0]] {
            assert!(Mesh::new(Ipv4Addr::from(public), 24).is_err(), "took {public:?}");
        }
        for private in [[10, 0, 0, 0], [10, 255, 255, 0], [172, 16, 0, 0], [172, 31, 0, 0], [192, 168, 0, 0]] {
            assert!(Mesh::new(Ipv4Addr::from(private), 24).is_ok(), "refused {private:?}");
        }
        assert!(Mesh::new(Ipv4Addr::new(10, 0, 0, 0), 16).is_ok());
        assert!(Mesh::new(Ipv4Addr::new(10, 0, 0, 0), 30).is_ok());
    }

    #[test]
    fn history_allows_unchanged_rows_new_peers_and_removals() {
        let prev = table(&[("build1", 17), ("hub1", 20)]);
        let next = table(&[("build1", 17), ("web1", 30)]);
        check_history(&prev, &next, &used(&[&prev])).unwrap();
    }

    #[test]
    fn history_allows_a_rotation_to_an_unseen_key() {
        let prev = table(&[("build1", 17)]);
        let next = parse_str(&row("build1", 17).replace(&key(17), &key(99))).unwrap();
        check_history(&prev, &next, &used(&[&prev])).unwrap();
    }

    #[test]
    fn history_refuses_a_rotation_to_a_seen_key() {
        let old = table(&[("build1", 17), ("gone", 40)]);
        let prev = table(&[("build1", 17), ("hub1", 20)]);
        let u = used(&[&old, &prev]);
        for seen in [40, 20] {
            let next = parse_str(&row("build1", 17).replace(&key(17), &key(seen))).unwrap();
            let e = check_history(&prev, &next, &u).unwrap_err();
            assert!(e.0.contains("new key") && e.0.contains("used before"), "{e}");
        }
    }

    #[test]
    fn history_refuses_a_changed_address() {
        let prev = table(&[("build1", 17)]);
        let next = parse_str(&row("build1", 17).replace("10.0.0.17", "10.0.0.18")).unwrap();
        let e = check_history(&prev, &next, &used(&[&prev])).unwrap_err();
        assert!(e.0.contains("address changed"), "{e}");
    }

    #[test]
    fn history_refuses_a_returning_name_address_or_key() {
        let old = table(&[("gone", 40)]);
        let prev = table(&[("build1", 17)]);
        let u = used(&[&old, &prev]);
        let cases = [
            (row("gone", 41), "name has been used"),
            (row("new", 41).replace("10.0.0.41", "10.0.0.40"), "address 10.0.0.40 has been used"),
            (row("new", 41).replace(&key(41), &key(40)), "has been used"),
        ];
        for (extra, why) in cases {
            let next = parse_str(&format!("{}{extra}", row("build1", 17))).unwrap();
            let e = check_history(&prev, &next, &u).unwrap_err();
            assert!(e.0.contains(why), "{e} does not say {why:?}");
        }
    }

    #[test]
    fn history_refuses_a_value_moving_to_another_name() {
        let prev = table(&[("build1", 17), ("hub1", 20)]);
        let u = used(&[&prev]);
        let build1 = prev.peers["build1"].clone();
        let takes_address = Peer { public_key: key(50), ..build1.clone() };
        let takes_key = Peer { address: Ipv4Addr::new(10, 0, 0, 50), ..build1 };
        for thief in [takes_address, takes_key] {
            let mut next = table(&[("hub1", 20)]);
            next.peers.insert("thief".into(), thief);
            assert!(check_history(&prev, &next, &u).unwrap_err().0.contains("has been used"));
        }
    }

    fn me(next: Option<u8>) -> Me {
        Me { name: "build1".into(), key: key(17), next: next.map(key) }
    }

    #[test]
    fn own_row_carries_own_key_or_next() {
        let t = table(&[("build1", 17)]);
        assert_eq!(check_own(&t, &me(None)).unwrap(), Own::Current);
        assert_eq!(check_own(&t, &me(Some(99))).unwrap(), Own::Current);
        let rotated = parse_str(&row("build1", 17).replace(&key(17), &key(99))).unwrap();
        assert_eq!(check_own(&rotated, &me(Some(99))).unwrap(), Own::Next);
        assert_eq!(check_own(&table(&[("hub1", 20)]), &me(None)).unwrap(), Own::Absent);
    }

    #[test]
    fn own_row_refuses_another_key() {
        let t = parse_str(&row("build1", 17).replace(&key(17), &key(66))).unwrap();
        assert!(check_own(&t, &me(None)).unwrap_err().0.contains("neither"));
        assert!(check_own(&t, &me(Some(99))).unwrap_err().0.contains("neither"));
    }

    #[test]
    fn peer_of_names_the_owner_of_an_address() {
        let t = table(&[("build1", 17), ("hub1", 20)]);
        assert_eq!(peer_of(&t, Ipv4Addr::new(10, 0, 0, 20)), Some("hub1"));
        assert_eq!(peer_of(&t, Ipv4Addr::new(10, 0, 0, 17)), Some("build1"));
        assert_eq!(peer_of(&t, Ipv4Addr::new(10, 0, 0, 21)), None);
        assert_eq!(peer_of(&t, Ipv4Addr::new(192, 0, 2, 20)), None);
    }
}
