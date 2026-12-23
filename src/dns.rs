// SPDX-License-Identifier: MIT
//! DNS interception for `--dns` / `--strict` / `--resolve`.
//!
//! Redirected UDP port-53 queries land on atproxy's listener. Each datagram is
//! handled independently and *always* gets exactly one answer, so no request
//! is ever missed:
//!
//! 1. The question name matches a `--resolve NAME=IP` override → a synthetic
//!    A/AAAA answer (or NODATA for a family/type mismatch) is returned
//!    immediately. This is how a name whose DNS view says NXDOMAIN still
//!    resolves for the app.
//! 2. Otherwise the query is relayed verbatim to the DNS server the app
//!    asked (recovered from the REDIRECT via `IP_RECVORIGDSTADDR`) and the
//!    response is relayed back byte-for-byte — NXDOMAIN and every other rcode
//!    included, never swallowed. Caveat: upstream Linux builds that cmsg from
//!    the post-DNAT headers (`ip_hdr`/`udp_hdr`), so for REDIRECTed UDP it
//!    reports atproxy's own listener instead of the app's resolver. Such
//!    values are rejected (they would loop the query back into this socket);
//!    the query then falls into step 3.
//! 3. Upstream timeout / no original destination → SERVFAIL, so the app gets
//!    an answer instead of hanging and retransmitting.
//!
//! Only wire-format parsing needed for question extraction and answer
//! synthesis lives here; the DNS message is otherwise opaque and forwarded
//! untouched.

use std::collections::HashMap;
use std::io::{IoSliceMut, Result as IoResult};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::AsRawFd;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use nix::sys::socket::{
    ControlMessageOwned, MsgFlags, SockaddrIn, SockaddrIn6, SockaddrStorage, getsockopt, recvmsg,
    setsockopt, sockopt,
};
use tokio::net::UdpSocket;
use tokio::time::timeout;
use tracing::{debug, info, warn};

/// Upstream query budget before SERVFAIL. Android stub resolvers retransmit
/// quickly; answering after their own retries have given up is pointless.
/// ponytail: fixed budget, no retries/parallel servers — add when flaky
/// upstreams matter.
pub const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(5);

/// TTL for synthetic `--resolve` answers.
const TTL: u32 = 60;
/// The DNS port. The iptables REDIRECT rule matches `--dport 53` only, so a
/// genuine pre-NAT destination always carries this port.
const DNS_PORT: u16 = 53;
const QTYPE_A: u16 = 1;
const QTYPE_AAAA: u16 = 28;
const CLASS_IN: u16 = 1;

/// Base network of the fake-IP pool. `iptables` redirects this range to the
/// TCP listener, so the rule and the allocator must share it.
pub(crate) const FAKE_IP_BASE: Ipv4Addr = Ipv4Addr::new(127, 1, 0, 0);
/// Prefix length of the fake-IP pool (`127.1.0.0/16`).
pub(crate) const FAKE_IP_PREFIX: u8 = 16;

/// Static name → IP overrides from `--resolve`.
pub struct Overrides {
    map: HashMap<String, IpAddr>,
}

impl Overrides {
    /// Parse `NAME=IP` entries. Names are compared case-insensitively with a
    /// single trailing dot ignored (both `Example.COM` and `example.com.`
    /// address the same name).
    pub fn from_strs<'a, I: IntoIterator<Item = &'a str>>(iter: I) -> Result<Self, String> {
        let mut map = HashMap::new();
        for entry in iter {
            let (name, ip) = entry
                .split_once('=')
                .ok_or_else(|| format!("expected NAME=IP, got {entry:?}"))?;
            let name = normalize_name(name);
            if !is_valid_hostname(&name) {
                return Err(format!("bad name in {entry:?}"));
            }
            let ip: IpAddr = ip
                .parse()
                .map_err(|_| format!("bad IP in {entry:?}: {ip:?}"))?;
            map.insert(name, ip);
        }
        Ok(Self { map })
    }

    /// Look up an override by (possibly cased/qualified) query name.
    pub fn get(&self, name: &str) -> Option<&IpAddr> {
        self.map.get(&normalize_name(name))
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

/// Canonical comparison form: trimmed, one trailing dot dropped, lowercased.
fn normalize_name(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Whether `name` is a plain ASCII hostname that is safe both as a DNS name
/// and inside the raw HTTP `CONNECT` request line of the upstream proxy.
///
/// Names flow from app-supplied DNS queries into `CONNECT {name}:{port}`, so
/// anything outside `[alnum, '-', '_', '.']` is refused: CR/LF here would be
/// HTTP request injection, and `:`, `/`, spaces and control bytes have no
/// business in a DNS name. Normal label rules apply (1–63 bytes per label,
/// 1–253 total).
pub(crate) fn is_valid_hostname(name: &str) -> bool {
    if name.is_empty() || name.len() > 253 {
        return false;
    }
    name.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}

/// Fake-IP name map: DNS answers with synthetic addresses from
/// `127.1.0.0/16`, and the TCP relay turns the connection back into
/// `CONNECT name:port` so the upstream HTTP proxy does the real resolution.
/// This is how resolution gets offloaded — atproxy itself never resolves.
pub struct NameMap {
    inner: RwLock<NameMapInner>,
}

struct NameMapInner {
    to_name: HashMap<IpAddr, String>,
    to_ip: HashMap<String, IpAddr>,
    next: u16,
}

impl NameMap {
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(NameMapInner {
                to_name: HashMap::new(),
                to_ip: HashMap::new(),
                next: 1,
            }),
        }
    }

    /// Fake IP for `name`, allocated once and stable across queries.
    /// Loopback range: already routed, so the app's connect() succeeds and
    /// hits the REDIRECT rules without any extra route plumbing.
    ///
    /// Returns `None` for an invalid name or when the 127.1.0.0/16 pool is
    /// exhausted. Live mappings are never overwritten: after wrap-around,
    /// already-taken addresses are skipped.
    pub fn fake_for(&self, name: &str) -> Option<IpAddr> {
        let name = normalize_name(name);
        if !is_valid_hostname(&name) {
            return None;
        }
        let mut g = self.inner.write().unwrap();
        if let Some(ip) = g.to_ip.get(&name) {
            return Some(*ip);
        }
        for _ in 0..u16::MAX {
            let n = g.next;
            g.next = g.next.wrapping_add(1).max(1);
            let ip = IpAddr::V4(Ipv4Addr::from(u32::from(FAKE_IP_BASE) | u32::from(n)));
            if let std::collections::hash_map::Entry::Vacant(slot) = g.to_name.entry(ip) {
                slot.insert(name.clone());
                g.to_ip.insert(name, ip);
                return Some(ip);
            }
        }
        None
    }

    /// Name behind a destination IP, when the address came from a fake-IP
    /// answer (or, transitively, anything atproxy answered for).
    pub fn name_for(&self, ip: IpAddr) -> Option<String> {
        self.inner.read().unwrap().to_name.get(&ip).cloned()
    }

    /// Test-only: insert a raw name mapping, bypassing validation.
    #[cfg(test)]
    pub(crate) fn force_name(&self, name: &str, ip: IpAddr) {
        let mut g = self.inner.write().unwrap();
        g.to_name.insert(ip, name.to_string());
    }
}

impl Default for NameMap {
    fn default() -> Self {
        Self::new()
    }
}

/// The single question a query asks, plus the offset just past it.
pub struct Question {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
    /// End of the question section (header + name + type + class).
    pub end: usize,
}

/// Extract the question from a query with exactly one uncompressed question.
/// Returns `None` for anything else (multi-question, compressed name,
/// truncated, not a query) — the caller then forwards the datagram untouched.
pub fn parse_question(buf: &[u8]) -> Option<Question> {
    if buf.len() < 12 || buf[2] & 0x80 != 0 {
        return None; // too short, or a response
    }
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]);
    if qdcount != 1 {
        return None;
    }
    let mut labels = Vec::new();
    let mut i = 12;
    loop {
        let len = *buf.get(i)? as usize;
        if len == 0 {
            i += 1;
            break;
        }
        if len > 63 {
            return None; // compression pointer or corrupt length
        }
        labels.push(String::from_utf8(buf.get(i + 1..i + 1 + len)?.to_vec()).ok()?);
        i += 1 + len;
    }
    let qtype = u16::from_be_bytes([*buf.get(i)?, *buf.get(i + 1)?]);
    let qclass = u16::from_be_bytes([*buf.get(i + 2)?, *buf.get(i + 3)?]);
    Some(Question {
        name: labels.join("."),
        qtype,
        qclass,
        end: i + 4,
    })
}

/// Build a synthetic answer for an overridden name: A record for a v4
/// override on an A query, AAAA for v6/AAAA, and NODATA (NOERROR, empty) for
/// any other query type or family mismatch — always a valid answer.
pub fn override_response(query: &[u8], q: &Question, ip: IpAddr) -> Option<Vec<u8>> {
    let (rtype, rdata): (u16, Vec<u8>) = match (q.qtype, ip) {
        (QTYPE_A, IpAddr::V4(v4)) => (QTYPE_A, v4.octets().to_vec()),
        (QTYPE_AAAA, IpAddr::V6(v6)) => (QTYPE_AAAA, v6.octets().to_vec()),
        _ => (0, Vec::new()), // NODATA
    };
    let ancount: u16 = if rdata.is_empty() { 0 } else { 1 };

    let mut resp = Vec::with_capacity(q.end + 32);
    resp.extend_from_slice(&query[..2]); // ID
    resp.extend_from_slice(&response_flags(query, 0).to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    resp.extend_from_slice(&ancount.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT (drop query EDNS)
    resp.extend_from_slice(&query[12..q.end]); // question verbatim (keeps 0x20 casing)
    if ancount == 1 {
        resp.extend_from_slice(&[0xC0, 0x0C]); // pointer to the question name
        resp.extend_from_slice(&rtype.to_be_bytes());
        resp.extend_from_slice(&CLASS_IN.to_be_bytes());
        resp.extend_from_slice(&TTL.to_be_bytes());
        resp.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        resp.extend_from_slice(&rdata);
    }
    Some(resp)
}

/// Build a SERVFAIL reply, echoing the question when its end is known
/// (`qend` > 12). Always answers — the request is never left hanging.
pub fn servfail(query: &[u8], qend: usize) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None; // not enough to echo an ID and header
    }
    let qend = qend.clamp(12, query.len());
    let has_question = qend > 12;
    let mut resp = Vec::with_capacity(qend);
    resp.extend_from_slice(&query[..2]); // ID
    resp.extend_from_slice(&response_flags(query, 2).to_be_bytes());
    resp.extend_from_slice(&u16::from(has_question).to_be_bytes()); // QDCOUNT
    resp.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    if has_question {
        resp.extend_from_slice(&query[12..qend]);
    }
    Some(resp)
}

/// Response flags: QR + RA, rcode set, opcode/RD/CD copied from the query.
fn response_flags(query: &[u8], rcode: u16) -> u16 {
    let qflags = if query.len() >= 4 {
        u16::from_be_bytes([query[2], query[3]])
    } else {
        0
    };
    0x8080 | (qflags & 0x7910) | (rcode & 0x000F)
}

/// rcode of a response datagram, if it is long enough to have one.
fn response_rcode(resp: &[u8]) -> Option<u16> {
    if resp.len() >= 4 {
        Some(u16::from_be_bytes([resp[2], resp[3]]) & 0x000F)
    } else {
        None
    }
}

/// Handle one intercepted query: answer it exactly once on `listener`.
///
/// `orig_dst` is the DNS server the app asked (from the REDIRECT); `budget` is
/// the upstream wait before SERVFAIL.
pub async fn handle_query(
    listener: &UdpSocket,
    client: SocketAddr,
    orig_dst: Option<SocketAddr>,
    query: &[u8],
    overrides: &Overrides,
    names: &NameMap,
    budget: Duration,
) {
    // Too short for a DNS header: nothing sensible can be parsed or echoed
    // back, so drop it instead of indexing blindly.
    if query.len() < 12 {
        debug!(
            len = query.len(),
            "dropping DNS datagram shorter than a header"
        );
        return;
    }
    let question = parse_question(query);

    // Invalid hostnames never get synthetic answers: a name that cannot be
    // echoed safely into the proxy's CONNECT line must not reach `NameMap`.
    if let Some(q) = question
        .as_ref()
        .filter(|q| q.qclass == CLASS_IN && is_valid_hostname(&q.name))
    {
        // 1. Static override wins immediately: a real pinned IP, and the
        // connection will go straight to it.
        if let Some(ip) = overrides.get(&q.name) {
            let resp = override_response(query, q, *ip);
            info!(name = %q.name, %ip, "DNS override answered");
            send(listener, client, resp).await;
            return;
        }
        // 2. Address lookups are never resolved on-device: answer a fake IP
        // and let the upstream proxy resolve the name inside CONNECT.
        match q.qtype {
            QTYPE_A => {
                match names.fake_for(&q.name) {
                    Some(fake) => {
                        let resp = override_response(query, q, fake);
                        info!(name = %q.name, fake = %fake, "DNS fake-IP answer; resolution offloaded to proxy");
                        send(listener, client, resp).await;
                    }
                    None => {
                        warn!(name = %q.name, "fake-IP pool exhausted; answering SERVFAIL");
                        send(listener, client, servfail(query, q.end)).await;
                    }
                }
                return;
            }
            QTYPE_AAAA => {
                // No fake IPv6 range; NODATA steers apps to the faked A.
                // (A v4 target against an AAAA question yields NODATA.)
                let resp = override_response(query, q, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
                debug!(name = %q.name, "DNS AAAA NODATA (A is faked)");
                send(listener, client, resp).await;
                return;
            }
            _ => {} // non-address qtypes fall through to upstream DNS
        }
    }

    // 3. Non-address qtypes (TXT, MX, ...) can't be offloaded to a CONNECT
    // proxy: relay to the queried server, NXDOMAIN and all, verbatim.
    debug!(?orig_dst, "relaying non-address query upstream");
    let response = match orig_dst {
        Some(server) => match forward_once(server, query, budget).await {
            Ok(resp) => {
                if response_rcode(&resp) == Some(3) {
                    info!(
                        %server,
                        name = question.as_ref().map(|q| q.name.as_str()),
                        "NXDOMAIN relayed"
                    );
                } else {
                    debug!(%server, name = question.as_ref().map(|q| q.name.as_str()), "DNS relayed");
                }
                Some(resp)
            }
            Err(e) => {
                warn!(%server, error = %e, "DNS upstream failed; answering SERVFAIL");
                servfail(query, question.as_ref().map_or(0, |q| q.end))
            }
        },
        None => {
            warn!("DNS query without original destination; answering SERVFAIL");
            servfail(query, question.as_ref().map_or(0, |q| q.end))
        }
    };

    // Every request gets exactly one answer.
    send(listener, client, response).await;
}

async fn send(listener: &UdpSocket, client: SocketAddr, resp: Option<Vec<u8>>) {
    if let Some(resp) = resp
        && let Err(e) = listener.send_to(&resp, client).await
    {
        warn!(%client, error = %e, "failed to send DNS response");
    }
}

/// Forward one query to `server` and return the matching response.
///
/// The socket is *connected* to `server`, so the kernel drops datagrams from
/// any other source (off-path spoof). Responses with a foreign ID or without
/// the QR bit are ignored, not relayed. `budget` bounds the whole exchange
/// against the real clock; ignored datagrams cost no extra time.
async fn forward_once(server: SocketAddr, query: &[u8], budget: Duration) -> IoResult<Vec<u8>> {
    if query.len() < 12 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "query too short",
        ));
    }
    let bind: SocketAddr = if server.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    };
    let sock = UdpSocket::bind(bind).await?;
    sock.connect(server).await?;
    sock.send(query).await?;
    debug!(%server, "query sent upstream");

    let exchange = async {
        let mut buf = vec![0u8; 65535];
        loop {
            let n = sock.recv(&mut buf).await?;
            if n >= 12 && buf[..2] == query[..2] && buf[2] & 0x80 != 0 {
                buf.truncate(n);
                return Ok(buf);
            }
            debug!("ignoring DNS datagram with wrong ID or QR bit");
        }
    };

    match timeout(budget, exchange).await {
        Ok(inner) => inner,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "upstream timeout",
        )),
    }
}

/// Ask the kernel to report each datagram's pre-REDIRECT destination.
/// Call once on the bound listener before [`serve`].
pub fn prepare(sock: &UdpSocket) -> IoResult<()> {
    if sock.local_addr()?.is_ipv6() {
        setsockopt(sock, sockopt::Ipv6OrigDstAddr, &true)
            .map_err(|e| std::io::Error::other(format!("IPV6_RECVORIGDSTADDR: {e}")))?;
        // IPv4-mapped datagrams only exist on a dual-stack socket, and report
        // their destination via the IPv4 option. Some kernels refuse that
        // option on an AF_INET6 socket — those still work for IPv6 and for
        // synthetic answers, so warn instead of failing startup.
        let v6_only = getsockopt(sock, sockopt::Ipv6V6Only).unwrap_or(false);
        if !v6_only && let Err(e) = setsockopt(sock, sockopt::Ipv4OrigDstAddr, &true) {
            warn!(
                error = %e,
                "IPv4 original-destination recovery unavailable on the IPv6 DNS \
                 socket; relayed IPv4 DNS queries may get SERVFAIL"
            );
        }
    } else {
        // IPv4-only socket (the documented fallback): the IPv6 option would
        // fail with ENOPROTOOPT and must not block startup.
        setsockopt(sock, sockopt::Ipv4OrigDstAddr, &true)
            .map_err(|e| std::io::Error::other(format!("IP_RECVORIGDSTADDR: {e}")))?;
    }
    Ok(())
}

/// Serve intercepted DNS on an already-bound (and [`prepare`]d) UDP socket,
/// one task per query so a slow upstream cannot head-of-line block others.
pub async fn serve(
    sock: UdpSocket,
    overrides: Arc<Overrides>,
    names: Arc<NameMap>,
) -> IoResult<()> {
    let sock = Arc::new(sock);
    loop {
        let (query, client, orig_dst) = recv_query(&sock).await?;
        debug!(%client, ?orig_dst, len = query.len(), "DNS datagram received");
        // Reject a self-referential "original destination": some kernels
        // report the post-DNAT local address (this listener) instead of the
        // pre-NAT resolver, and forwarding to it would loop the query straight
        // back into this socket forever. Genuine values have port 53.
        let local_port = sock.local_addr().map(|a| a.port()).unwrap_or(0);
        let raw = orig_dst;
        let orig_dst =
            raw.filter(|d| d.port() == DNS_PORT && !crate::relay::is_self_probe(*d, local_port));
        if raw.is_some() && orig_dst.is_none() {
            warn!(
                local_port,
                orig_dst = ?raw,
                "rejecting non-53 or self-referential original destination from cmsg"
            );
        }
        let listener = Arc::clone(&sock);
        let overrides = Arc::clone(&overrides);
        let names = Arc::clone(&names);
        tokio::spawn(async move {
            handle_query(
                &listener,
                client,
                orig_dst,
                &query,
                &overrides,
                &names,
                UPSTREAM_TIMEOUT,
            )
            .await;
        });
    }
}

/// Receive one datagram with its source address and (when REDIRECTed) the
/// original destination DNS server.
async fn recv_query(sock: &UdpSocket) -> IoResult<(Vec<u8>, SocketAddr, Option<SocketAddr>)> {
    let mut buf = vec![0u8; 65535];
    let mut cbuf = vec![0u8; 64]; // room for one sockaddr_in6 cmsg
    loop {
        sock.readable().await?;
        let received = sock.try_io(tokio::io::Interest::READABLE, || {
            let (n, client, orig_dst) = {
                let mut iov = [IoSliceMut::new(&mut buf)];
                let msg = recvmsg::<SockaddrStorage>(
                    sock.as_raw_fd(),
                    &mut iov,
                    Some(&mut cbuf),
                    MsgFlags::empty(),
                )
                .map_err(nix_to_io)?;
                let client = msg.address.and_then(sockaddr_to_std).ok_or_else(|| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, "no source")
                })?;
                let orig_dst = msg.cmsgs().ok().and_then(|it| {
                    let cands: Vec<SocketAddr> = it.filter_map(orig_dst_from_cmsg).collect();
                    // Some kernels report the post-DNAT local address in one
                    // cmsg and the true pre-NAT destination in another. A
                    // genuine REDIRECTed query always has port 53 (the rule
                    // matches `--dport 53`), so prefer that candidate.
                    cands
                        .iter()
                        .find(|d| d.port() == DNS_PORT)
                        .or_else(|| cands.first())
                        .copied()
                });
                (msg.bytes, client, orig_dst)
            };
            Ok((buf[..n].to_vec(), client, orig_dst))
        });
        match received {
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            other => return other,
        }
    }
}

fn nix_to_io(e: nix::errno::Errno) -> std::io::Error {
    std::io::Error::from_raw_os_error(e as i32)
}

fn sockaddr_to_std(addr: SockaddrStorage) -> Option<SocketAddr> {
    if let Some(sin) = addr.as_sockaddr_in() {
        Some(SocketAddr::V4(SocketAddrV4::new(sin.ip(), sin.port())))
    } else {
        addr.as_sockaddr_in6().map(|sin6| {
            SocketAddr::V6(SocketAddrV6::new(
                sin6.ip(),
                sin6.port(),
                sin6.flowinfo(),
                sin6.scope_id(),
            ))
        })
    }
}

fn orig_dst_from_cmsg(cm: ControlMessageOwned) -> Option<SocketAddr> {
    match cm {
        ControlMessageOwned::Ipv4OrigDstAddr(sin) => {
            let sin = SockaddrIn::from(sin);
            Some(SocketAddr::V4(SocketAddrV4::new(sin.ip(), sin.port())))
        }
        ControlMessageOwned::Ipv6OrigDstAddr(sin6) => {
            let sin6 = SockaddrIn6::from(sin6);
            Some(SocketAddr::V6(SocketAddrV6::new(
                sin6.ip(),
                sin6.port(),
                sin6.flowinfo(),
                sin6.scope_id(),
            )))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;
    use tokio::net::UdpSocket;

    /// Query for `over.test` IN with ID 0x1234 and DNS-0x20 casing on.
    fn query_for(qtype: u16) -> Vec<u8> {
        let mut q = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        q.extend_from_slice(b"\x04OvEr\x04TeSt\x00");
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&[0x00, 0x01]);
        q
    }

    fn query() -> Vec<u8> {
        query_for(QTYPE_A)
    }

    #[test]
    fn parse_question_reads_name_type_class() {
        let q = parse_question(&query()).unwrap();
        assert_eq!(q.name, "OvEr.TeSt");
        assert_eq!(q.qtype, 1);
        assert_eq!(q.qclass, 1);
        assert_eq!(q.end, query().len());
    }

    #[test]
    fn parse_question_rejects_unsupported_shapes() {
        let mut multi = query();
        multi[5] = 2; // QDCOUNT = 2
        assert!(parse_question(&multi).is_none());
        let mut response = query();
        response[2] = 0x81; // QR set
        assert!(parse_question(&response).is_none());
        assert!(parse_question(&query()[..11]).is_none());
        let mut ptr = query();
        ptr[12] = 0xC0; // compression pointer in the question name
        assert!(parse_question(&ptr).is_none());
    }

    #[test]
    fn override_response_a_record() {
        let q = query();
        let question = parse_question(&q).unwrap();
        let resp = override_response(&q, &question, "10.1.2.3".parse().unwrap()).unwrap();
        assert_eq!(&resp[..2], &[0x12, 0x34]); // ID
        assert_eq!(u16::from_be_bytes([resp[2], resp[3]]), 0x8180); // QR|RD|RA
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 1); // ANCOUNT
        assert_eq!(&resp[question.end..question.end + 2], &[0xC0, 0x0C]);
        assert_eq!(&resp[resp.len() - 4..], &[10, 1, 2, 3]);
        // Question echoed byte-for-byte despite 0x20 casing.
        assert_eq!(&resp[12..question.end], &q[12..question.end]);
    }

    #[test]
    fn override_response_aaaa_record() {
        let mut q = query();
        let qn = q.len();
        q[qn - 4] = 0x00;
        q[qn - 3] = 28; // AAAA question (QTYPE sits two bytes before QCLASS)
        let question = parse_question(&q).unwrap();
        let resp = override_response(&q, &question, "2001:db8::1".parse().unwrap()).unwrap();
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 1);
        assert_eq!(&resp[resp.len() - 16..], &{
            let mut a = [0u8; 16];
            a[0] = 0x20;
            a[1] = 0x01;
            a[2] = 0x0d;
            a[3] = 0xb8;
            a[15] = 1;
            a
        });
    }

    #[test]
    fn override_response_nodata_on_family_mismatch() {
        let q = query(); // A question
        let question = parse_question(&q).unwrap();
        let resp = override_response(&q, &question, "2001:db8::1".parse().unwrap()).unwrap();
        assert_eq!(u16::from_be_bytes([resp[2], resp[3]]) & 0xF, 0); // NOERROR
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 0); // NODATA
    }

    #[test]
    fn servfail_answers_with_matching_id() {
        let q = query();
        let question = parse_question(&q).unwrap();
        let resp = servfail(&q, question.end).unwrap();
        assert_eq!(&resp[..2], &[0x12, 0x34]);
        assert_eq!(u16::from_be_bytes([resp[2], resp[3]]) & 0xF, 2);
        assert!(servfail(&[0x01], 0).is_none());
    }

    #[test]
    fn overrides_parse_and_normalize() {
        let o = Overrides::from_strs(["Example.COM.=1.2.3.4", "b.test=2001:db8::2"]).unwrap();
        assert_eq!(
            o.get("example.com").unwrap(),
            &"1.2.3.4".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            o.get("B.test.").unwrap(),
            &"2001:db8::2".parse::<IpAddr>().unwrap()
        );
        assert!(o.get("other.test").is_none());
        assert!(Overrides::from_strs(["no-equals"]).is_err());
        assert!(Overrides::from_strs(["=1.2.3.4"]).is_err());
        assert!(Overrides::from_strs(["a.test=garbage"]).is_err());
    }

    /// Fake upstream DNS server. `reply: None` = stays silent (dead server).
    async fn fake_upstream(reply: Option<Vec<u8>>) -> SocketAddr {
        let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = s.local_addr().unwrap();
        if let Some(reply) = reply {
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                if let Ok((_, from)) = s.recv_from(&mut buf).await {
                    let _ = s.send_to(&reply, from).await;
                }
            });
        }
        addr
    }

    /// Run one `handle_query` for `q` and return what the client received
    /// (or `None` on silence — which itself fails "no request is missed").
    async fn ask(
        q: Vec<u8>,
        server: Option<SocketAddr>,
        overrides: &Overrides,
        names: &NameMap,
    ) -> Option<Vec<u8>> {
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let listener = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        handle_query(
            &listener,
            client.local_addr().unwrap(),
            server,
            &q,
            overrides,
            names,
            Duration::from_millis(200),
        )
        .await;
        let mut buf = [0u8; 512];
        let (n, _) = timeout(Duration::from_millis(500), client.recv_from(&mut buf))
            .await
            .ok()?
            .ok()?;
        Some(buf[..n].to_vec())
    }

    fn no_overrides() -> Overrides {
        Overrides::from_strs([]).unwrap()
    }

    #[test]
    fn name_map_allocates_stable_fake_ips() {
        let names = NameMap::new();
        let a = names.fake_for("Fake.Test.").unwrap();
        let b = names.fake_for("fake.test").unwrap();
        assert_eq!(a, b, "same name must map to the same fake IP");
        match a {
            IpAddr::V4(v4) => {
                assert_eq!(&v4.octets()[..2], &[127, 1], "fake range is 127.1.0.0/16")
            }
            _ => panic!("fake IP must be v4"),
        }
        assert_eq!(names.name_for(a).as_deref(), Some("fake.test"));
        assert!(names.name_for("10.0.0.1".parse().unwrap()).is_none());
    }

    #[test]
    fn hostname_validation_accepts_real_names() {
        for ok in [
            "over.test",
            "OvEr.TeSt",
            "a-b_c.example",
            "xn--bcher-kva.example",
            "1.2.3.4",
            "localhost",
        ] {
            assert!(is_valid_hostname(ok), "should accept {ok:?}");
        }
    }

    #[test]
    fn hostname_validation_rejects_injection_and_bad_shapes() {
        for bad in [
            "evil\r\nX-Injected: 1",
            "evil\r",
            "evil\n",
            "evil name",
            "evil:name",
            "evil/name",
            "evil;name",
            "evil\"name",
            "evil\0name",
            "café",
            "",
            ".",
            "a..b",
            ".leading",
            "trailing.",
        ] {
            assert!(!is_valid_hostname(bad), "should reject {bad:?}");
        }
        let long_label = "a".repeat(64);
        assert!(!is_valid_hostname(&long_label));
        let ok_label = "a".repeat(63);
        assert!(is_valid_hostname(&ok_label));
        let long_name = format!("{ok_label}.{ok_label}.{ok_label}.{}", "b".repeat(62));
        assert!(!is_valid_hostname(&long_name), "{} bytes", long_name.len());
    }

    #[test]
    fn overrides_reject_unsafe_names() {
        assert!(Overrides::from_strs(["evil\r\nX: 1=1.2.3.4"]).is_err());
        assert!(Overrides::from_strs(["evil name=1.2.3.4"]).is_err());
        assert!(Overrides::from_strs(["evil:name=1.2.3.4"]).is_err());
        assert!(Overrides::from_strs(["=1.2.3.4"]).is_err());
    }

    #[test]
    fn fake_for_rejects_unsafe_names() {
        let names = NameMap::new();
        assert!(names.fake_for("evil\r\nX: 1").is_none());
        assert!(names.fake_for("evil name").is_none());
    }

    #[test]
    fn fake_ip_allocator_skips_taken_ips() {
        let names = NameMap::new();
        let first = names.fake_for("a.test").unwrap();
        // Pre-occupy the next IP in the allocator's sequence.
        let taken = IpAddr::V4(Ipv4Addr::new(127, 1, 0, 2));
        names.force_name("taken.test", taken);
        let second = names.fake_for("b.test").unwrap();
        assert_ne!(second, taken, "allocator must skip live mappings");
        assert_eq!(names.name_for(taken).as_deref(), Some("taken.test"));
        assert_eq!(names.name_for(second).as_deref(), Some("b.test"));
        assert_ne!(first, second);
    }

    #[test]
    fn fake_ip_allocator_wraps_past_taken_ip() {
        let names = NameMap::new();
        let taken = IpAddr::V4(Ipv4Addr::new(127, 1, 255, 255));
        names.force_name("taken.test", taken);
        names.inner.write().unwrap().next = u16::MAX;
        let ip = names.fake_for("wrap.test").unwrap();
        assert_eq!(ip, IpAddr::V4(Ipv4Addr::new(127, 1, 0, 1)));
        assert_eq!(names.name_for(taken).as_deref(), Some("taken.test"));
    }

    #[test]
    fn fake_ip_exhaustion_returns_none_without_overwrite() {
        let names = NameMap::new();
        {
            let mut g = names.inner.write().unwrap();
            for n in 1..=u16::MAX {
                let ip = IpAddr::V4(Ipv4Addr::new(127, 1, (n >> 8) as u8, (n & 0xff) as u8));
                g.to_name.insert(ip, format!("reserved-{n}"));
            }
        }
        assert!(names.fake_for("late.test").is_none(), "pool is full");
        assert!(
            !names.inner.read().unwrap().to_ip.contains_key("late.test"),
            "exhaustion must not insert mappings"
        );
        // The pre-occupied mapping survives.
        let one = IpAddr::V4(Ipv4Addr::new(127, 1, 0, 1));
        assert_eq!(names.name_for(one).as_deref(), Some("reserved-1"));
    }

    #[tokio::test]
    async fn exhausted_pool_answers_servfail() {
        let names = NameMap::new();
        {
            let mut g = names.inner.write().unwrap();
            for n in 1..=u16::MAX {
                let ip = IpAddr::V4(Ipv4Addr::new(127, 1, (n >> 8) as u8, (n & 0xff) as u8));
                g.to_name.insert(ip, format!("reserved-{n}"));
            }
        }
        let resp = ask(query(), None, &no_overrides(), &names).await.unwrap();
        assert_eq!(u16::from_be_bytes([resp[2], resp[3]]) & 0xF, 2, "SERVFAIL");
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 0, "no answer");
    }

    #[tokio::test]
    async fn unsafe_name_gets_no_fake_answer() {
        // A query name with CR/LF must never reach NameMap or produce a fake
        // answer — it would otherwise be echoed into the proxy CONNECT line.
        let mut q = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let label = b"evil\r\nX-Injected: 1";
        q.push(label.len() as u8);
        q.extend_from_slice(label);
        q.push(0);
        q.extend_from_slice(&QTYPE_A.to_be_bytes());
        q.push(0);
        q.push(1);

        let names = NameMap::new();
        let resp = ask(q, None, &no_overrides(), &names).await.unwrap();
        assert_eq!(
            u16::from_be_bytes([resp[2], resp[3]]) & 0xF,
            2,
            "unsafe name must not get a synthetic answer (SERVFAIL expected)"
        );
        assert_eq!(
            u16::from_be_bytes([resp[6], resp[7]]),
            0,
            "no answer record"
        );
        assert!(
            names.inner.read().unwrap().to_ip.is_empty(),
            "unsafe name must not be inserted into NameMap"
        );
    }

    #[tokio::test]
    async fn short_queries_get_no_answer_and_do_not_panic() {
        for q in [&[][..], &[0x12], &[0x12, 0x34], &[0u8; 11]] {
            let resp = ask(q.to_vec(), None, &no_overrides(), &NameMap::new()).await;
            assert!(resp.is_none(), "short query must not be answered: {q:?}");
        }
    }

    #[tokio::test]
    async fn override_answered_without_upstream() {
        let o = Overrides::from_strs(["over.test=10.1.2.3"]).unwrap();
        let resp = ask(
            query(),
            Some(fake_upstream(None).await),
            &o,
            &NameMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(&resp[resp.len() - 4..], &[10, 1, 2, 3]);
    }

    #[tokio::test]
    async fn a_query_gets_fake_ip_without_any_resolution() {
        // No upstream at all: the A answer is synthetic and registered so the
        // TCP relay can turn the connection into CONNECT over.test:port.
        let names = NameMap::new();
        let resp = ask(query(), None, &no_overrides(), &names).await.unwrap();
        assert_eq!(u16::from_be_bytes([resp[2], resp[3]]) & 0xF, 0);
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 1);
        let fake = IpAddr::V4(Ipv4Addr::new(
            resp[resp.len() - 4],
            resp[resp.len() - 3],
            resp[resp.len() - 2],
            resp[resp.len() - 1],
        ));
        assert_eq!(names.name_for(fake).as_deref(), Some("over.test"));
        // Repeat query: same fake IP.
        let resp2 = ask(query(), None, &no_overrides(), &names).await.unwrap();
        assert_eq!(&resp2[resp2.len() - 4..], &resp[resp.len() - 4..]);
    }

    #[tokio::test]
    async fn aaaa_gets_nodata_so_apps_fall_back_to_faked_a() {
        let names = NameMap::new();
        let resp = ask(query_for(QTYPE_AAAA), None, &no_overrides(), &names)
            .await
            .unwrap();
        assert_eq!(u16::from_be_bytes([resp[2], resp[3]]) & 0xF, 0, "NOERROR");
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 0, "NODATA");
    }

    #[tokio::test]
    async fn other_qtype_nxdomain_relayed_verbatim() {
        // TXT cannot be offloaded to a CONNECT proxy: it goes to the real
        // DNS server and NXDOMAIN passes through byte-for-byte.
        let mut nxd = query_for(16);
        nxd[2] = 0x81;
        nxd[3] = 0x83; // QR + NXDOMAIN
        let resp = ask(
            query_for(16),
            Some(fake_upstream(Some(nxd.clone())).await),
            &no_overrides(),
            &NameMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(resp, nxd, "NXDOMAIN must pass through byte-for-byte");
    }

    #[tokio::test]
    async fn other_qtype_upstream_timeout_gets_servfail() {
        // Upstream exists but never replies.
        let resp = ask(
            query_for(16),
            Some(fake_upstream(None).await),
            &no_overrides(),
            &NameMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(u16::from_be_bytes([resp[2], resp[3]]) & 0xF, 2);
    }

    #[tokio::test]
    async fn non_address_query_without_orig_dst_gets_servfail() {
        let resp = ask(query_for(16), None, &no_overrides(), &NameMap::new())
            .await
            .unwrap();
        assert_eq!(u16::from_be_bytes([resp[2], resp[3]]) & 0xF, 2);
    }

    /// A reply with the query's ID but sent from a different source must not
    /// be relayed; the real server's reply wins.
    #[tokio::test]
    async fn forward_once_ignores_spoofed_source() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let mut real = query();
        real[2] = 0x81;
        real[3] = 0x83; // QR + NXDOMAIN
        let mut spoof = real.clone();
        spoof[3] = 0x80; // QR + NOERROR — distinguishable from `real`

        let server_task = tokio::spawn({
            let real = real.clone();
            let spoof = spoof.clone();
            async move {
                let mut buf = [0u8; 512];
                let (_, from) = server.recv_from(&mut buf).await.unwrap();
                // Off-path style: right ID, wrong source port.
                let attacker = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                attacker.send_to(&spoof, from).await.unwrap();
                tokio::time::sleep(Duration::from_millis(150)).await;
                server.send_to(&real, from).await.unwrap();
            }
        });

        let resp = forward_once(addr, &query(), Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(resp, real, "only the real server's reply must be relayed");
        server_task.await.unwrap();
    }

    /// Wrong-ID datagrams cost no budget: a burst of junk immediately before
    /// the real reply must not cause a timeout (the old fixed 250 ms-per-packet
    /// deduction did exactly that).
    #[tokio::test]
    async fn forward_once_ignores_junk_without_burning_budget() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let mut real = query();
        real[2] = 0x81;
        real[3] = 0x83; // QR + NXDOMAIN

        let server_task = tokio::spawn({
            let real = real.clone();
            async move {
                let mut buf = [0u8; 512];
                let (_, from) = server.recv_from(&mut buf).await.unwrap();
                for _ in 0..8 {
                    let mut junk = real.clone();
                    junk[0] ^= 0xff; // wrong ID
                    server.send_to(&junk, from).await.unwrap();
                }
                server.send_to(&real, from).await.unwrap();
            }
        });

        let resp = forward_once(addr, &query(), Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(resp, real, "junk must not consume the timeout budget");
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn forward_once_rejects_short_queries() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let err = forward_once(
            server.local_addr().unwrap(),
            &[0x12],
            Duration::from_millis(50),
        )
        .await
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[tokio::test]
    async fn prepare_accepts_ipv4_udp_socket() {
        // Regression: the IPv6 option must not be required here — on an
        // IPv4-only socket it fails with ENOPROTOOPT and used to abort
        // startup of the documented fallback path.
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        assert!(prepare(&sock).is_ok());
    }

    #[tokio::test]
    async fn prepare_accepts_ipv6_udp_socket() {
        let Ok(sock) = UdpSocket::bind("[::1]:0").await else {
            eprintln!("skipping: IPv6 unavailable");
            return;
        };
        assert!(prepare(&sock).is_ok());
    }

    /// The cmsg original-destination path, testable without iptables: for a
    /// non-redirected datagram the "original destination" is the local address
    /// the client sent to. REDIRECTed datagrams must report their pre-NAT
    /// address the same way — a wrong value would forward queries to the
    /// wrong place (or straight back into this listener).
    #[tokio::test]
    async fn recv_query_reports_original_destination() {
        let norm = |s: SocketAddr| match s.ip() {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(s.ip()),
            ip => ip,
        };
        // (listener bind, client bind). The dual-stack + IPv4 client case is
        // the production shape of the DNS listener.
        let cases: [(&str, &str); 3] = [
            ("127.0.0.1:0", "127.0.0.1:0"),
            ("[::]:0", "127.0.0.1:0"),
            ("[::]:0", "[::1]:0"),
        ];
        for (bind, client_bind) in cases {
            let Ok(listener) = UdpSocket::bind(bind).await else {
                eprintln!("skipping {bind}: unavailable");
                continue;
            };
            if prepare(&listener).is_err() {
                eprintln!("skipping {bind}: prepare failed");
                continue;
            }
            let port = listener.local_addr().unwrap().port();
            let dest: SocketAddr = if client_bind.starts_with('[') {
                (Ipv6Addr::LOCALHOST, port).into()
            } else {
                (Ipv4Addr::LOCALHOST, port).into()
            };
            let Ok(client) = UdpSocket::bind(client_bind).await else {
                eprintln!("skipping {bind}: client {client_bind} unavailable");
                continue;
            };
            if client.send_to(b"\x12\x34\x01\x00", dest).await.is_err() {
                eprintln!("skipping {bind} -> {dest}: send unavailable");
                continue;
            }
            let got = tokio::time::timeout(Duration::from_secs(2), recv_query(&listener))
                .await
                .expect("recv_query timed out")
                .unwrap()
                .2;
            assert!(
                got.is_some_and(|d| d.port() == dest.port() && norm(d) == norm(dest)),
                "bind {bind}, sent to {dest}: got orig_dst {got:?}"
            );
        }
    }
}
