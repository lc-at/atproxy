// SPDX-License-Identifier: MIT
//! TCP relay logic: transparent proxy via HTTP CONNECT handshake.
//!
//! Recovers the original destination via `SO_ORIGINAL_DST`. If the destination
//! IP is in the [`ExcludeList`], the connection is relayed directly to the
//! origin (passthrough). Otherwise the connection is tunneled through the
//! upstream proxy via an HTTP CONNECT handshake.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::io::AsRawFd;
use std::sync::Arc;
use std::time::Duration;

use nix::sys::socket::{getsockopt, sockopt};
use tokio::io::{self, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tracing::{debug, info, warn};

use crate::dns::{NameMap, is_valid_hostname};
use crate::exclude::ExcludeList;
use crate::stats::Stats;

/// Timeout for outbound TCP connects (to upstream proxy or to a directly
/// passthrough destination). Linux's default SYN-retry schedule is ~130s on
/// Android, which is far too long to hold an atproxy task open for a single
/// dead destination — bound it explicitly.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Timeout for reading the upstream proxy's CONNECT response. Without this, a
/// proxy that accepts the TCP handshake but never sends data would leave the
/// relay task hung indefinitely.
const CONNECT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// Buffer cap for the CONNECT response. RFC 7230 §3.2.5 recommends servers
/// cap header field lengths; we treat a response exceeding this as malformed.
const CONNECT_RESPONSE_MAX: usize = 8192;

/// Recover the original destination address from a redirected socket.
///
/// Tries IPv4 `SO_ORIGINAL_DST` first; if that returns nothing (the socket
/// was redirected by ip6tables, not iptables), falls back to IPv6
/// `IP6T_SO_ORIGINAL_DST`. Returns the family-correct `SocketAddr`.
///
/// Returns `None` if neither sockopt succeeds — typically meaning the socket
/// was not redirected at all (e.g. someone connected to the listener
/// directly without going through the iptables OUTPUT chain).
pub fn get_original_dst(sock: &TcpStream) -> Option<SocketAddr> {
    if let Some(v4) = get_original_dst_v4(sock) {
        return Some(SocketAddr::V4(v4));
    }
    get_original_dst_v6(sock).map(SocketAddr::V6)
}

fn get_original_dst_v4(sock: &TcpStream) -> Option<std::net::SocketAddrV4> {
    let addr = getsockopt(sock, sockopt::OriginalDst).ok()?;
    let ip = Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
    let port = u16::from_be(addr.sin_port);
    Some(std::net::SocketAddrV4::new(ip, port))
}

fn get_original_dst_v6(sock: &TcpStream) -> Option<std::net::SocketAddrV6> {
    let addr = getsockopt(sock, sockopt::Ip6tOriginalDst).ok()?;
    let ip = Ipv6Addr::from(addr.sin6_addr.s6_addr);
    let port = u16::from_be(addr.sin6_port);
    // sin6_flowinfo and sin6_scope_id are preserved by the kernel for
    // redirected sockets but typically zero for global unicast destinations;
    // we keep them as-is for correctness.
    Some(std::net::SocketAddrV6::new(
        ip,
        port,
        u32::from_be(addr.sin6_flowinfo),
        u32::from_be(addr.sin6_scope_id),
    ))
}

/// Set a single integer socket option via libc `setsockopt`.
///
/// # Safety
/// Caller must ensure `fd` is a valid socket file descriptor.
unsafe fn set_sockopt_int(
    fd: libc::c_int,
    level: libc::c_int,
    optname: libc::c_int,
    val: libc::c_int,
) {
    unsafe {
        libc::setsockopt(
            fd,
            level,
            optname,
            (&raw const val).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
}

/// Set TCP keepalive parameters on a socket.
pub fn set_keepalive(sock: &TcpStream) {
    let fd = sock.as_raw_fd();
    unsafe {
        set_sockopt_int(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1);
        set_sockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_KEEPIDLE, 30);
        set_sockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, 10);
        set_sockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_KEEPCNT, 3);
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

/// Parse the HTTP status code from the first line of a response header.
///
/// Accepts both `HTTP/1.x 200 Reason` and the (technically RFC-non-compliant
/// but encountered in the wild) `HTTP/1.x 200` form without a reason phrase.
/// Returns `None` on malformed input.
fn parse_status_code(header: &str) -> Option<u16> {
    let first_line = header.split("\r\n").next()?;
    let mut parts = first_line.split_whitespace();
    parts.next()?; // HTTP/1.x
    parts.next()?.parse().ok()
}

/// Perform the HTTP CONNECT handshake with the upstream proxy.
///
/// The CONNECT request line uses `authority` verbatim: either `host:port`
/// (the app's DNS name — so the *proxy* resolves it) or a bracketed IPv6
/// literal (`[2001:db8::1]:443`).
///
/// Bounded by [`CONNECT_HANDSHAKE_TIMEOUT`]: if the proxy accepts the TCP
/// connection but does not send a complete response within 15s, the handshake
/// is aborted so the relay task doesn't hang indefinitely.
async fn connect_handshake(proxy: &mut TcpStream, authority: &str) -> io::Result<Vec<u8>> {
    let req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
    proxy.write_all(req.as_bytes()).await?;

    let mut buf = vec![0u8; CONNECT_RESPONSE_MAX];
    let mut total = 0;

    let read_fut = async {
        loop {
            if total >= buf.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "CONNECT response too large",
                ));
            }
            let n = proxy.read(&mut buf[total..]).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "proxy EOF during CONNECT",
                ));
            }
            total += n;

            if let Some(hdr_end) = find_header_end(&buf[..total]) {
                let header = std::str::from_utf8(&buf[..hdr_end])
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 response"))?;

                let code = parse_status_code(header).unwrap_or(0);
                if code != 200 {
                    warn!(
                        authority = %authority,
                        status_code = code,
                        response = header.lines().next().unwrap_or(""),
                        "proxy rejected CONNECT"
                    );
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        "proxy rejected CONNECT",
                    ));
                }

                return Ok(buf[hdr_end..total].to_vec());
            }
        }
    };

    match timeout(CONNECT_HANDSHAKE_TIMEOUT, read_fut).await {
        Ok(inner) => inner,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "proxy CONNECT response timed out",
        )),
    }
}

/// Format a `SocketAddr` for the CONNECT request-line.
///
/// - IPv4 → `1.2.3.4:443`
/// - IPv6 → `[2001:db8::1]:443`
///
/// RFC 7231 §4.3.6 + RFC 3986 §3.2.2: host:port with IPv6 in brackets.
fn format_target_for_connect(addr: SocketAddr) -> String {
    match addr {
        SocketAddr::V4(v4) => format!("{}:{}", v4.ip(), v4.port()),
        SocketAddr::V6(v6) => format!("[{}]:{}", v6.ip(), v6.port()),
    }
}

/// CONNECT authority for a redirected destination: the app's DNS name when
/// atproxy answered the lookup (so the upstream proxy resolves it — DNS is
/// offloaded), else the IP literal.
///
/// Returns `None` for an unsafe name (defense in depth: DNS ingress already
/// rejects those). The caller must fail the connection instead of dialing the
/// fake IP directly, which would loop back into the REDIRECT rules.
fn connect_authority(orig_dst: SocketAddr, names: &NameMap) -> Option<String> {
    match names.name_for(orig_dst.ip()) {
        Some(name) if is_valid_hostname(&name) => Some(format!("{name}:{}", orig_dst.port())),
        Some(name) => {
            warn!(
                name = %name,
                ip = %orig_dst.ip(),
                "unsafe name in fake-IP map; refusing CONNECT"
            );
            None
        }
        None => Some(format_target_for_connect(orig_dst)),
    }
}

/// Handle a single client connection: recover original destination, then
/// either relay directly (if excluded) or establish a CONNECT tunnel.
pub async fn handle(
    client: TcpStream,
    proxy_addr: SocketAddr,
    listen_port: u16,
    stats: Arc<Stats>,
    excludes: Arc<ExcludeList>,
    names: Arc<NameMap>,
) {
    stats.conn_open();
    match relay_inner(client, proxy_addr, listen_port, &stats, &excludes, &names).await {
        Ok(()) => stats.conn_close(true),
        Err(e) => {
            debug!(error = %e, "connection ended with error");
            stats.conn_close(false);
        }
    }
}

async fn relay_inner(
    client: TcpStream,
    proxy_addr: SocketAddr,
    listen_port: u16,
    stats: &Stats,
    excludes: &ExcludeList,
    names: &NameMap,
) -> io::Result<()> {
    let orig_dst = get_original_dst(&client)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "SO_ORIGINAL_DST failed"))?;

    // A direct (non-redirected) connection to atproxy's own listen port —
    // a readiness probe or a feedback loop. Its "original destination" is the
    // listener itself; relaying it upstream invites the proxy to dial right
    // back into this listener forever.
    if is_self_probe(orig_dst, listen_port) {
        debug!(?orig_dst, "dropping direct connection to the listener");
        return Ok(());
    }

    // Names atproxy answered in DNS always go to the proxy as CONNECT
    // name:port — that is the whole point — even when the (fake) IP falls in
    // an --exclude range (e.g. loopback).
    let named = names.name_for(orig_dst.ip()).is_some();

    if !named && excludes.contains(orig_dst.ip()) {
        debug!(
            ip = %orig_dst.ip(),
            port = orig_dst.port(),
            "destination excluded; direct passthrough"
        );
        return relay_direct(client, orig_dst, stats).await;
    }

    debug!(
        ip = %orig_dst.ip(),
        port = orig_dst.port(),
        "original destination recovered"
    );

    let Some(authority) = connect_authority(orig_dst, names) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unsafe name in fake-IP map",
        ));
    };
    relay_via_proxy(client, proxy_addr, orig_dst, &authority, stats).await
}

/// Whether `orig_dst` is atproxy's own loopback listen port (i.e. the client
/// connected straight to the listener instead of being redirected).
pub(crate) fn is_self_probe(orig_dst: SocketAddr, listen_port: u16) -> bool {
    if orig_dst.port() != listen_port {
        return false;
    }
    match orig_dst.ip() {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

/// Relay directly to the destination, bypassing the upstream proxy.
async fn relay_direct(client: TcpStream, target: SocketAddr, stats: &Stats) -> io::Result<()> {
    client.set_nodelay(true)?;
    set_keepalive(&client);

    let upstream = timeout(CONNECT_TIMEOUT, TcpStream::connect(target))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "direct connect timed out"))??;
    upstream.set_nodelay(true)?;
    set_keepalive(&upstream);

    info!(
        ip = %target.ip(),
        port = target.port(),
        "direct passthrough (excluded from proxy)"
    );

    copy_both(client, upstream, stats).await
}

/// Establish a CONNECT tunnel through the upstream proxy and relay.
async fn relay_via_proxy(
    mut client: TcpStream,
    proxy_addr: SocketAddr,
    orig_dst: SocketAddr,
    authority: &str,
    stats: &Stats,
) -> io::Result<()> {
    client.set_nodelay(true)?;
    set_keepalive(&client);

    let mut proxy = timeout(CONNECT_TIMEOUT, TcpStream::connect(proxy_addr))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "proxy connect timed out"))??;
    proxy.set_nodelay(true)?;
    set_keepalive(&proxy);

    let early_data = connect_handshake(&mut proxy, authority).await?;

    info!(
        ip = %orig_dst.ip(),
        port = orig_dst.port(),
        authority,
        "tunnel established"
    );

    if !early_data.is_empty() {
        // The proxy pipelined some tunneled data right after its 200 response.
        // Forward it to the client before entering the bidirectional copy.
        client.write_all(&early_data).await?;
    }

    copy_both(client, proxy, stats).await
}

/// Bidirectional copy between two streams.
///
/// A clean EOF on one side shuts down the other side's write half and keeps
/// the opposite direction running. The first I/O error cancels the other
/// direction and is returned — never silently swallowed. Byte counters are
/// updated per direction as soon as that direction completes.
async fn copy_both<A, B>(a: A, b: B, stats: &Stats) -> io::Result<()>
where
    A: io::AsyncRead + io::AsyncWrite + Unpin,
    B: io::AsyncRead + io::AsyncWrite + Unpin,
{
    let (mut ar, mut aw) = io::split(a);
    let (mut br, mut bw) = io::split(b);

    let up = async {
        let r = io::copy(&mut ar, &mut bw).await;
        let _ = bw.shutdown().await;
        if let Ok(n) = r {
            stats.add_up(n);
        }
        r
    };
    let down = async {
        let r = io::copy(&mut br, &mut aw).await;
        let _ = aw.shutdown().await;
        if let Ok(n) = r {
            stats.add_down(n);
        }
        r
    };

    tokio::try_join!(up, down)?;
    Ok(())
}

/// Parse a `host:port` string into its components.
///
/// Handles IPv4 (`1.2.3.4:80`), bracketed IPv6 (`[::1]:80`), and hostnames
/// (`proxy.example.com:80`). The caller (main) requires an IP literal and
/// rejects hostnames outright — atproxy never resolves DNS names itself.
pub fn parse_host_port(s: &str) -> Option<(String, u16)> {
    let colon = s.rfind(':')?;
    let host = s[..colon].to_string();
    let port: u16 = s[colon + 1..].parse().ok()?;
    if host.is_empty() || port == 0 {
        return None;
    }
    Some((host, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---------- parse_host_port ----------

    #[test]
    fn test_parse_host_port() {
        assert_eq!(
            parse_host_port("192.168.1.1:8080"),
            Some(("192.168.1.1".into(), 8080))
        );
        assert_eq!(parse_host_port("bad"), None);
        assert_eq!(parse_host_port(":8080"), None);
        assert_eq!(parse_host_port("host:"), None);
        assert_eq!(parse_host_port("host:0"), None);
        assert_eq!(parse_host_port("host:999999"), None);
    }

    #[test]
    fn test_parse_host_port_hostname() {
        assert_eq!(
            parse_host_port("proxy.example.com:8080"),
            Some(("proxy.example.com".into(), 8080))
        );
        assert_eq!(
            parse_host_port("localhost:3128"),
            Some(("localhost".into(), 3128))
        );
    }

    #[test]
    fn test_parse_host_port_bracketed_ipv6() {
        assert_eq!(parse_host_port("[::1]:8080"), Some(("[::1]".into(), 8080)));
    }

    // ---------- format_target_for_connect ----------

    #[test]
    fn test_format_target_v4() {
        let addr: SocketAddr = "1.2.3.4:80".parse().unwrap();
        assert_eq!(format_target_for_connect(addr), "1.2.3.4:80");
    }

    #[test]
    fn test_format_target_v6_bracketed() {
        let addr: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        assert_eq!(format_target_for_connect(addr), "[2001:db8::1]:443");
    }

    #[test]
    fn test_format_target_loopback_v6() {
        let addr: SocketAddr = "[::1]:8080".parse().unwrap();
        assert_eq!(format_target_for_connect(addr), "[::1]:8080");
    }

    // ---------- find_header_end ----------

    #[test]
    fn test_find_header_end() {
        let hdr = b"HTTP/1.1 200 OK\r\n\r\n";
        assert_eq!(find_header_end(hdr), Some(hdr.len()));
        let with_body = b"HTTP/1.1 200 OK\r\n\r\ndata";
        assert_eq!(find_header_end(with_body), Some(19));
        assert_eq!(find_header_end(b"partial"), None);
    }

    // ---------- parse_status_code ----------
    //
    // Regression coverage for the previous `header.contains(" 200 ")` check
    // which would reject `HTTP/1.1 200\r\n\r\n` (no reason phrase) and
    // accidentally accept any header containing the literal " 200 ".

    #[test]
    fn test_parse_status_code_ok_with_reason() {
        assert_eq!(parse_status_code("HTTP/1.1 200 OK\r\n"), Some(200));
        assert_eq!(
            parse_status_code("HTTP/1.0 200 Connection Established\r\n"),
            Some(200)
        );
    }

    #[test]
    fn test_parse_status_code_ok_no_reason() {
        // Trailing space + CRLF (reason phrase empty but SP present)
        assert_eq!(parse_status_code("HTTP/1.1 200 \r\n"), Some(200));
        // No reason, no trailing space — RFC-non-compliant but seen in the wild.
        assert_eq!(parse_status_code("HTTP/1.1 200\r\n"), Some(200));
    }

    #[test]
    fn test_parse_status_code_non_200() {
        assert_eq!(
            parse_status_code("HTTP/1.1 407 Proxy Authentication Required\r\n"),
            Some(407)
        );
        assert_eq!(parse_status_code("HTTP/1.1 502 Bad Gateway\r\n"), Some(502));
        assert_eq!(parse_status_code("HTTP/1.1 503\r\n"), Some(503));
    }

    #[test]
    fn test_parse_status_code_malformed() {
        assert_eq!(parse_status_code(""), None);
        assert_eq!(parse_status_code("garbage"), None);
        assert_eq!(parse_status_code("HTTP/1.1\r\n"), None);
        assert_eq!(parse_status_code("HTTP/1.1 abc\r\n"), None);
    }

    #[test]
    fn test_parse_status_code_no_false_positive_on_substring() {
        // The old `header.contains(" 200 ")` would match this header that
        // mentions " 200 " in a header field but is not a 200 response.
        let header = "HTTP/1.1 418 I'm a teapot\r\nX-Note: see RFC 200 too\r\n\r\n";
        assert_eq!(parse_status_code(header), Some(418));
    }

    // ---------- connect_authority ----------

    #[test]
    fn connect_authority_uses_name_for_faked_destinations() {
        let names = NameMap::new();
        let fake = names.fake_for("proxy-side.test").unwrap();
        let dst = SocketAddr::new(fake, 443);
        assert_eq!(
            connect_authority(dst, &names),
            Some("proxy-side.test:443".to_string())
        );
    }

    #[test]
    fn connect_authority_falls_back_to_ip_literals() {
        let names = NameMap::new();
        let v4: SocketAddr = "1.2.3.4:8443".parse().unwrap();
        assert_eq!(
            connect_authority(v4, &names),
            Some("1.2.3.4:8443".to_string())
        );
        let v6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        assert_eq!(
            connect_authority(v6, &names),
            Some("[2001:db8::1]:443".to_string())
        );
    }

    #[test]
    fn connect_authority_refuses_unsafe_names() {
        // Defense in depth: even if an unsafe name reached the map, it must
        // never be interpolated into the CONNECT request line.
        let names = NameMap::new();
        let evil: std::net::IpAddr = "127.1.9.9".parse().unwrap();
        names.force_name("evil\r\nX-Injected: 1", evil);
        let dst = SocketAddr::new(evil, 443);
        assert_eq!(connect_authority(dst, &names), None);
    }

    // ---------- is_self_probe ----------

    #[test]
    fn self_probe_detects_direct_listener_connections() {
        let v4: SocketAddr = "127.0.0.1:15280".parse().unwrap();
        assert!(is_self_probe(v4, 15280));
        let v4_any: SocketAddr = "127.1.2.3:15280".parse().unwrap();
        assert!(is_self_probe(v4_any, 15280));
        let v6: SocketAddr = "[::1]:15280".parse().unwrap();
        assert!(is_self_probe(v6, 15280));
        let mapped: SocketAddr = "[::ffff:127.0.0.1]:15280".parse().unwrap();
        assert!(is_self_probe(mapped, 15280));
    }

    #[test]
    fn self_probe_ignores_real_destinations() {
        // Redirected traffic to a remote host that happens to use the same
        // port number must still be proxied.
        let remote: SocketAddr = "1.2.3.4:15280".parse().unwrap();
        assert!(!is_self_probe(remote, 15280));
        // A loopback destination on a different port is a real service.
        let other: SocketAddr = "127.0.0.1:80".parse().unwrap();
        assert!(!is_self_probe(other, 15280));
    }

    // ---------- copy_both ----------

    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    /// Stream whose reads always fail.
    struct Boom;

    impl AsyncRead for Boom {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::Error::other("boom")))
        }
    }

    impl AsyncWrite for Boom {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn copy_both_relays_both_directions_and_counts_bytes() {
        let stats = std::sync::Arc::new(Stats::new());
        let (c1, c2) = tokio::io::duplex(4096);
        let (u1, u2) = tokio::io::duplex(4096);
        let stats_for_task = std::sync::Arc::clone(&stats);
        let relay = tokio::spawn(async move { copy_both(c2, u2, &stats_for_task).await });

        let (mut c1, mut u1) = (c1, u1);
        let payload = vec![7u8; 3000];
        c1.write_all(&payload).await.unwrap();
        let mut got = vec![0u8; 3000];
        u1.read_exact(&mut got).await.unwrap();
        assert_eq!(got, payload);
        u1.write_all(&payload).await.unwrap();
        c1.read_exact(&mut got).await.unwrap();
        assert_eq!(got, payload);

        // Clean half-close from the upstream side: client can still send.
        u1.shutdown().await.unwrap();
        let tail = b"tail";
        c1.write_all(tail).await.unwrap();
        let mut tail_got = [0u8; 4];
        u1.read_exact(&mut tail_got).await.unwrap();
        assert_eq!(&tail_got, tail);
        c1.shutdown().await.unwrap();

        relay.await.unwrap().unwrap();
        assert_eq!(stats.bytes_up_kb(), 2, "3000 + 4 bytes upstream");
        assert_eq!(stats.bytes_down_kb(), 2, "3000 bytes downstream");
        assert_eq!(stats.failed(), 0);
    }

    #[tokio::test]
    async fn copy_both_propagates_errors_instead_of_swallowing_them() {
        let stats = Stats::new();
        let (client, _silent_peer) = tokio::io::duplex(64);
        let res = copy_both(client, Boom, &stats).await;
        assert!(res.is_err(), "data-phase errors must not be swallowed");
    }

    #[tokio::test]
    async fn copy_both_error_fails_promptly_despite_idle_peer() {
        // A read error on one side while the other side is idle must return
        // promptly with Err instead of hanging on the silent side forever.
        let stats = Stats::new();
        let (dying, _silent_peer) = tokio::io::duplex(64);
        let res = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            copy_both(dying, Boom, &stats),
        )
        .await;
        assert!(matches!(res, Ok(Err(_))), "must fail fast on the error");
    }
}
