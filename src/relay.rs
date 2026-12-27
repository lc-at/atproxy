// SPDX-License-Identifier: MIT
//! TCP relay logic: transparent proxy via HTTP CONNECT handshake.
//!
//! Recovers the original destination via `SO_ORIGINAL_DST`. If the destination
//! IP is in the [`ExcludeList`], the connection is relayed directly to the
//! origin (passthrough). Otherwise the connection is tunneled through the
//! upstream proxy via an HTTP CONNECT handshake.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::io::AsRawFd;
use std::sync::Arc;
use std::time::Duration;

use nix::sys::socket::{getsockopt, sockopt};
use tokio::io::{self, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tracing::{debug, error, info, warn};

use crate::exclude::ExcludeList;
use crate::stats::Stats;
use crate::upstream::Upstream;

/// Timeout for outbound TCP connects (to upstream proxy or to a directly
/// passthrough destination). Linux's default SYN-retry schedule is ~130s on
/// Android, which is far too long to hold an atproxy task open for a single
/// dead destination — bound it explicitly.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Pause after a failed accept().
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

/// Recover the original destination address from a redirected socket.
///
/// Tries IPv4 `SO_ORIGINAL_DST` first; if that returns nothing (the socket
/// was redirected by ip6tables, not iptables), falls back to IPv6
/// `IP6T_SO_ORIGINAL_DST`. Returns the family-correct `SocketAddr`.
///
/// Returns `None` if neither sockopt succeeds — typically meaning the socket
/// was not redirected at all (e.g. someone connected to the listener
/// directly without going through the iptables OUTPUT chain).
fn get_original_dst(sock: &TcpStream) -> Option<SocketAddr> {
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
fn set_keepalive(sock: &TcpStream) {
    let fd = sock.as_raw_fd();
    unsafe {
        set_sockopt_int(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1);
        set_sockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_KEEPIDLE, 30);
        set_sockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, 10);
        set_sockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_KEEPCNT, 3);
    }
}

/// Everything a connection needs, shared by all relay tasks.
pub struct Relay {
    pub upstream: Upstream,
    pub excludes: ExcludeList,
    pub stats: Stats,
}

impl Relay {
    /// Accept and relay connections forever.
    pub async fn serve(self: Arc<Self>, listener: TcpListener) {
        loop {
            match listener.accept().await {
                Ok((client, _)) => {
                    tokio::spawn(Arc::clone(&self).handle(client));
                }
                Err(e) => {
                    // Usually EMFILE: back off instead of spinning until
                    // other connections release their descriptors.
                    error!(error = %e, "accept error");
                    tokio::time::sleep(ACCEPT_BACKOFF).await;
                }
            }
        }
    }

    async fn handle(self: Arc<Self>, client: TcpStream) {
        self.stats.conn_open();
        let result = self.relay(client).await;
        match &result {
            Ok(()) => {}
            // Peers aborting an established connection is everyday business.
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe
                ) =>
            {
                debug!(error = %e, "connection aborted");
            }
            Err(e) => warn!(error = %e, "connection failed"),
        }
        self.stats.conn_close(result.is_ok());
    }

    /// Recover the original destination, then either relay directly (if
    /// excluded) or tunnel through the upstream proxy.
    async fn relay(&self, client: TcpStream) -> io::Result<()> {
        let orig_dst = get_original_dst(&client)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "SO_ORIGINAL_DST failed"))?;

        // Not redirected: somebody connected to the listener itself. Relaying
        // that would make the proxy dial right back into this listener.
        if orig_dst == client.local_addr()? {
            debug!(%orig_dst, "dropping direct connection to the listener");
            return Ok(());
        }

        if self.excludes.contains(orig_dst.ip()) {
            let origin = connect(&client, orig_dst, "destination").await?;
            info!(%orig_dst, "direct passthrough (excluded from proxy)");
            return copy_both(client, origin, &self.stats).await;
        }

        // Displays as host:port with IPv6 in brackets, as CONNECT wants it.
        self.tunnel(client, &orig_dst.to_string()).await
    }

    async fn tunnel(&self, mut client: TcpStream, authority: &str) -> io::Result<()> {
        let mut proxy = connect(&client, self.upstream.addr, "proxy").await?;
        let early_data = self.upstream.handshake(&mut proxy, authority).await?;
        info!(authority, "tunnel established");
        client.write_all(&early_data).await?;
        copy_both(client, proxy, &self.stats).await
    }
}

/// Connect to `target` on behalf of `client`, tuning both sockets for relaying.
async fn connect(client: &TcpStream, target: SocketAddr, what: &str) -> io::Result<TcpStream> {
    let stream = timeout(CONNECT_TIMEOUT, TcpStream::connect(target))
        .await
        .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
        .map_err(|e| io::Error::new(e.kind(), format!("cannot connect to {what} {target}: {e}")))?;
    for sock in [client, &stream] {
        sock.set_nodelay(true)?;
        set_keepalive(sock);
    }
    Ok(stream)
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

#[cfg(test)]
mod tests {
    use super::*;

    // ---------- copy_both ----------

    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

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
        let stats = std::sync::Arc::new(Stats::default());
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
        let stats = Stats::default();
        let (client, _silent_peer) = tokio::io::duplex(64);
        let res = copy_both(client, Boom, &stats).await;
        assert!(res.is_err(), "data-phase errors must not be swallowed");
    }

    #[tokio::test]
    async fn copy_both_error_fails_promptly_despite_idle_peer() {
        // A read error on one side while the other side is idle must return
        // promptly with Err instead of hanging on the silent side forever.
        let stats = Stats::default();
        let (dying, _silent_peer) = tokio::io::duplex(64);
        let res = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            copy_both(dying, Boom, &stats),
        )
        .await;
        assert!(matches!(res, Ok(Err(_))), "must fail fast on the error");
    }
}
