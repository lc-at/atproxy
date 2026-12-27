// SPDX-License-Identifier: MIT
//! The upstream HTTP proxy: address, credentials and CONNECT handshake.

use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{self, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

/// Bounds the whole CONNECT exchange, so that a proxy which accepts the TCP
/// connection but never answers cannot hang the relay task.
const CONNECT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// Buffer cap for the CONNECT response; anything longer is malformed.
const CONNECT_RESPONSE_MAX: usize = 8192;

/// Upstream HTTP CONNECT proxy.
#[derive(Clone)]
pub struct Upstream {
    pub addr: SocketAddr,
    /// Value of the `Proxy-Authorization` header. Never log this.
    authorization: Option<String>,
}

impl Upstream {
    /// Parse `[USER:PASS@]IP:PORT` (IPv6 in brackets). `default_auth`
    /// (`USER:PASS`) applies when `s` carries no credentials.
    ///
    /// Hostnames are rejected on purpose: the resolver is unreliable for musl
    /// binaries on Android, and a wrong address is worse than failing fast.
    /// Error messages never contain the credentials.
    pub fn parse(s: &str, default_auth: Option<&str>) -> Result<Self, String> {
        // Passwords may contain '@', addresses cannot.
        let (auth, addr) = match s.rsplit_once('@') {
            Some((auth, addr)) => (Some(auth), addr),
            None => (default_auth, s),
        };
        let addr: SocketAddr = addr.parse().map_err(|_| {
            format!(
                "bad proxy address {addr:?}: expected an IP literal with port, \
                 like 1.2.3.4:8080 or [::1]:8080 (hostnames are not resolved)"
            )
        })?;
        if addr.port() == 0 {
            return Err("bad proxy address: port must not be 0".into());
        }
        if auth.is_some_and(|a| !a.contains(':')) {
            return Err("bad proxy credentials: expected USER:PASS".into());
        }
        Ok(Self {
            addr: SocketAddr::new(addr.ip().to_canonical(), addr.port()),
            authorization: auth.map(|a| format!("Basic {}", base64(a.as_bytes()))),
        })
    }

    pub fn has_auth(&self) -> bool {
        self.authorization.is_some()
    }

    /// Ask the proxy on `stream` for a tunnel to `authority` (`host:port`).
    /// Returns tunneled bytes that arrived along with the response.
    pub async fn handshake(&self, stream: &mut TcpStream, authority: &str) -> io::Result<Vec<u8>> {
        timeout(
            CONNECT_HANDSHAKE_TIMEOUT,
            self.handshake_inner(stream, authority),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "proxy CONNECT response timed out"))?
    }

    async fn handshake_inner(
        &self,
        stream: &mut TcpStream,
        authority: &str,
    ) -> io::Result<Vec<u8>> {
        let mut request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
        if let Some(value) = &self.authorization {
            request.push_str(&format!("Proxy-Authorization: {value}\r\n"));
        }
        request.push_str("\r\n");
        stream.write_all(request.as_bytes()).await?;

        let mut buf = vec![0u8; CONNECT_RESPONSE_MAX];
        let mut total = 0;
        let header_end = loop {
            if total == buf.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "CONNECT response too large",
                ));
            }
            let n = stream.read(&mut buf[total..]).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "proxy EOF during CONNECT",
                ));
            }
            total += n;
            if let Some(end) = find_header_end(&buf[..total]) {
                break end;
            }
        };

        let header = String::from_utf8_lossy(&buf[..header_end]);
        match parse_status_code(&header) {
            Some(200) => Ok(buf[header_end..total].to_vec()),
            code => {
                let hint = match code {
                    Some(407) if self.has_auth() => " (credentials rejected)",
                    Some(407) => " (proxy requires credentials: USER:PASS@IP:PORT)",
                    _ => "",
                };
                Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    format!(
                        "proxy rejected CONNECT {authority}: {:?}{hint}",
                        header.lines().next().unwrap_or("")
                    ),
                ))
            }
        }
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

/// Standard base64 with padding (RFC 4648 §4).
fn base64(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let mut bytes = [0u8; 4];
        bytes[1..=chunk.len()].copy_from_slice(chunk);
        let bits = u32::from_be_bytes(bytes);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[(bits >> (18 - 6 * i)) as usize & 63] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    // ---------- Upstream::parse ----------

    #[test]
    fn parse_address() {
        let up = Upstream::parse("192.168.1.1:8080", None).unwrap();
        assert_eq!(up.addr, "192.168.1.1:8080".parse().unwrap());
        assert!(!up.has_auth());
        let up = Upstream::parse("[::1]:8080", None).unwrap();
        assert_eq!(up.addr, "[::1]:8080".parse().unwrap());
    }

    #[test]
    fn parse_rejects_bad_addresses() {
        for bad in [
            "bad",
            ":8080",
            "1.2.3.4",
            "1.2.3.4:",
            "1.2.3.4:0",
            "1.2.3.4:999999",
            "proxy.example.com:8080",
        ] {
            assert!(Upstream::parse(bad, None).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn parse_credentials() {
        let auth = |s, default| Upstream::parse(s, default).unwrap().authorization;
        assert_eq!(
            auth("Aladdin:open sesame@1.2.3.4:80", None).as_deref(),
            Some("Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==")
        );
        assert_eq!(
            auth("u:p@ss@1.2.3.4:80", None),
            Some(format!("Basic {}", base64(b"u:p@ss")))
        );
        // Inline credentials win over the default.
        assert_eq!(
            auth("1.2.3.4:80", Some("a:b")),
            Some(format!("Basic {}", base64(b"a:b")))
        );
        assert_eq!(
            auth("u:p@1.2.3.4:80", Some("a:b")),
            Some(format!("Basic {}", base64(b"u:p")))
        );
    }

    #[test]
    fn parse_errors_do_not_leak_credentials() {
        for bad in ["user:hunter2@host:80", "hunter2@1.2.3.4:80"] {
            let err = Upstream::parse(bad, None).err().unwrap();
            assert!(!err.contains("hunter2"), "got: {err}");
        }
    }

    #[test]
    fn base64_rfc4648_vectors() {
        for (input, expected) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(input.as_bytes()), expected);
        }
    }

    // ---------- handshake ----------

    /// Run a handshake against a one-shot proxy that answers `response`.
    /// Returns the result and the request the proxy saw.
    async fn handshake_with(
        auth: Option<&str>,
        response: &'static [u8],
    ) -> (io::Result<Vec<u8>>, String) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let proxy = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while find_header_end(&request).is_none() {
                assert_ne!(sock.read_buf(&mut request).await.unwrap(), 0);
            }
            sock.write_all(response).await.unwrap();
            String::from_utf8(request).unwrap()
        });
        let upstream = Upstream::parse(&addr, auth).unwrap();
        let mut stream = TcpStream::connect(upstream.addr).await.unwrap();
        let result = upstream.handshake(&mut stream, "example.com:443").await;
        (result, proxy.await.unwrap())
    }

    #[tokio::test]
    async fn handshake_returns_early_tunnel_data() {
        let (result, request) = handshake_with(None, b"HTTP/1.1 200 OK\r\n\r\nearly").await;
        assert_eq!(result.unwrap(), b"early");
        assert_eq!(
            request,
            "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"
        );
    }

    #[tokio::test]
    async fn handshake_sends_credentials() {
        let (result, request) = handshake_with(Some("u:p"), b"HTTP/1.1 200 OK\r\n\r\n").await;
        assert!(result.unwrap().is_empty());
        assert!(
            request.contains("\r\nProxy-Authorization: Basic dTpw\r\n"),
            "got: {request}"
        );
    }

    #[tokio::test]
    async fn handshake_explains_407() {
        let (result, _) = handshake_with(None, b"HTTP/1.1 407 Auth\r\n\r\n").await;
        let err = result.unwrap_err().to_string();
        assert!(err.contains("requires credentials"), "got: {err}");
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
}
