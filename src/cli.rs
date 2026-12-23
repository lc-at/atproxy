// SPDX-License-Identifier: MIT
use clap::Parser;

/// Per-app transparent TCP proxy for Android → upstream HTTP CONNECT proxy.
///
/// Intercepts TCP connections from a specific Android UID or package name and
/// tunnels them through an upstream HTTP CONNECT proxy using iptables OUTPUT
/// REDIRECT rules and `SO_ORIGINAL_DST` recovery.
#[derive(Parser)]
#[command(name = "atproxy", version = env!("ATPROXY_VERSION"), about = "Per-app transparent TCP proxy")]
pub struct Cli {
    /// Target to redirect (can be: package name, comma-separated UIDs)
    #[arg(value_name = "TARGET")]
    pub target: Option<String>,

    /// Upstream HTTP proxy address (IP:port).
    ///
    /// Accepts both IPv4 (`1.2.3.4:8080`) and IPv6 (`[::1]:8080`) literals.
    /// DNS hostnames are not resolved — on Android the system resolver is
    /// unreliable under musl, so atproxy requires the IP explicitly. If your
    /// proxy only has a hostname, add an entry to `/etc/hosts` on the device
    /// first.
    #[arg(value_name = "PROXY")]
    pub proxy: Option<String>,

    /// Listen port for redirected connections.
    ///
    /// 0 (the default) picks a random free port and the iptables rules use
    /// whatever the kernel assigned.
    #[arg(short, long, default_value = "0")]
    pub port: u16,

    /// Enable debug-level logging (same as `RUST_LOG=atproxy=debug`).
    #[arg(short, long)]
    pub verbose: bool,

    /// Also add ip6tables rules.
    #[arg(short = '6', long)]
    pub ipv6: bool,

    /// Remove stale iptables rules for resolved UIDs and exit.
    ///
    /// PROXY is not needed for cleanup: `atproxy --clean TARGET` suffices.
    #[arg(long)]
    pub clean: bool,

    /// Destination IPv4 addresses or CIDR ranges to exclude from the upstream
    /// proxy. Connections whose `SO_ORIGINAL_DST` matches an entry bypass the
    /// proxy and are relayed directly to the destination.
    ///
    /// May be specified multiple times and/or as a comma-separated list.
    /// Examples: `--exclude 10.0.0.0/8`, `--exclude 1.1.1.1,8.8.8.8`.
    #[arg(long, value_name = "IP[/MASK]", value_delimiter = ',')]
    pub exclude: Vec<String>,

    /// Block traffic that would leak around the inspection proxy via UDP.
    ///
    /// atproxy only relays TCP; non-TCP (notably UDP/QUIC/DNS) from the target
    /// UID is otherwise sent out untouched, which lets an app bypass or tunnel
    /// around inspection. With this flag atproxy installs drop rules matching
    /// every UDP packet leaving the target UID except loopback and the direct
    /// path to the upstream proxy address, so no UDP can escape unproxied.
    /// Requires `--ipv6` (otherwise IPv6 UDP would still leak) and implies
    /// `--dns`, so the app's DNS keeps working while UDP is locked down. Only
    /// UDP is blocked — protocols other than TCP/UDP are not covered.
    #[arg(long)]
    pub strict: bool,

    /// Intercept DNS (UDP 53) queries from the target UID and offload
    /// resolution to the upstream proxy.
    ///
    /// A lookups are answered with a synthetic fake IP (127.1.0.0/16) and
    /// AAAA lookups get NODATA, so clients fall back to the faked A record;
    /// the TCP relay then opens `CONNECT name:port`, so the *proxy* resolves
    /// the name in its own DNS view — NXDOMAIN on the device can no longer
    /// kill a request before it is sent. `--resolve` pins a name to a real IP
    /// instead. Non-address qtypes (TXT, MX, ...) can't be offloaded and are
    /// relayed to the app's DNS server verbatim when the kernel reports its
    /// pre-NAT address — upstream Linux reports only the post-NAT address for
    /// redirected UDP, which leaves SERVFAIL as the answer. Every request gets
    /// exactly one answer. Implied by `--strict` and by `--resolve`.
    #[arg(long)]
    pub dns: bool,

    /// DNS listener port (UDP).
    ///
    /// 0 (the default) picks a random free port, independent of `--port`.
    #[arg(long, default_value = "0")]
    pub dns_port: u16,

    /// Pin DNS answers: `NAME=IP` entries.
    ///
    /// NAME's queries are answered with IP without touching the network, and
    /// connections to NAME are tunneled to IP through the upstream proxy
    /// (CONNECT IP:port instead of CONNECT NAME:port) — useful to force one
    /// name to a fixed host, e.g. a local mock. Add the IP to `--exclude` if
    /// it should be reached directly instead. `NAME` is matched
    /// case-insensitively; an IPv4 target answers A queries, an IPv6 target
    /// AAAA. May be given multiple times and/or as a comma-separated list.
    #[arg(long, value_name = "NAME=IP", value_delimiter = ',')]
    pub resolve: Vec<String>,
}
