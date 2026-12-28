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

    /// Upstream HTTP proxy: `[USER:PASS@]HOST:PORT`.
    ///
    /// IPv6 needs brackets (`[::1]:8080`). A hostname is resolved once, at
    /// startup; this rarely works on Android, so use an IP address there.
    /// Credentials are sent as HTTP Basic auth, verbatim (no percent-encoding);
    /// set the environment variable `ATPROXY_AUTH=USER:PASS` instead to keep
    /// them out of the process list.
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

    /// Accepted for compatibility: IPv6 is always handled now.
    #[arg(short = '6', long, hide = true)]
    pub ipv6: bool,

    /// Remove stale iptables rules for resolved UIDs and exit.
    ///
    /// PROXY is not needed for cleanup: `atproxy --clean TARGET` suffices.
    #[arg(long)]
    pub clean: bool,

    /// Destination IP addresses or CIDR ranges to exclude from the upstream
    /// proxy. Connections whose `SO_ORIGINAL_DST` matches an entry bypass the
    /// proxy and are relayed directly to the destination.
    ///
    /// May be specified multiple times and/or as a comma-separated list.
    /// Examples: `--exclude 10.0.0.0/8`, `--exclude 1.1.1.1,8.8.8.8`.
    #[arg(long, value_name = "IP[/MASK]", value_delimiter = ',')]
    pub exclude: Vec<String>,

    /// Block everything that is not TCP, except DNS.
    ///
    /// atproxy relays TCP only. By default, other traffic of the target (UDP,
    /// QUIC, ICMP, ...) leaves the device untouched; with this flag it is
    /// dropped. DNS (UDP port 53) stays allowed, as apps could not resolve
    /// names otherwise.
    #[arg(long)]
    pub strict: bool,
}
