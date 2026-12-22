// SPDX-License-Identifier: MIT
//! atproxy
//!
//! Intercepts TCP connections from specific Android UIDs (or a package) and
//! tunnels them through an upstream HTTP CONNECT proxy using iptables OUTPUT
//! REDIRECT rules and `SO_ORIGINAL_DST` recovery.
//!
//! Destinations matching `--exclude` entries bypass the upstream proxy and
//! are relayed directly.

mod cli;
mod dns;
mod exclude;
mod iptables;
mod relay;
mod resolve;
mod stats;

use std::sync::Arc;

use clap::Parser;
use tokio::net::TcpListener;
use tokio::signal::unix::{SignalKind, signal};
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

use cli::Cli;
use exclude::ExcludeList;
use iptables::Iptables;
use relay::parse_host_port;
use stats::Stats;

#[tokio::main(flavor = "current_thread")]
async fn main() {
    // Initialize structured logging with timestamps and module paths.
    // Use RUST_LOG env var to override; default is info (or debug with -v).
    let default_level = if std::env::args_os().any(|a| a == "-v" || a == "--verbose") {
        "atproxy=debug"
    } else {
        "atproxy=info"
    };
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_level)),
        )
        .with_target(true)
        .compact()
        .init();

    let cli = Cli::try_parse().unwrap_or_else(|e| {
        // If no args were given at all, show help instead of an error.
        if std::env::args_os().len() <= 1 {
            let mut cmd = <Cli as clap::CommandFactory>::command();
            cmd.print_help().unwrap();
            std::process::exit(0);
        }
        // For genuine usage errors, show clap's formatted error.
        e.exit();
    });

    // Resolve UIDs and proxy from positional args.
    let Some((uids, proxy_str)) = resolve_args(&cli) else {
        <Cli as clap::CommandFactory>::command()
            .print_help()
            .unwrap();
        std::process::exit(1);
    };

    if cli.clean {
        for &uid in &uids {
            let ip4 = Iptables { uid, ipv6: false };
            let ip6 = Iptables { uid, ipv6: true };
            ip4.cleanup();
            if cli.ipv6 {
                ip6.cleanup();
            }
        }
        return;
    }

    let Some((proxy_host, proxy_port)) = parse_host_port(&proxy_str) else {
        error!("bad proxy address: expected IP:port (e.g. 1.2.3.4:8080 or [::1]:8080)");
        std::process::exit(1);
    };

    // Parse the exclude list early so a bad value fails fast.
    let excludes = match ExcludeList::from_strs(cli.exclude.iter().map(String::as_str)) {
        Ok(l) => Arc::new(l),
        Err(e) => {
            error!(error = %e, "invalid --exclude entry");
            std::process::exit(1);
        }
    };

    // Parse --resolve early so a bad entry fails fast. Any override (or
    // --dns / --strict) turns on DNS interception.
    let overrides = match dns::Overrides::from_strs(cli.resolve.iter().map(String::as_str)) {
        Ok(o) => Arc::new(o),
        Err(e) => {
            error!(error = %e, "invalid --resolve entry");
            std::process::exit(1);
        }
    };
    let dns_enabled = cli.dns || cli.strict || !overrides.is_empty();
    // Fake-IP name map shared by the DNS interceptor and the TCP relay.
    let names = Arc::new(dns::NameMap::new());

    // Proxy address must be an IPv4 or IPv6 literal. DNS hostnames are not
    // accepted — on Android+musl the system resolver is unreliable (often
    // only consults /etc/hosts) and silently resolving to a stale/wrong IP
    // is worse than failing fast. Users who need a hostname should add it
    // to /etc/hosts or pass the IP directly.
    //
    // parse_host_port strips the brackets from `[::1]:8080` so we can parse
    // the host as a plain IpAddr.
    let proxy_ip: std::net::IpAddr = match proxy_host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse()
    {
        Ok(ip) => ip,
        Err(_) => {
            error!(
                proxy_host,
                "proxy must be an IPv4 or IPv6 literal, not a hostname (got {:?}); \
                 DNS resolution is intentionally disabled — pass the IP directly",
                proxy_host,
            );
            std::process::exit(1);
        }
    };
    let proxy_addr = std::net::SocketAddr::new(proxy_ip, proxy_port);

    let proxy_ip_str = proxy_addr.ip().to_string();
    let proxy_port_u16 = proxy_addr.port();

    if !nix::unistd::geteuid().is_root() {
        error!("root required. Run with su or sudo.");
        std::process::exit(1);
    }

    let stats = Arc::new(Stats::new());

    // Bind both listeners before touching iptables: random ports
    // (`--port` / `--dns-port` = 0) are assigned by the kernel and the
    // REDIRECT rules need the numbers. A port clash then fails fast and
    // leaves no stale rules behind.
    //
    // Dual-stack IPv6 sockets: on Linux these accept both v4 and v6 traffic
    // (IPV6_V6ONLY=0), so iptables- and ip6tables-redirected connections
    // arrive on one port. If the kernel refuses dual-stack (uncommon), fall
    // back to IPv4-only — IPv6 traffic will then simply not be proxied.
    let listener = match TcpListener::bind(format!("[::]:{}", cli.port)).await {
        Ok(l) => l,
        Err(e) => {
            warn!(
                error = %e,
                port = cli.port,
                "failed to bind IPv6 dual-stack listener; falling back to IPv4-only"
            );
            TcpListener::bind(format!("0.0.0.0:{}", cli.port))
                .await
                .expect("bind failed")
        }
    };
    let listen_port = listener.local_addr().expect("listener address").port();

    let dns_sock = if dns_enabled {
        let sock = match tokio::net::UdpSocket::bind(format!("[::]:{}", cli.dns_port)).await {
            Ok(s) => s,
            Err(e) => {
                warn!(
                    error = %e,
                    port = cli.dns_port,
                    "failed to bind dual-stack DNS socket; falling back to IPv4-only"
                );
                tokio::net::UdpSocket::bind(format!("0.0.0.0:{}", cli.dns_port))
                    .await
                    .expect("DNS bind failed")
            }
        };
        if let Err(e) = dns::prepare(&sock) {
            error!(error = %e, "failed to enable DNS original-destination recovery");
            std::process::exit(1);
        }
        Some(sock)
    } else {
        None
    };
    let dns_port = dns_sock
        .as_ref()
        .map(|s| s.local_addr().expect("DNS address").port());

    for &uid in &uids {
        let ip4 = Iptables { uid, ipv6: false };
        if !ip4.apply(listen_port, &proxy_ip_str, proxy_port_u16) {
            error!(uid, "failed to apply iptables rules for UID");
            std::process::exit(1);
        }
        if cli.ipv6 {
            let ip6 = Iptables { uid, ipv6: true };
            if !ip6.apply(listen_port, &proxy_ip_str, proxy_port_u16) {
                warn!(
                    uid,
                    "IPv6 rules not applied, \
                     kernel may lack CONFIG_IP6_NF_NAT. \
                     Only IPv4 traffic will be proxied for this UID."
                );
            }
        }
        // --strict: also shut the UDP bypass hole so nothing can leak around
        // the (TCP-only) proxy. Installed per-the-families that have rules.
        if cli.strict {
            if !ip4.apply_block_udp(&proxy_ip_str, proxy_port_u16) {
                // User explicitly asked for no unproxied UDP: fail closed
                // instead of running with the leak open.
                error!(uid, "failed to install --strict UDP block for UID");
                std::process::exit(1);
            }
            if cli.ipv6 {
                let ip6 = Iptables { uid, ipv6: true };
                ip6.apply_block_udp(&proxy_ip_str, proxy_port_u16);
            }
        }
        // --dns / --resolve: intercept the app's DNS. Installed after the
        // --strict DROP on purpose — both are head-inserts, so this way the
        // REDIRECT evaluates first and DNS survives the UDP lockdown.
        if let Some(dns_port) = dns_port {
            if !ip4.apply_redirect_dns(dns_port) {
                error!(uid, "failed to install DNS interception rule for UID");
                std::process::exit(1);
            }
            if cli.ipv6 {
                let ip6 = Iptables { uid, ipv6: true };
                ip6.apply_redirect_dns(dns_port);
            }
        }
    }

    let mut sigterm = signal(SignalKind::terminate()).expect("sigterm handler");
    let mut sigint = signal(SignalKind::interrupt()).expect("sigint handler");

    if let Some(sock) = dns_sock {
        let overrides = Arc::clone(&overrides);
        let names = Arc::clone(&names);
        tokio::spawn(async move {
            if let Err(e) = dns::serve(sock, overrides, names).await {
                error!(error = %e, "DNS interceptor stopped");
                std::process::exit(1);
            }
        });
    }

    info!(
        listen_port,
        uids = ?uids,
        proxy_host = proxy_host.as_str(),
        proxy_ip = proxy_ip_str.as_str(),
        proxy_port = proxy_port_u16,
        excluded = excludes.len(),
        strict = cli.strict,
        dns = dns_enabled,
        dns_port = dns_port.unwrap_or(0),
        dns_overrides = overrides.len(),
        "listening for redirected connections"
    );

    let proxy_addr_v4 = proxy_addr;

    loop {
        tokio::select! {
            accept_result = listener.accept() => {
                match accept_result {
                    Ok((client, _peer)) => {
                        let stats = stats.clone();
                        let excludes = excludes.clone();
                        let proxy = proxy_addr_v4;
                        let names = Arc::clone(&names);
                        tokio::spawn(relay::handle(client, proxy, stats, excludes, names));
                    }
                    Err(e) => {
                        error!(error = %e, "accept error");
                    }
                }
            }
            _ = sigterm.recv() => break,
            _ = sigint.recv() => break,
        }
    }

    info!("shutting down");
    info!(
        total = stats.total(),
        active = stats.active(),
        failed = stats.failed(),
        bytes_up_kb = stats.bytes_up_kb(),
        bytes_down_kb = stats.bytes_down_kb(),
        "final stats"
    );

    info!("cleaning iptables rules");
    for &uid in &uids {
        let ip4 = Iptables { uid, ipv6: false };
        let ip6 = Iptables { uid, ipv6: true };
        ip4.cleanup();
        if cli.ipv6 {
            ip6.cleanup();
        }
    }
}

/// Resolve UIDs and proxy address from CLI arguments.
///
/// The TARGET positional auto-detects its type:
/// - Package name (contains `.`) → resolved via `pm list packages -U`
/// - Single UID (e.g. `10188`)
/// - Comma-separated UIDs (e.g. `10188,10200`)
///
/// Returns `None` if required arguments are missing or resolution fails.
fn resolve_args(cli: &Cli) -> Option<(Vec<u32>, String)> {
    let target = cli.target.as_ref()?;
    let proxy = cli.proxy.as_ref()?;
    let uids = resolve::resolve_target(target)?;
    Some((uids, proxy.clone()))
}
