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

    // TARGET first: it is required for both run and --clean.
    let Some(target) = cli.target.as_deref() else {
        if cli.clean {
            error!("--clean requires a TARGET (package name, UID, or UID list)");
        } else {
            let _ = <Cli as clap::CommandFactory>::command().print_help();
        }
        std::process::exit(1);
    };
    // Resolve UIDs from the TARGET positional (package name, UID, or UID list).
    // resolve_target logs a specific error on failure.
    let Some(uids) = resolve::resolve_target(target) else {
        std::process::exit(1);
    };

    if cli.clean {
        // PROXY is irrelevant when cleaning; works with TARGET alone.
        let ok = cleanup_uids(&uids, cli.ipv6);
        if !ok {
            error!("some rules could not be removed");
        }
        std::process::exit(if ok { 0 } else { 1 });
    }

    // Non-clean runs need the upstream proxy address.
    let Some(proxy_str) = cli.proxy.as_deref() else {
        error!("missing required argument: PROXY (upstream HTTP proxy address, IP:port)");
        let _ = <Cli as clap::CommandFactory>::command().print_help();
        std::process::exit(1);
    };
    let Some((proxy_host, proxy_port)) = parse_host_port(proxy_str) else {
        error!("bad proxy address: expected IP:port (e.g. 1.2.3.4:8080 or [::1]:8080)");
        std::process::exit(1);
    };

    // Fail closed: without IPv6 rules, IPv6 traffic would bypass the strict
    // UDP block and the proxy entirely.
    if cli.strict && !cli.ipv6 {
        error!("--strict requires --ipv6: without IPv6 rules, IPv6 traffic would bypass the proxy");
        std::process::exit(1);
    }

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
    // arrive on one port. With `--ipv6` the IPv6 bind is mandatory (an
    // IPv4-only fallback would leak IPv6 traffic); without it, fall back to
    // IPv4-only and IPv6 traffic simply is not proxied.
    let listener = match TcpListener::bind(format!("[::]:{}", cli.port)).await {
        Ok(l) => l,
        Err(e) if cli.ipv6 => {
            error!(
                error = %e,
                port = cli.port,
                "--ipv6 requested but the IPv6 dual-stack listener failed to bind"
            );
            std::process::exit(1);
        }
        Err(e) => {
            warn!(
                error = %e,
                port = cli.port,
                "failed to bind IPv6 dual-stack listener; falling back to IPv4-only"
            );
            match TcpListener::bind(format!("0.0.0.0:{}", cli.port)).await {
                Ok(l) => l,
                Err(e) => {
                    error!(error = %e, port = cli.port, "failed to bind listener");
                    std::process::exit(1);
                }
            }
        }
    };
    let listen_port = listener.local_addr().expect("listener address").port();

    let dns_sock = if dns_enabled {
        let sock = match tokio::net::UdpSocket::bind(format!("[::]:{}", cli.dns_port)).await {
            Ok(s) => s,
            Err(e) if cli.ipv6 => {
                error!(
                    error = %e,
                    port = cli.dns_port,
                    "--ipv6 requested but the IPv6 DNS socket failed to bind"
                );
                std::process::exit(1);
            }
            Err(e) => {
                warn!(
                    error = %e,
                    port = cli.dns_port,
                    "failed to bind dual-stack DNS socket; falling back to IPv4-only"
                );
                match tokio::net::UdpSocket::bind(format!("0.0.0.0:{}", cli.dns_port)).await {
                    Ok(s) => s,
                    Err(e) => {
                        error!(error = %e, port = cli.dns_port, "failed to bind DNS socket");
                        std::process::exit(1);
                    }
                }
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

    // Register signal handlers before any rule exists so shutdown can always
    // clean up.
    let mut sigterm = match signal(SignalKind::terminate()) {
        Ok(s) => s,
        Err(e) => {
            error!(error = %e, "failed to register SIGTERM handler");
            std::process::exit(1);
        }
    };
    let mut sigint = match signal(SignalKind::interrupt()) {
        Ok(s) => s,
        Err(e) => {
            error!(error = %e, "failed to register SIGINT handler");
            std::process::exit(1);
        }
    };

    // Only UIDs whose rule installation has begun may be cleaned up on a
    // startup failure; later UIDs may belong to another running instance.
    let mut applied_uids: Vec<u32> = Vec::with_capacity(uids.len());
    for &uid in &uids {
        applied_uids.push(uid);
        let ip4 = Iptables { uid, ipv6: false };
        if !ip4.apply(listen_port, &proxy_ip_str, proxy_port_u16) {
            bail(
                "failed to apply iptables rules for UID",
                &applied_uids,
                cli.ipv6,
            );
        }
        if cli.ipv6 {
            let ip6 = Iptables { uid, ipv6: true };
            if !ip6.apply(listen_port, &proxy_ip_str, proxy_port_u16) {
                if cli.strict {
                    bail(
                        "failed to apply ip6tables rules (mandatory with --strict)",
                        &applied_uids,
                        cli.ipv6,
                    );
                }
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
                bail(
                    "failed to install --strict UDP block for UID",
                    &applied_uids,
                    cli.ipv6,
                );
            }
            if cli.ipv6 {
                let ip6 = Iptables { uid, ipv6: true };
                if !ip6.apply_block_udp(&proxy_ip_str, proxy_port_u16) {
                    bail(
                        "failed to install --strict IPv6 UDP block (mandatory with --strict)",
                        &applied_uids,
                        cli.ipv6,
                    );
                }
            }
        }
        // --dns / --resolve: intercept the app's DNS. Installed after the
        // --strict DROP on purpose — both are head-inserts, so this way the
        // REDIRECT evaluates first and DNS survives the UDP lockdown.
        if let Some(dns_port) = dns_port {
            if !ip4.apply_dns_interception(dns_port, listen_port) {
                bail(
                    "failed to install DNS interception rules for UID",
                    &applied_uids,
                    cli.ipv6,
                );
            }
            if cli.ipv6 {
                let ip6 = Iptables { uid, ipv6: true };
                if !ip6.apply_dns_interception(dns_port, listen_port) {
                    if cli.strict {
                        bail(
                            "failed to install IPv6 DNS interception (mandatory with --strict)",
                            &applied_uids,
                            cli.ipv6,
                        );
                    }
                    warn!(
                        uid,
                        "IPv6 DNS interception not installed; IPv6 DNS queries bypass the interceptor"
                    );
                }
            }
        }
    }

    if dns_enabled && !cli.ipv6 {
        warn!(
            "IPv6 is not intercepted without --ipv6: \
             IPv6 DNS and TCP traffic bypasses the proxy"
        );
    }

    // Watch the DNS task so a failure there cannot leave rules behind: the
    // main loop treats it like a fatal error and shuts down through the
    // normal cleanup path.
    let dns_task = dns_sock.map(|sock| {
        let overrides = Arc::clone(&overrides);
        let names = Arc::clone(&names);
        tokio::spawn(async move { dns::serve(sock, overrides, names).await })
    });
    let dns_watch = async move {
        match dns_task {
            Some(handle) => handle.await,
            None => std::future::pending().await,
        }
    };
    tokio::pin!(dns_watch);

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

    let mut dns_failed = false;
    loop {
        tokio::select! {
            accept_result = listener.accept() => {
                match accept_result {
                    Ok((client, _peer)) => {
                        let stats = stats.clone();
                        let excludes = excludes.clone();
                        let names = Arc::clone(&names);
                        tokio::spawn(relay::handle(client, proxy_addr, listen_port, stats, excludes, names));
                    }
                    Err(e) => {
                        error!(error = %e, "accept error");
                    }
                }
            }
            _ = sigterm.recv() => break,
            _ = sigint.recv() => break,
            res = &mut dns_watch => {
                match res {
                    Ok(Ok(())) => error!("DNS interceptor stopped unexpectedly"),
                    Ok(Err(e)) => error!(error = %e, "DNS interceptor stopped"),
                    Err(e) => error!(error = %e, "DNS task panicked"),
                }
                dns_failed = true;
                break;
            }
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
    let mut exit_code = 0;
    if dns_failed {
        exit_code = 1;
    }
    if !cleanup_uids(&uids, cli.ipv6) {
        error!("failed to remove some iptables rules");
        exit_code = 1;
    }
    std::process::exit(exit_code);
}

/// Remove every iptables rule atproxy may have installed for `uids` (IPv6
/// family included when `ipv6`). Returns `false` if anything failed.
fn cleanup_uids(uids: &[u32], ipv6: bool) -> bool {
    let mut ok = true;
    for &uid in uids {
        ok &= Iptables { uid, ipv6: false }.cleanup();
        if ipv6 {
            ok &= Iptables { uid, ipv6: true }.cleanup();
        }
    }
    ok
}

/// Startup failure where rule installation may already have begun: log the
/// reason, remove any rules installed for `uids`, and exit non-zero.
fn bail(msg: &str, uids: &[u32], ipv6: bool) -> ! {
    error!("{}", msg);
    let _ = cleanup_uids(uids, ipv6);
    std::process::exit(1);
}
