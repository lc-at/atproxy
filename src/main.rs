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
mod exclude;
mod iptables;
mod relay;
mod resolve;
mod stats;
mod upstream;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use clap::{CommandFactory, Parser};
use tokio::net::TcpListener;
use tokio::signal::unix::{Signal, SignalKind, signal};
use tokio::task::JoinSet;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

use cli::Cli;
use exclude::ExcludeList;
use iptables::Iptables;
use relay::Relay;
use stats::Stats;
use upstream::Upstream;

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    if std::env::args_os().len() <= 1 {
        let _ = Cli::command().print_help();
        return ExitCode::SUCCESS;
    }
    let cli = Cli::parse();

    // RUST_LOG overrides the level.
    let default_level = if cli.verbose {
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

    match run(&cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            error!("{e}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: &Cli) -> Result<(), String> {
    let target = cli
        .target
        .as_deref()
        .ok_or("missing required argument: TARGET (package name, UID, or UID list)")?;
    // resolve_target logs the specific error.
    let uids = resolve::resolve_target(target).ok_or("cannot resolve TARGET")?;

    if cli.clean {
        return cleanup(&uids);
    }

    // Validate all input before touching anything.
    let proxy = cli
        .proxy
        .as_deref()
        .ok_or("missing required argument: PROXY ([USER:PASS@]HOST:PORT)")?;
    let auth = std::env::var("ATPROXY_AUTH").ok();
    let upstream = Upstream::parse(proxy, auth.as_deref()).await?;
    let excludes = ExcludeList::from_strs(cli.exclude.iter().map(String::as_str))
        .map_err(|e| format!("invalid --exclude entry: {e}"))?;

    if !nix::unistd::geteuid().is_root() {
        return Err("root required. Run with su or sudo.".into());
    }

    // Bind before touching iptables: the rules need the ports the kernel
    // assigned, and a port clash leaves nothing to clean up.
    let v4 = Listener::bind(Ipv4Addr::LOCALHOST.into(), cli.port).await?;
    let v6 = if ipv6_enabled() {
        Listener::bind(Ipv6Addr::LOCALHOST.into(), cli.port)
            .await
            .inspect_err(|e| warn!("IPv6 cannot be proxied: {e}"))
            .ok()
    } else {
        None
    };
    let (v4_port, v6_port) = (v4.port, v6.as_ref().map(|l| l.port));

    // Register signal handlers before any rule exists, so that shutdown always
    // cleans up.
    let mut shutdown = Shutdown::register()?;

    // Roll back only the UIDs whose installation has begun: rules of the
    // others may belong to another running instance.
    for (i, &uid) in uids.iter().enumerate() {
        if let Err(e) = install_rules(uid, v4_port, v6_port, upstream.addr, cli.strict) {
            let _ = cleanup(&uids[..=i]);
            return Err(format!("UID {uid}: {e}"));
        }
    }

    info!(
        ?uids,
        proxy = %upstream.addr,
        proxy_auth = upstream.has_auth(),
        ipv4_port = v4_port,
        ipv6_port = v6_port,
        excluded = excludes.len(),
        strict = cli.strict,
        "listening for redirected connections"
    );
    if !cli.strict {
        info!("only TCP is proxied; use --strict to block other traffic except DNS");
    }

    let relay = Arc::new(Relay {
        upstream,
        excludes,
        stats: Stats::default(),
    });

    // These tasks never finish unless something is badly wrong.
    let mut servers = JoinSet::new();
    for listener in [Some(v4), v6].into_iter().flatten() {
        servers.spawn(Arc::clone(&relay).serve(listener.tcp));
    }

    let served = tokio::select! {
        () = shutdown.wait() => Ok(()),
        Some(result) = servers.join_next() => Err(format!("listener stopped: {result:?}")),
    };

    let stats = &relay.stats;
    info!(
        total = stats.total(),
        active = stats.active(),
        failed = stats.failed(),
        bytes_up_kb = stats.bytes_up_kb(),
        bytes_down_kb = stats.bytes_down_kb(),
        "shutting down"
    );
    let cleaned = cleanup(&uids);
    served.and(cleaned)
}

/// Loopback listener of one address family. REDIRECT delivers locally
/// generated traffic to loopback, so nothing needs to be exposed.
struct Listener {
    tcp: TcpListener,
    port: u16,
}

impl Listener {
    async fn bind(ip: IpAddr, port: u16) -> Result<Self, String> {
        let addr = SocketAddr::new(ip, port);
        let fail = |e| format!("cannot listen on {addr}: {e}");
        let tcp = TcpListener::bind(addr).await.map_err(fail)?;
        let port = tcp.local_addr().map_err(fail)?.port();
        Ok(Self { tcp, port })
    }
}

/// Install all rules for `uid`. Without a usable IPv6 redirect (`v6_port` is
/// `None` or the kernel lacks IPv6 NAT), its IPv6 TCP traffic is blocked
/// instead. The caller cleans up on failure.
fn install_rules(
    uid: u32,
    v4_port: u16,
    v6_port: Option<u16>,
    proxy: SocketAddr,
    strict: bool,
) -> Result<(), String> {
    let ip4 = Iptables { uid, ipv6: false };
    if !ip4.redirect_tcp(v4_port, proxy) {
        return Err("failed to install iptables redirect rules".into());
    }
    if strict && !ip4.block_non_tcp() {
        return Err("failed to install --strict rules".into());
    }

    if !ipv6_enabled() {
        return Ok(());
    }
    let ip6 = Iptables { uid, ipv6: true };
    if !v6_port.is_some_and(|port| ip6.redirect_tcp(port, proxy)) {
        warn!(
            uid,
            "IPv6 cannot be redirected (kernel without IPv6 NAT?); blocking it"
        );
        if !ip6.block_tcp() {
            if strict {
                return Err("failed to block IPv6 (mandatory with --strict)".into());
            }
            warn!(uid, "failed to block IPv6: it BYPASSES the proxy");
        }
    }
    if strict && !ip6.block_non_tcp() {
        return Err("failed to install --strict IPv6 rules".into());
    }
    Ok(())
}

/// Whether the kernel has an IPv6 stack at all.
fn ipv6_enabled() -> bool {
    Path::new("/proc/net/if_inet6").exists()
}

/// Remove every rule atproxy may have installed for `uids`.
fn cleanup(uids: &[u32]) -> Result<(), String> {
    let mut ok = true;
    for &uid in uids {
        ok &= Iptables { uid, ipv6: false }.cleanup();
        if ipv6_enabled() {
            ok &= Iptables { uid, ipv6: true }.cleanup();
        }
    }
    if ok {
        Ok(())
    } else {
        Err("some iptables rules could not be removed".into())
    }
}

/// SIGTERM / SIGINT.
struct Shutdown {
    term: Signal,
    int: Signal,
}

impl Shutdown {
    fn register() -> Result<Self, String> {
        let register =
            |kind| signal(kind).map_err(|e| format!("failed to register signal handler: {e}"));
        Ok(Self {
            term: register(SignalKind::terminate())?,
            int: register(SignalKind::interrupt())?,
        })
    }

    async fn wait(&mut self) {
        tokio::select! {
            _ = self.term.recv() => {}
            _ = self.int.recv() => {}
        }
    }
}
