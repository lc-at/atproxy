// SPDX-License-Identifier: MIT
//! iptables rule management for per-UID OUTPUT REDIRECT.
//!
//! Applies and cleans up `nat/OUTPUT` rules that redirect TCP connections
//! from a specific UID to the local transparent-proxy listener, while
//! exempting loopback and direct-to-proxy traffic.
//!
//! **IPv6 note:** `ip6tables -t nat` requires kernel ≥3.7 with
//! `CONFIG_IP6_NF_NAT` enabled. Many Android kernels lack this module.
//! [`apply()`] returns `false` if the rules could not be applied, allowing
//! the caller to warn the user.

use std::process::Command;
use tracing::{debug, error, info, warn};

use crate::dns::{FAKE_IP_BASE, FAKE_IP_PREFIX};

/// Manages iptables rules for a single UID.
pub struct Iptables {
    pub uid: u32,
    pub ipv6: bool,
}

impl Iptables {
    fn cmd_name(&self) -> &'static str {
        if self.ipv6 { "ip6tables" } else { "iptables" }
    }

    /// Execute an iptables command. Returns `true` on success.
    fn run(&self, args: &[&str]) -> bool {
        self.exec(args.iter().copied())
    }

    /// Execute an iptables command with owned `String` arguments.
    fn run_strs(&self, args: &[String]) -> bool {
        self.exec(args.iter().map(String::as_str))
    }

    /// Shared executor over borrowed `&str` args.
    fn exec<'a>(&self, args: impl IntoIterator<Item = &'a str>) -> bool {
        let cmd = self.cmd_name();
        let arg_refs: Vec<&str> = args.into_iter().collect();
        debug!(command = cmd, args = ?arg_refs, "executing iptables command");
        match Command::new(cmd).args(&arg_refs).output() {
            Ok(o) if o.status.success() => true,
            Ok(o) => {
                warn!(
                    command = cmd,
                    exit_code = o.status.code().unwrap_or(-1),
                    stderr = %trim_output(&o.stderr),
                    "iptables command failed"
                );
                false
            }
            Err(e) => {
                error!(command = cmd, error = %e, "iptables exec failed");
                false
            }
        }
    }

    /// Apply iptables rules: REDIRECT the UID's TCP traffic to `listen_port`,
    /// with RETURN exemptions for loopback and direct-to-proxy connections.
    ///
    /// `proxy_ip` should be the stringified form of the upstream proxy's IP
    /// (IPv4 or IPv6). The direct-to-proxy RETURN rule is only installed when
    /// the address family matches this iptables instance (v4 ip vs iptables,
    /// v6 ip vs ip6tables); cross-family entries are silently skipped — the
    /// REDIRECT rule still applies, and the worst case is a brief redirect
    /// loop that the OS rejects at connect time.
    ///
    /// Returns `true` only when the main REDIRECT and both required exemption
    /// rules were applied. On failure, any rules already installed for this
    /// UID are removed before returning `false` (e.g. ip6tables nat table not
    /// available).
    pub fn apply(&self, listen_port: u16, proxy_ip: &str, proxy_port: u16) -> bool {
        let uid_s = self.uid.to_string();
        let port_s = listen_port.to_string();
        let lo = if self.ipv6 { "::1/128" } else { "127.0.0.0/8" };

        // Main REDIRECT rule, this is the critical one.
        if !self.run(&[
            "-t",
            "nat",
            "-I",
            "OUTPUT",
            "1",
            "-p",
            "tcp",
            "-m",
            "owner",
            "--uid-owner",
            &uid_s,
            "-j",
            "REDIRECT",
            "--to-port",
            &port_s,
        ]) {
            if self.ipv6 {
                warn!(
                    uid = self.uid,
                    "ip6tables nat table not available, \
                     kernel may lack CONFIG_IP6_NF_NAT. \
                     IPv6 traffic will NOT be proxied."
                );
            }
            return false;
        }

        // Exempt direct-to-proxy connections (avoid redirect loop), but only
        // when the proxy address family matches this iptables instance.
        // Trying to add `-d ::1` to iptables (v4) or `-d 1.2.3.4` to
        // ip6tables would either fail silently or install a useless rule.
        // When the family matches, the exemption is mandatory: without it the
        // proxy connection itself would be redirected (infinite loop).
        if let Some(proxy_str) = self.family_matched_proxy(proxy_ip) {
            let pp = proxy_port.to_string();
            if !self.run(&[
                "-t",
                "nat",
                "-I",
                "OUTPUT",
                "1",
                "-p",
                "tcp",
                "-m",
                "owner",
                "--uid-owner",
                &uid_s,
                "-d",
                proxy_str,
                "--dport",
                &pp,
                "-j",
                "RETURN",
            ]) {
                warn!(
                    uid = self.uid,
                    "failed to install direct-to-proxy exemption"
                );
                self.cleanup();
                return false;
            }
        }

        // Exempt loopback connections. Mandatory too: without it the app's
        // loopback traffic would be redirected (and could loop).
        if !self.run(&[
            "-t",
            "nat",
            "-I",
            "OUTPUT",
            "1",
            "-p",
            "tcp",
            "-m",
            "owner",
            "--uid-owner",
            &uid_s,
            "-d",
            lo,
            "-j",
            "RETURN",
        ]) {
            warn!(uid = self.uid, "failed to install loopback exemption");
            self.cleanup();
            return false;
        }

        info!(
            uid = self.uid,
            listen_port,
            ipv6 = self.ipv6,
            "iptables rules applied"
        );
        true
    }

    /// Install rules that DROP every UDP packet from this UID whose
    /// destination is neither loopback nor the family-matching upstream proxy
    /// address.
    ///
    /// atproxy relays only TCP, so without this a target app can simply send
    /// outbound UDP (DNS, QUIC, raw UDP tunnels) that sails straight around the
    /// inspection proxy — that is the "leak through unproxied UDP connections"
    /// that `--strict` is meant to close. The rules live in the **filter**
    /// OUTPUT chain (DROP is a filtering action; legacy iptables refuses it in
    /// nat: "The nat table is not intended for filtering"):
    ///
    /// ```text
    /// RETURN  -p udp --uid-owner UID -d <loopback>        # local chatter ok
    /// RETURN  -p udp --uid-owner UID -d PROXY --dport PP  # can reach proxy
    /// DROP    -p udp --uid-owner UID                      # everything else
    /// ```
    ///
    /// The loopback RETURN doubles as the DNS exemption: the nat OUTPUT
    /// REDIRECT for DNS runs *before* filter OUTPUT, so redirected queries
    /// already carry a loopback destination here and pass while every other
    /// UDP drops. (filter OUTPUT also sees every packet, unlike nat's
    /// first-packet-only traversal.)
    ///
    /// Each `-I OUTPUT 1` insert puts its rule *ahead* of the existing head of
    /// the chain, so effective (top-down) evaluation order is the reverse of
    /// insertion order. To end up with loopback-RETURN → proxy-RETURN → DROP
    /// evaluated top-to-bottom, the rules are inserted in reverse order: DROP
    /// first, then the (family-matching) proxy RETURN, then the loopback
    /// RETURN ([`strict_udp_commands`] returns them in that insertion order).
    /// Cleanup is automatic: [`cleanup()`](Self::cleanup) removes every rule
    /// carrying this `--uid-owner`, regardless of table or protocol.
    ///
    /// Returns `true` when the UDP DROP rule (the load-bearing one) was
    /// installed. The RETURN exemptions are best-effort and may individually
    /// fail without failing the request.
    pub fn apply_block_udp(&self, proxy_ip: &str, proxy_port: u16) -> bool {
        let commands = strict_udp_commands(self.ipv6, self.uid, proxy_ip, proxy_port);
        // Install in returned (insertion) order. The command whose final token
        // is `DROP` is the load-bearing one; the exemptions are best-effort.
        let mut drop_ok = false;
        for cmd in &commands {
            let executed = self.run_strs(cmd);
            if cmd.last().is_some_and(|last| last == "DROP") {
                drop_ok = executed;
            }
        }

        if drop_ok {
            info!(
                uid = self.uid,
                ipv6 = self.ipv6,
                "strict mode: outbound UDP blocked for UID"
            );
        } else {
            warn!(
                uid = self.uid,
                ipv6 = self.ipv6,
                "failed to block outbound UDP (--strict)"
            );
        }
        drop_ok
    }

    /// Install the DNS-interception rules for this UID:
    ///
    /// 1. REDIRECT every UDP port-53 packet to the local DNS interceptor
    ///    port. This is how `--dns` / `--resolve` see and answer the app's
    ///    DNS: the kernel rewrites the destination to atproxy's listener
    ///    while `IP_RECVORIGDSTADDR` still reveals which server the app asked.
    /// 2. REDIRECT this UID's TCP to the fake-IP range (127.1.0.0/16, handed
    ///    out by `dns::NameMap`) to the TCP listener. That range sits inside
    ///    the loopback RETURN exemption from [`apply()`], so without this
    ///    rule the connections produced by the fake-IP DNS answers would
    ///    bypass the proxy entirely. IPv4 only — fake IPs are v4 (AAAA gets
    ///    NODATA). It is head-inserted, so it evaluates before the loopback
    ///    RETURN.
    ///
    /// Ordering under `--strict` is structural, not insertion-dependent: the
    /// strict UDP DROP lives in the *filter* OUTPUT chain and REDIRECT is a
    /// nat action, and locally generated packets traverse nat OUTPUT before
    /// filter OUTPUT. Redirected queries therefore reach the DROP already
    /// DNATed to loopback and pass its RETURN while every other UDP drops.
    ///
    /// Returns `true` when all rules were installed. On failure the caller must
    /// roll back whatever it still owns: this function deliberately does not
    /// clean up, because an IPv6 DNS failure in non-strict mode must leave the
    /// already-installed IPv6 TCP rules in place.
    pub fn apply_dns_interception(&self, dns_port: u16, listen_port: u16) -> bool {
        // ponytail: IPv6 gets no fake-range rule because fake IPs are v4-only.
        // If a fake IPv6 range is ever added, gate the second rule on it here.
        let ok = self.run_strs(&dns_redirect_command(self.uid, dns_port))
            && (self.ipv6 || self.run_strs(&fake_range_redirect_command(self.uid, listen_port)));
        if ok {
            info!(
                uid = self.uid,
                ipv6 = self.ipv6,
                dns_port,
                "DNS interception active for UID"
            );
        } else {
            warn!(
                uid = self.uid,
                ipv6 = self.ipv6,
                dns_port,
                "failed to redirect DNS (--dns)"
            );
        }
        ok
    }

    /// Return the proxy IP string for the `-d` argument iff its address family
    /// matches this iptables instance. Empty / unspecified IPs are filtered
    /// out as before.
    fn family_matched_proxy<'a>(&self, proxy_ip: &'a str) -> Option<&'a str> {
        proxy_family_match(self.ipv6, proxy_ip)
    }

    /// Remove all iptables rules matching this UID from the nat and filter
    /// OUTPUT chains. Returns `false` when any listing or delete command
    /// failed — the caller can then report failure instead of pretending the
    /// cleanup succeeded.
    pub fn cleanup(&self) -> bool {
        let cmd = self.cmd_name();
        let mut ok = true;
        let mut removed = 0u32;

        for table in ["nat", "filter"] {
            let output = match Command::new(cmd)
                .args(["-t", table, "-S", "OUTPUT"])
                .output()
            {
                Ok(o) => o,
                Err(e) => {
                    ok = false;
                    error!(command = cmd, table, error = %e, "failed to run iptables listing");
                    continue;
                }
            };
            if !output.status.success() {
                ok = false;
                warn!(
                    command = cmd,
                    table,
                    exit_code = output.status.code().unwrap_or(-1),
                    stderr = %trim_output(&output.stderr),
                    "failed to list iptables rules"
                );
                continue;
            };

            let rules = String::from_utf8_lossy(&output.stdout);
            for line in rules.lines() {
                // Token-level match: `--uid-owner 1000` must not accidentally
                // match a rule for UID 10000 / 21000 (which the previous
                // `line.contains(&uid_s)` substring check did).
                if !rule_matches_uid(line, self.uid) {
                    continue;
                }
                let delete_rule = line.replace("-A ", "-D ");
                let mut args: Vec<&str> = vec!["-t", table];
                args.extend(delete_rule.split_whitespace());
                debug!(command = cmd, args = ?args, "removing iptables rule");
                match Command::new(cmd).args(&args).output() {
                    Ok(o) if o.status.success() => removed += 1,
                    Ok(o) => {
                        ok = false;
                        warn!(
                            command = cmd,
                            rule = delete_rule.as_str(),
                            exit_code = o.status.code().unwrap_or(-1),
                            stderr = %trim_output(&o.stderr),
                            "failed to remove iptables rule"
                        );
                    }
                    Err(e) => {
                        ok = false;
                        warn!(
                            command = cmd,
                            rule = delete_rule.as_str(),
                            error = %e,
                            "failed to run iptables delete"
                        );
                    }
                }
            }
        }

        if removed > 0 {
            info!(
                uid = self.uid,
                removed,
                ipv6 = self.ipv6,
                "cleaned iptables rules"
            );
        }
        ok
    }
}

/// Return the proxy IP string if its address family matches `v6` (i.e. an
/// IPv6 family iptables instance gets an IPv6 proxy, an IPv4 instance an IPv4
/// proxy). Empty / unspecified IPs are filtered out.
fn proxy_family_match(v6: bool, proxy_ip: &str) -> Option<&str> {
    if proxy_ip.is_empty() || proxy_ip == "0.0.0.0" || proxy_ip == "::" {
        return None;
    }
    let parsed: std::net::IpAddr = proxy_ip.parse().ok()?;
    let family_matches = matches!(
        (v6, parsed),
        (false, std::net::IpAddr::V4(_)) | (true, std::net::IpAddr::V6(_))
    );
    family_matches.then_some(proxy_ip)
}

/// Build the `iptables` argument vectors for the `--strict` outbound UDP
/// block, in *insertion order* — the order the commands should be issued.
///
/// Because every rule is inserted at the head of the filter OUTPUT chain
/// (`-I OUTPUT 1`), the *effective* top-to-bottom evaluation order is the
/// reverse of the insertion order. To make loopback-RETURN → proxy-RETURN →
/// DROP the final evaluation order (so loopback / proxy / local UDP is never
/// dropped), the rules are returned in reverse insertion order:
///
/// 1. the UDP DROP           (installed first → evaluated last)
/// 2. the proxy RETURN       (only when `proxy_ip` family-matches `v6`)
/// 3. the loopback RETURN    (installed last → evaluated first)
///
/// That leaves the DROP as the sole terminal action for any UDP that is not
/// loopback and not the upstream proxy. The filter table (not nat) because
/// DROP is a filtering action — legacy iptables rejects it in nat outright.
fn strict_udp_commands(v6: bool, uid: u32, proxy_ip: &str, proxy_port: u16) -> Vec<Vec<String>> {
    let mut out = Vec::with_capacity(3);

    let head = vec![
        "-t".to_string(),
        "filter".to_string(),
        "-I".to_string(),
        "OUTPUT".to_string(),
        "1".to_string(),
    ];
    let uid_s = uid.to_string();
    let port_s = proxy_port.to_string();

    // 1) The UDP DROP — inserted first so it is evaluated last.
    let mut drop = head.clone();
    drop.extend([
        "-p".into(),
        "udp".into(),
        "-m".into(),
        "owner".into(),
        "--uid-owner".into(),
        uid_s.clone(),
        "-j".into(),
        "DROP".into(),
    ]);
    out.push(drop);

    // 2) Proxy RETURN (family-matching only).
    if let Some(proxy) = proxy_family_match(v6, proxy_ip) {
        let mut proxy_return = head.clone();
        proxy_return.extend([
            "-p".into(),
            "udp".into(),
            "-m".into(),
            "owner".into(),
            "--uid-owner".into(),
            uid_s.clone(),
            "-d".into(),
            proxy.into(),
            "--dport".into(),
            port_s.clone(),
            "-j".into(),
            "RETURN".into(),
        ]);
        out.push(proxy_return);
    }

    // 3) Loopback RETURN — inserted last so it is evaluated first.
    let lo = if v6 { "::1/128" } else { "127.0.0.0/8" };
    let mut loop_return = head.clone();
    loop_return.extend([
        "-p".into(),
        "udp".into(),
        "-m".into(),
        "owner".into(),
        "--uid-owner".into(),
        uid_s,
        "-d".into(),
        lo.into(),
        "-j".into(),
        "RETURN".into(),
    ]);
    out.push(loop_return);

    out
}

/// Build the `iptables` argument vector that REDIRECTs UDP port 53 from
/// `uid` to the local DNS interceptor on `dns_port`. Same command shape for
/// both families: iptables and ip6tables share the syntax, only the binary
/// differs (picked by `cmd_name`).
fn dns_redirect_command(uid: u32, dns_port: u16) -> Vec<String> {
    [
        "-t".to_string(),
        "nat".to_string(),
        "-I".to_string(),
        "OUTPUT".to_string(),
        "1".to_string(),
        "-p".to_string(),
        "udp".to_string(),
        "-m".to_string(),
        "owner".to_string(),
        "--uid-owner".to_string(),
        uid.to_string(),
        "--dport".to_string(),
        "53".to_string(),
        "-j".to_string(),
        "REDIRECT".to_string(),
        "--to-ports".to_string(),
        dns_port.to_string(),
    ]
    .to_vec()
}

/// Build the `iptables` argument vector that REDIRECTs this UID's TCP to the
/// fake-IP range (shared `dns::FAKE_IP_BASE` / prefix, handed out by
/// `dns::NameMap`) to the TCP listener. Without it, fake-IP connections hit
/// the loopback RETURN from
/// [`Iptables::apply`] and bypass the proxy entirely. IPv4-only: fake IPs are
/// v4 (AAAA answers are NODATA).
fn fake_range_redirect_command(uid: u32, listen_port: u16) -> Vec<String> {
    [
        "-t".to_string(),
        "nat".to_string(),
        "-I".to_string(),
        "OUTPUT".to_string(),
        "1".to_string(),
        "-p".to_string(),
        "tcp".to_string(),
        "-m".to_string(),
        "owner".to_string(),
        "--uid-owner".to_string(),
        uid.to_string(),
        "-d".to_string(),
        format!("{FAKE_IP_BASE}/{FAKE_IP_PREFIX}"),
        "-j".to_string(),
        "REDIRECT".to_string(),
        "--to-ports".to_string(),
        listen_port.to_string(),
    ]
    .to_vec()
}

/// Short, log-friendly excerpt of a child process's stderr.
fn trim_output(stderr: &[u8]) -> String {
    const MAX: usize = 4096;
    let text = String::from_utf8_lossy(stderr);
    let trimmed = text.trim();
    if trimmed.len() > MAX {
        let mut end = MAX;
        while !trimmed.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}…", &trimmed[..end])
    } else {
        trimmed.to_string()
    }
}

/// Return `true` iff `line` is an iptables rule whose `--uid-owner` argument
/// equals `uid` exactly. Token-based to avoid substring false positives
/// (e.g. UID `1000` previously matched against `--uid-owner 10000`).
fn rule_matches_uid(line: &str, uid: u32) -> bool {
    let uid_s = uid.to_string();
    let mut iter = line.split_whitespace();
    while let Some(tok) = iter.next() {
        if tok == "--uid-owner" && iter.next().is_some_and(|val| val == uid_s) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rule_matches_uid_exact() {
        assert!(rule_matches_uid(
            "-A OUTPUT -p tcp -m owner --uid-owner 1000 -j REDIRECT --to-port 5280",
            1000
        ));
    }

    #[test]
    fn test_rule_matches_uid_no_substring_false_positive() {
        // Regression: the old `line.contains(&uid_s)` matched any rule whose
        // text mentioned the UID digits anywhere. UID 1000 must NOT match
        // rules for 10000, 11000, 21000, 10001, etc.
        assert!(!rule_matches_uid(
            "-A OUTPUT -p tcp -m owner --uid-owner 10000 -j REDIRECT --to-port 5280",
            1000
        ));
        assert!(!rule_matches_uid(
            "-A OUTPUT -p tcp -m owner --uid-owner 21000 -j REDIRECT --to-port 5280",
            1000
        ));
        assert!(!rule_matches_uid(
            "-A OUTPUT -p tcp -m owner --uid-owner 10001 -j REDIRECT --to-port 5280",
            1000
        ));
    }

    #[test]
    fn test_rule_matches_uid_no_owner_flag() {
        // Rules without --uid-owner should not match.
        assert!(!rule_matches_uid(
            "-A OUTPUT -p tcp -j REDIRECT --to-port 5280",
            1000
        ));
    }

    #[test]
    fn test_rule_matches_uid_with_other_numbers_present() {
        // UID 1000 should match even when the rule contains other numbers
        // like --to-port 5280, and should NOT match a rule with port 1000
        // but a different uid-owner.
        assert!(rule_matches_uid(
            "-A OUTPUT -p tcp -m owner --uid-owner 1000 -j REDIRECT --to-port 5280",
            1000
        ));
        assert!(!rule_matches_uid(
            "-A OUTPUT -p tcp -m owner --uid-owner 9999 -j REDIRECT --to-port 1000",
            1000
        ));
    }

    // ---------- family_matched_proxy ----------

    #[test]
    fn test_family_matched_proxy_v4_to_iptables() {
        let ip4 = Iptables {
            uid: 1000,
            ipv6: false,
        };
        assert_eq!(ip4.family_matched_proxy("1.2.3.4"), Some("1.2.3.4"));
        assert_eq!(ip4.family_matched_proxy("127.0.0.1"), Some("127.0.0.1"));
    }

    #[test]
    fn test_family_matched_proxy_v6_to_ip6tables() {
        let ip6 = Iptables {
            uid: 1000,
            ipv6: true,
        };
        assert_eq!(ip6.family_matched_proxy("::1"), Some("::1"));
        assert_eq!(ip6.family_matched_proxy("2001:db8::1"), Some("2001:db8::1"));
    }

    #[test]
    fn test_family_matched_proxy_cross_family_rejected() {
        // IPv4 proxy must NOT be passed to ip6tables...
        let ip6 = Iptables {
            uid: 1000,
            ipv6: true,
        };
        assert_eq!(ip6.family_matched_proxy("1.2.3.4"), None);
        assert_eq!(ip6.family_matched_proxy("127.0.0.1"), None);
        // ...and IPv6 proxy must NOT be passed to iptables.
        let ip4 = Iptables {
            uid: 1000,
            ipv6: false,
        };
        assert_eq!(ip4.family_matched_proxy("::1"), None);
        assert_eq!(ip4.family_matched_proxy("2001:db8::1"), None);
    }

    #[test]
    fn test_family_matched_proxy_empty_or_unspecified() {
        let ip4 = Iptables {
            uid: 1000,
            ipv6: false,
        };
        assert_eq!(ip4.family_matched_proxy(""), None);
        assert_eq!(ip4.family_matched_proxy("0.0.0.0"), None);
        let ip6 = Iptables {
            uid: 1000,
            ipv6: true,
        };
        assert_eq!(ip6.family_matched_proxy(""), None);
        assert_eq!(ip6.family_matched_proxy("::"), None);
    }

    #[test]
    fn test_family_matched_proxy_invalid() {
        let ip4 = Iptables {
            uid: 1000,
            ipv6: false,
        };
        assert_eq!(ip4.family_matched_proxy("garbage"), None);
        assert_eq!(ip4.family_matched_proxy("999.999.999.999"), None);
    }

    // ---------- strict_udp_commands ----------

    fn join(cmd: &[String]) -> String {
        cmd.join(" ")
    }

    #[test]
    fn strict_udp_commands_ipv4_drop_inserted_first() {
        let cmds = strict_udp_commands(false, 10188, "1.2.3.4", 8080);
        assert_eq!(cmds.len(), 3);
        // Index 0 is the DROP (inserted first → evaluated last), in filter
        // (legacy iptables rejects DROP in nat).
        let drop_cmd = join(&cmds[0]);
        assert!(
            drop_cmd.starts_with("-t filter -I OUTPUT 1"),
            "got: {drop_cmd}"
        );
        assert!(drop_cmd.ends_with("-j DROP"), "got: {drop_cmd}");
        assert!(drop_cmd.contains("-p udp"));
        assert!(drop_cmd.contains("--uid-owner 10188"));
        // Middle is the family-matching proxy RETURN.
        assert!(join(&cmds[1]).contains("-d 1.2.3.4"));
        assert!(join(&cmds[1]).contains("--dport 8080"));
        assert!(join(&cmds[1]).ends_with("-j RETURN"));
        // Last is the IPv4 loopback RETURN (installed last → evaluated first).
        assert!(join(&cmds[2]).contains("-d 127.0.0.0/8"));
        assert!(join(&cmds[2]).ends_with("-j RETURN"));
    }

    #[test]
    fn strict_udp_commands_ipv6_uses_v6_loopback() {
        let cmds = strict_udp_commands(true, 10188, "2001:db8::1", 5280);
        assert_eq!(cmds.len(), 3);
        assert!(join(&cmds[0]).ends_with("-j DROP"));
        assert!(join(&cmds[1]).contains("-d 2001:db8::1"));
        assert!(join(&cmds[1]).contains("--dport 5280"));
        assert!(join(&cmds[2]).contains("-d ::1/128"));
        assert!(join(&cmds[2]).ends_with("-j RETURN"));
    }

    #[test]
    fn strict_udp_commands_cross_family_proxy_omits_proxy_return() {
        // IPv6 iptables instance with an IPv4 proxy -> no proxy return rule.
        let cmds = strict_udp_commands(true, 10188, "1.2.3.4", 8080);
        assert_eq!(cmds.len(), 2); // DROP + loopback RETURN
        assert!(join(&cmds[0]).ends_with("-j DROP"));
        assert!(join(&cmds[1]).contains("-d ::1/128"));
        assert!(join(&cmds[1]).ends_with("-j RETURN"));
    }

    #[test]
    fn strict_udp_commands_always_drops_with_uid_owner() {
        for v6 in [false, true] {
            let cmds = strict_udp_commands(v6, 9999, "1.2.3.4", 8080);
            let drop_cmd = join(&cmds[0]);
            assert!(drop_cmd.contains("--uid-owner 9999"), "got: {drop_cmd}");
            assert!(drop_cmd.contains("OUTPUT"));
            assert!(drop_cmd.ends_with("-j DROP"));
        }
    }

    #[test]
    fn dns_redirect_command_targets_uid_udp_53() {
        let cmd = join(&dns_redirect_command(10188, 5280));
        assert!(cmd.starts_with("-t nat -I OUTPUT 1"), "got: {cmd}");
        assert!(cmd.contains("-p udp"));
        assert!(cmd.contains("--uid-owner 10188"));
        assert!(cmd.contains("--dport 53"));
        assert!(cmd.ends_with("-j REDIRECT --to-ports 5280"), "got: {cmd}");
    }

    #[test]
    fn fake_range_redirect_command_targets_uid_tcp_fake_range() {
        let cmd = join(&fake_range_redirect_command(10188, 15280));
        assert!(cmd.starts_with("-t nat -I OUTPUT 1"), "got: {cmd}");
        assert!(cmd.contains("-p tcp"));
        assert!(cmd.contains("--uid-owner 10188"));
        assert!(cmd.contains("-d 127.1.0.0/16"), "got: {cmd}");
        assert!(cmd.ends_with("-j REDIRECT --to-ports 15280"), "got: {cmd}");
    }

    #[test]
    fn trim_output_caps_and_trims_stderr() {
        assert_eq!(trim_output(b"  boom\n"), "boom");
        let long = "x".repeat(5000);
        let out = trim_output(long.as_bytes());
        assert!(out.chars().count() > 4000 && out.chars().count() <= 4100);
    }
}
