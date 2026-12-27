// SPDX-License-Identifier: MIT
//! Per-UID iptables rules.
//!
//! Every rule carries `--uid-owner UID`, which is also how
//! [`cleanup`](Iptables::cleanup) finds it again. Rules are inserted at the
//! head of the built-in OUTPUT chains, so the last one inserted is evaluated
//! first. The rule builders are pure functions returning rules in insertion
//! order.
//!
//! nat OUTPUT runs before filter OUTPUT: redirected packets already carry a
//! loopback destination when the filter rules see them, and all blocking rules
//! here exempt loopback.
//!
//! `ip6tables -t nat` needs `CONFIG_IP6_NF_NAT`, which many Android kernels
//! lack. For those, [`Iptables::block_tcp`] rejects the traffic instead
//! so that apps fall back to IPv4 rather than bypassing the proxy.

use std::net::SocketAddr;
use std::process::{Command, Output};
use std::time::Duration;
use tracing::{debug, info, warn};

/// How often to retry while another process (typically Android's netd) holds
/// the xtables lock. `iptables -w` would do this too, but old builds lack it.
const LOCK_RETRIES: u32 = 20;
const LOCK_RETRY_DELAY: Duration = Duration::from_millis(100);

/// iptables rules of a single UID in a single address family.
#[derive(Clone, Copy)]
pub struct Iptables {
    pub uid: u32,
    pub ipv6: bool,
}

impl Iptables {
    fn cmd_name(self) -> &'static str {
        if self.ipv6 { "ip6tables" } else { "iptables" }
    }

    fn loopback(self) -> &'static str {
        if self.ipv6 { "::1/128" } else { "127.0.0.0/8" }
    }

    /// Run iptables with whitespace-separated `args`. `Err` describes why the
    /// command could not be run or did not succeed.
    fn exec(self, args: &str) -> Result<Output, String> {
        let cmd = self.cmd_name();
        debug!(command = cmd, args, "executing iptables command");
        let mut attempt = 0;
        loop {
            let output = Command::new(cmd)
                .args(args.split_whitespace())
                .output()
                .map_err(|e| format!("cannot run {cmd}: {e}"))?;
            if output.status.success() {
                return Ok(output);
            }
            let stderr = trim_output(&output.stderr);
            if stderr.contains("xtables lock") && attempt < LOCK_RETRIES {
                attempt += 1;
                std::thread::sleep(LOCK_RETRY_DELAY);
                continue;
            }
            return Err(format!("{cmd} {args}: {}: {stderr}", output.status));
        }
    }

    /// Install one rule; failures are logged.
    fn install(self, rule: &str) -> bool {
        match self.exec(rule) {
            Ok(_) => true,
            Err(error) => {
                warn!(error, "failed to install rule");
                false
            }
        }
    }

    /// Redirect the UID's TCP traffic to `listen_port`, except loopback and
    /// direct connections to the upstream proxy.
    ///
    /// All or nothing: on failure, the rules of this UID and family are
    /// removed again and `false` is returned.
    pub fn redirect_tcp(self, listen_port: u16, proxy: SocketAddr) -> bool {
        let ok = self
            .tcp_rules(listen_port, proxy)
            .iter()
            .all(|rule| self.install(rule));
        if !ok {
            self.cleanup();
        }
        ok
    }

    /// Drop everything from the UID that is not TCP (`--strict`): UDP, ICMP,
    /// SCTP, ... Only loopback and DNS (UDP 53) stay reachable.
    pub fn block_non_tcp(self) -> bool {
        self.non_tcp_rules().iter().all(|rule| self.install(rule))
    }

    /// Reject the UID's TCP traffic, for a family that cannot be redirected,
    /// so that apps quickly fall back to the other one.
    pub fn block_tcp(self) -> bool {
        // REJECT is an optional kernel feature; DROP always exists.
        self.install(&self.block_rule("-p tcp", "REJECT"))
            || self.install(&self.block_rule("-p tcp", "DROP"))
    }

    fn tcp_rules(self, listen_port: u16, proxy: SocketAddr) -> Vec<String> {
        let head = format!(
            "-t nat -I OUTPUT 1 -p tcp -m owner --uid-owner {}",
            self.uid
        );
        let mut rules = vec![format!("{head} -j REDIRECT --to-ports {listen_port}")];
        if proxy.is_ipv6() == self.ipv6 {
            rules.push(format!(
                "{head} -d {} --dport {} -j RETURN",
                proxy.ip(),
                proxy.port()
            ));
        }
        rules.push(format!("{head} -d {} -j RETURN", self.loopback()));
        rules
    }

    fn non_tcp_rules(self) -> [String; 2] {
        [
            self.block_rule("! -p tcp", "DROP"),
            // Without DNS, most apps would not get to open a TCP connection.
            format!(
                "-t filter -I OUTPUT 1 -p udp -m owner --uid-owner {} --dport 53 -j RETURN",
                self.uid
            ),
        ]
    }

    fn block_rule(self, matches: &str, target: &str) -> String {
        format!(
            "-t filter -I OUTPUT 1 {matches} -m owner --uid-owner {} ! -d {} -j {target}",
            self.uid,
            self.loopback()
        )
    }

    /// Remove all rules matching this UID from the nat and filter OUTPUT
    /// chains. Returns `false` when any listing or delete command failed.
    pub fn cleanup(self) -> bool {
        let mut ok = true;
        let mut removed = 0u32;

        for table in ["nat", "filter"] {
            let listing = match self.exec(&format!("-t {table} -S OUTPUT")) {
                Ok(output) => output.stdout,
                Err(error) if self.ipv6 && table == "nat" && !error.contains("xtables lock") => {
                    // No IPv6 NAT in this kernel, hence no rules either.
                    debug!(error, "skipping IPv6 nat table");
                    continue;
                }
                Err(error) => {
                    warn!(error, "failed to list rules");
                    ok = false;
                    continue;
                }
            };
            for line in String::from_utf8_lossy(&listing).lines() {
                let Some(rule) = line.strip_prefix("-A ") else {
                    continue;
                };
                if !rule_matches_uid(rule, self.uid) {
                    continue;
                }
                match self.exec(&format!("-t {table} -D {rule}")) {
                    Ok(_) => removed += 1,
                    Err(error) => {
                        warn!(error, "failed to remove rule");
                        ok = false;
                    }
                }
            }
        }

        if removed > 0 {
            info!(uid = self.uid, removed, ipv6 = self.ipv6, "rules removed");
        }
        ok
    }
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

    const V4: Iptables = Iptables {
        uid: 10188,
        ipv6: false,
    };
    const V6: Iptables = Iptables {
        uid: 10188,
        ipv6: true,
    };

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

    // ---------- rule builders ----------

    #[test]
    fn tcp_rules_exempt_loopback_and_proxy_before_redirecting() {
        // Insertion order: the redirect goes in first, so it is evaluated last.
        assert_eq!(
            V4.tcp_rules(5280, "1.2.3.4:8080".parse().unwrap()),
            [
                "-t nat -I OUTPUT 1 -p tcp -m owner --uid-owner 10188 -j REDIRECT --to-ports 5280",
                "-t nat -I OUTPUT 1 -p tcp -m owner --uid-owner 10188 -d 1.2.3.4 --dport 8080 -j RETURN",
                "-t nat -I OUTPUT 1 -p tcp -m owner --uid-owner 10188 -d 127.0.0.0/8 -j RETURN",
            ]
        );
    }

    #[test]
    fn tcp_rules_skip_proxy_of_other_family() {
        let v4_proxy = "1.2.3.4:8080".parse().unwrap();
        let v6_proxy = "[2001:db8::1]:8080".parse().unwrap();
        assert_eq!(V6.tcp_rules(1, v4_proxy).len(), 2);
        assert_eq!(V4.tcp_rules(1, v6_proxy).len(), 2);
        let rules = V6.tcp_rules(1, v6_proxy);
        assert!(rules[1].contains("-d 2001:db8::1 --dport 8080 -j RETURN"));
        assert!(rules[2].contains("-d ::1/128 -j RETURN"));
    }

    #[test]
    fn non_tcp_rules_exempt_dns_and_loopback() {
        // Insertion order: the drop goes in first, so it is evaluated last.
        assert_eq!(
            V4.non_tcp_rules(),
            [
                "-t filter -I OUTPUT 1 ! -p tcp -m owner --uid-owner 10188 ! -d 127.0.0.0/8 -j DROP",
                "-t filter -I OUTPUT 1 -p udp -m owner --uid-owner 10188 --dport 53 -j RETURN",
            ]
        );
        assert!(V6.non_tcp_rules()[0].contains("! -d ::1/128"));
    }

    #[test]
    fn trim_output_caps_and_trims_stderr() {
        assert_eq!(trim_output(b"  boom\n"), "boom");
        let long = "x".repeat(5000);
        let out = trim_output(long.as_bytes());
        assert!(out.chars().count() > 4000 && out.chars().count() <= 4100);
    }
}
