// SPDX-License-Identifier: MIT
mod common;

use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use common::*;

const UID_TEST: u32 = 10000;
const TPROXY_PORT: u16 = 15280;
const PROXY_PORT: u16 = 18080;

fn bin() -> String {
    // The Docker harness ships the binary outside the build tree; allow an
    // explicit path override there.
    std::env::var("ATPROXY_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_atproxy").to_string())
}

#[test]
fn test_cli_help() {
    let output = Command::new(bin()).arg("--help").output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Per-app transparent TCP proxy"));
    assert!(stdout.contains("[TARGET]"));
    assert!(stdout.contains("[PROXY]"));
    assert!(stdout.contains("--clean"));
    assert!(stdout.contains("--port"));
    assert!(stdout.contains("--verbose"));
    assert!(
        stdout.contains("--exclude"),
        "help should document --exclude, got: {stdout}"
    );
    assert!(
        stdout.contains("--strict"),
        "help should document --strict, got: {stdout}"
    );
}

#[test]
fn test_cli_version() {
    let output = Command::new(bin()).arg("--version").output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    // Version is set by build.rs from git tags
    assert!(stdout.starts_with("atproxy "));
}

#[test]
fn test_cli_no_args_shows_help() {
    let output = Command::new(bin()).output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    // Clap prints help to stdout on error, exits 1 (missing required arg)
    assert!(stdout.contains("Usage: atproxy"));
}

#[test]
fn test_cli_missing_proxy() {
    let output = Command::new(bin()).arg("10188").output().unwrap();
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    // Missing PROXY must fail with a clear message, not exit 1 silently.
    assert!(!output.status.success(), "missing PROXY must fail");
    assert!(
        combined.contains("required") || combined.contains("Usage"),
        "got: {combined}"
    );
}

#[test]
fn test_cli_bad_uid() {
    let output = Command::new(bin())
        .args(["abc", "proxy:8080"])
        .output()
        .unwrap();
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    // "abc" is not a valid UID and doesn't contain a dot (not a package)
    assert!(!output.status.success(), "bad UID must fail");
    assert!(
        combined.contains("not a valid UID"),
        "expected the UID diagnostic, got: {combined}"
    );
}

#[test]
fn test_cli_comma_uids_bad_mixed() {
    let output = Command::new(bin())
        .args(["10188,abc,10300", "proxy:8080"])
        .output()
        .unwrap();
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!output.status.success(), "mixed UID list must fail");
    assert!(
        combined.contains("invalid UID"),
        "expected the invalid-UID diagnostic, got: {combined}"
    );
}

/// `--clean` lists the UID's rules in both tables and deletes exactly those.
#[test]
fn test_clean_deletes_listed_rules() {
    let mock = MockIptables::install(UID_TEST);
    let status = Command::new(bin())
        .args(["--clean", &UID_TEST.to_string()])
        .status()
        .unwrap();
    assert!(status.success());

    let calls: Vec<String> = mock
        .calls()
        .into_iter()
        .filter(|(cmd, _)| cmd == "iptables")
        .map(|(_, args)| args)
        .collect();
    assert_eq!(
        calls,
        [
            "-t nat -S OUTPUT".to_string(),
            format!(
                "-t nat -D OUTPUT -p tcp -m owner --uid-owner {UID_TEST} -j REDIRECT --to-port 9999"
            ),
            format!(
                "-t nat -D OUTPUT -p tcp -m owner --uid-owner {UID_TEST} -d 127.0.0.0/8 -j RETURN"
            ),
            "-t filter -S OUTPUT".to_string(),
        ]
    );
}

/// Test that --clean with comma-separated UIDs generates rules for each UID.
#[test]
fn test_clean_multi_uid() {
    let mock = MockIptables::install(UID_TEST);

    let _output = Command::new(bin())
        .args([
            "--clean",
            "10000,10100,10200",
            &format!("127.0.0.1:{PROXY_PORT}"),
        ])
        .output()
        .unwrap();

    // --clean with 3 UIDs should attempt cleanup for each
    // But note: mock only outputs fake rules for MOCK_UID (10000),
    // so only UID 10000 will have rules to delete. UIDs 10100 and 10200
    // won't have matching rules, but the listing call still happens.
    let calls = mock.calls();

    // Should have at least one listing call per UID
    let listing_calls: Vec<_> = calls
        .iter()
        .filter(|(_, args)| args.contains("-S"))
        .collect();
    assert!(
        listing_calls.len() >= 3,
        "should list rules for each UID, got {} listings",
        listing_calls.len()
    );
}

/// Test that the mock iptables correctly records all invocations.
#[test]
fn test_mock_iptables_infrastructure() {
    let mock = MockIptables::install(UID_TEST);

    // Call the mock directly to verify logging works
    let _ = Command::new("iptables")
        .args(["-t", "nat", "-S", "OUTPUT"])
        .output();

    let calls = mock.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, "iptables");
    assert!(calls[0].1.contains("-S"));

    // Verify listing output contains our UID
    let output = Command::new("iptables")
        .args(["-t", "nat", "-S", "OUTPUT"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains(&UID_TEST.to_string()));
    assert!(stdout.contains("REDIRECT"));
    assert!(stdout.contains("RETURN"));
}

/// IPv6 rules are cleaned without asking for it.
#[test]
fn test_clean_covers_ipv6() {
    if !ipv6_available() {
        skip("IPv6 unavailable");
        return;
    }
    let mock = MockIptables::install(UID_TEST);

    let _ = Command::new(bin())
        .args([
            "--clean",
            &UID_TEST.to_string(),
            &format!("127.0.0.1:{PROXY_PORT}"),
        ])
        .output()
        .unwrap();

    let calls = mock.calls();
    let ip6_calls: Vec<_> = calls.iter().filter(|(cmd, _)| cmd == "ip6tables").collect();
    assert!(
        !ip6_calls.is_empty(),
        "should call ip6tables by default, got: {calls:?}"
    );
}

/// `--clean` works with TARGET alone: PROXY is irrelevant when cleaning.
#[test]
fn test_clean_without_proxy_arg() {
    let mock = MockIptables::install(UID_TEST);

    let output = Command::new(bin())
        .args(["--clean", &UID_TEST.to_string()])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "--clean with TARGET only should succeed, got: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let calls = mock.calls();
    assert!(
        calls.iter().any(|(_, args)| args.contains("-D")),
        "cleanup must delete stale rules, got: {calls:?}"
    );
}

/// `--clean` must exit non-zero when rule removal fails, not pretend success.
#[test]
fn test_clean_reports_failures() {
    let mock = MockIptables::install_with_failure(UID_TEST, "-D");

    let output = Command::new(bin())
        .args(["--clean", &UID_TEST.to_string()])
        .output()
        .unwrap();
    assert!(
        !output.status.success(),
        "failed cleanup must exit non-zero"
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        combined.contains("could not be removed"),
        "cleanup failure must be reported, got: {combined}"
    );
    let calls = mock.calls();
    assert!(
        calls.iter().any(|(_, args)| args.contains("-D")),
        "the failing delete must at least be attempted, got: {calls:?}"
    );
}

/// Report a test that cannot run here. With `REQUIRE_ROOT_TESTS` set (CI, test
/// container) that is a failure, so that a run cannot pass by testing nothing.
fn skip(reason: &str) {
    assert!(
        std::env::var_os("REQUIRE_ROOT_TESTS").is_none(),
        "test skipped: {reason}"
    );
    eprintln!("skipping: {reason}");
}

fn skip_unless_root() -> bool {
    if !is_root() {
        skip("requires root (iptables + SO_ORIGINAL_DST)");
        false
    } else {
        true
    }
}

/// Skip tests that expect atproxy to fail at the root check: under root (the
/// Docker image runs as root) the binary would run for real and hang.
fn skip_when_root() -> bool {
    if is_root() {
        eprintln!("skipping: expects a non-root run (would pass the root check)");
        true
    } else {
        false
    }
}

/// Best-effort removal of every rule the tests may have left for `UID_TEST`.
fn clean_test_rules() {
    let _ = Command::new(bin())
        .args(["--clean", &UID_TEST.to_string()])
        .output();
}

/// RAII setup/cleanup for root tests: creates the test user, adds the base
/// dummy IP, and removes test-UID rules on entry and exit — so a panicking
/// test cannot leave rules behind. Never flushes whole chains.
struct RootTestGuard;

impl RootTestGuard {
    fn new() -> Self {
        ensure_test_user(UID_TEST);
        add_dummy_ip("10.0.0.1");
        clean_test_rules();
        RootTestGuard
    }
}

impl Drop for RootTestGuard {
    fn drop(&mut self) {
        clean_test_rules();
        remove_dummy_ip("10.0.0.1");
    }
}

macro_rules! root_test {
    ($name:ident, $body:expr) => {
        #[tokio::test]
        async fn $name() {
            if !skip_unless_root() {
                return;
            }
            if !iptables_usable() {
                skip("kernel lacks iptables nat/owner/REDIRECT support here");
                return;
            }
            let _guard = RootTestGuard::new();
            $body;
        }
    };
}

root_test!(test_root_iptables_apply_remove, {
    let _ap = Proc::spawn(
        &bin(),
        &[
            &UID_TEST.to_string(),
            &format!("127.0.0.1:{PROXY_PORT}"),
            "-p",
            &TPROXY_PORT.to_string(),
        ],
    );
    assert!(wait_for_port(TPROXY_PORT).await, "atproxy did not start");

    assert!(
        uid_rules_count(UID_TEST) >= 1,
        "rules should exist after start"
    );

    _ap.stop();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        uid_rules_count(UID_TEST),
        0,
        "rules should be removed after exit"
    );
});

root_test!(test_root_clean_removes_stale_rules, {
    Command::new("iptables")
        .args([
            "-t",
            "nat",
            "-A",
            "OUTPUT",
            "-p",
            "tcp",
            "-m",
            "owner",
            "--uid-owner",
            &UID_TEST.to_string(),
            "-j",
            "REDIRECT",
            "--to-port",
            "9999",
        ])
        .output()
        .unwrap();

    assert!(uid_rules_count(UID_TEST) >= 1, "stale rule present");

    let clean = Proc::spawn(
        &bin(),
        &[
            "--clean",
            &UID_TEST.to_string(),
            &format!("127.0.0.1:{PROXY_PORT}"),
        ],
    );
    let status = clean.wait();
    assert!(status.success(), "--clean should succeed");

    assert_eq!(uid_rules_count(UID_TEST), 0, "stale rule removed");
});

// A rule failure partway through setup must abort startup AND remove the
// rules already installed for the UID (transactional setup). Uses mock
// iptables, so beyond the root check no kernel netfilter is needed.
#[tokio::test]
async fn test_root_partial_rule_failure_rolls_back() {
    if !skip_unless_root() {
        return;
    }
    // The loopback RETURN is the last rule apply() installs; failing it must
    // roll back the REDIRECT that succeeded before it.
    let fail_on = format!("-I OUTPUT 1 -p tcp -m owner --uid-owner {UID_TEST} -d 127.0.0.0/8");
    let mock = MockIptables::install_with_failure(UID_TEST, &fail_on);

    let output = Command::new(bin())
        .args([
            &UID_TEST.to_string(),
            &format!("127.0.0.1:{PROXY_PORT}"),
            "-p",
            &TPROXY_PORT.to_string(),
        ])
        .output()
        .unwrap();
    assert!(
        !output.status.success(),
        "a partial rule failure must abort startup"
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !combined.contains("failed to remove"),
        "rollback deletes should succeed, got: {combined}"
    );
    let calls = mock.calls();
    assert!(
        calls.iter().any(|(_, args)| args.contains("-D")),
        "rollback must delete the rules already applied, got: {calls:?}"
    );
    drop(mock);
}

root_test!(test_root_e2e_traffic_relay, {
    // Bound on all addresses: the client reaches it via the dummy IP
    // 10.0.0.1, not 127.0.0.1.
    let echo_h = echo_server(19999).await;
    let (_, _, proxy_h) = connect_proxy(PROXY_PORT).await;

    let _ap = Proc::spawn(
        &bin(),
        &[
            &UID_TEST.to_string(),
            // A hostname, to cover resolving it as well.
            &format!("localhost:{PROXY_PORT}"),
            "-p",
            &TPROXY_PORT.to_string(),
            "-v",
        ],
    );
    assert!(wait_for_port(TPROXY_PORT).await);

    let result = String::from_utf8_lossy(
        &run_as(
            UID_TEST,
            "echo RELAY_TEST | nc -w3 10.0.0.1 19999".to_string(),
        )
        .await
        .stdout,
    )
    .into_owned();
    assert!(
        result.contains("RELAY_TEST"),
        "echo through proxy chain, got: {result}"
    );

    _ap.stop();
    echo_h.abort();
    proxy_h.abort();
    tokio::time::sleep(Duration::from_millis(200)).await;
});

/// Number of filter OUTPUT rules that DROP non-TCP traffic of `uid`.
fn drop_rule_count(uid: u32) -> u32 {
    let output = Command::new("iptables")
        .args(["-t", "filter", "-S", "OUTPUT"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    stdout
        .lines()
        .filter(|l| l.contains("! -p tcp") && l.contains("DROP") && l.contains(&uid.to_string()))
        .count() as u32
}

root_test!(test_root_strict_installs_and_removes_udp_drop, {
    assert_eq!(drop_rule_count(UID_TEST), 0, "precondition: no drop rule");

    let _ap = Proc::spawn(
        &bin(),
        &[
            &UID_TEST.to_string(),
            &format!("127.0.0.1:{PROXY_PORT}"),
            "-p",
            &TPROXY_PORT.to_string(),
            "--strict",
        ],
    );
    assert!(wait_for_port(TPROXY_PORT).await, "atproxy did not start");

    assert!(
        drop_rule_count(UID_TEST) >= 1,
        "--strict should add a DROP rule"
    );

    _ap.stop();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        drop_rule_count(UID_TEST),
        0,
        "--strict DROP rule should be removed on exit"
    );
});

/// `run_as_uid` on the blocking pool so tokio can keep serving mocks.
async fn run_as(uid: u32, cmd: String) -> std::process::Output {
    tokio::task::spawn_blocking(move || run_as_uid(uid, &cmd))
        .await
        .unwrap()
}

/// CONNECT proxy mock: records each CONNECT authority and relays the tunnel
/// to a fixed echo port — stand-in for "the proxy resolves the name".
async fn recording_proxy(
    port: u16,
    echo_port: u16,
) -> (
    Arc<std::sync::Mutex<Vec<String>>>,
    tokio::task::JoinHandle<()>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
        .await
        .unwrap();
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let s = Arc::clone(&seen);
    let handle = tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let s = Arc::clone(&s);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let mut total = 0usize;
                loop {
                    match client.read(&mut buf[total..]).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => total += n,
                    }
                    if buf[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let head = String::from_utf8_lossy(&buf[..total]).to_string();
                if let Some(target) = head.split_whitespace().nth(1) {
                    s.lock().unwrap().push(target.to_string());
                }
                let Ok(mut upstream) =
                    tokio::net::TcpStream::connect(("127.0.0.1", echo_port)).await
                else {
                    return;
                };
                if client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });
    (seen, handle)
}

root_test!(test_root_ipv6_traffic_relay, {
    if !ip6_nat_available() || !ipv6_available() {
        skip("IPv6 NAT/stack unavailable");
        return;
    }
    add_dummy_ip("fd00::1");
    let echo_h = echo_server(19999).await;
    let (seen, proxy_h) = recording_proxy(PROXY_PORT, 19999).await;
    let ap = Proc::spawn(
        &bin(),
        &[
            &UID_TEST.to_string(),
            &format!("127.0.0.1:{PROXY_PORT}"),
            "-p",
            &TPROXY_PORT.to_string(),
        ],
    );
    assert!(wait_for_port(TPROXY_PORT).await, "atproxy did not start");

    let out = run_as(UID_TEST, "echo SIX | nc -w3 fd00::1 443".to_string())
        .await
        .stdout;
    assert!(String::from_utf8_lossy(&out).contains("SIX"), "got {out:?}");
    assert_eq!(*seen.lock().unwrap(), ["[fd00::1]:443"]);

    ap.stop();
    remove_dummy_ip("fd00::1");
    echo_h.abort();
    proxy_h.abort();
});

// Without a working IPv6 redirect, IPv6 must be blocked rather than bypass the
// proxy. Mock iptables: only the ip6tables loopback exemption fails.
#[tokio::test]
async fn test_root_ipv6_without_nat_is_blocked() {
    if !skip_unless_root() {
        return;
    }
    if !ipv6_available() {
        skip("IPv6 unavailable");
        return;
    }
    let owner = format!("-m owner --uid-owner {UID_TEST}");
    let fail_on = format!("-I OUTPUT 1 -p tcp {owner} -d ::1/128");
    let tcp = format!("-p tcp {owner} ! -d ::1/128 -j REJECT");
    let other = format!("! -p tcp {owner} ! -d ::1/128 -j DROP");
    let dns = format!("-p udp {owner} --dport 53 -j RETURN");
    for (flag, expected) in [("-v", vec![&tcp]), ("--strict", vec![&tcp, &other, &dns])] {
        let mock = MockIptables::install_with_failure(UID_TEST, &fail_on);
        let ap = Proc::spawn(
            &bin(),
            &[
                &UID_TEST.to_string(),
                &format!("127.0.0.1:{PROXY_PORT}"),
                "-p",
                &TPROXY_PORT.to_string(),
                flag,
            ],
        );
        // The listener is up before the rules are complete; wait for those.
        let blocks = || -> Vec<String> {
            mock.calls()
                .into_iter()
                .filter(|(cmd, args)| cmd == "ip6tables" && args.starts_with("-t filter -I"))
                .map(|(_, args)| args)
                .collect()
        };
        for _ in 0..50 {
            if blocks().len() >= expected.len() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let expected: Vec<String> = expected
            .iter()
            .map(|rule| format!("-t filter -I OUTPUT 1 {rule}"))
            .collect();
        assert_eq!(blocks(), expected, "with {flag}");
        ap.stop();
    }
}

root_test!(test_root_random_port_end_to_end, {
    let echo_h = echo_server(19999).await;
    let (seen, proxy_h) = recording_proxy(PROXY_PORT, 19999).await;

    // No -p: the kernel assigns the port, and the REDIRECT rule must follow.
    let ap = Proc::spawn(
        &bin(),
        &[&UID_TEST.to_string(), &format!("127.0.0.1:{PROXY_PORT}")],
    );
    let mut out = Vec::new();
    for _ in 0..10 {
        // Nothing listens on port 81, so this only works through the proxy.
        out = run_as(UID_TEST, "echo HELLO | nc -w2 10.0.0.1 81".to_string())
            .await
            .stdout;
        if !out.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    assert_eq!(String::from_utf8_lossy(&out), "HELLO\n");
    assert_eq!(*seen.lock().unwrap(), ["10.0.0.1:81"]);

    ap.stop();
    echo_h.abort();
    proxy_h.abort();
});

root_test!(test_root_strict_blocks_udp_except_dns, {
    let mut ips = vec!["10.0.0.1"];
    if ipv6_available() {
        add_dummy_ip("fd00::2");
        ips.push("fd00::2");
    }
    let ap = Proc::spawn(
        &bin(),
        &[
            &UID_TEST.to_string(),
            &format!("127.0.0.1:{PROXY_PORT}"),
            "-p",
            &TPROXY_PORT.to_string(),
            "--strict",
        ],
    );
    assert!(wait_for_port(TPROXY_PORT).await, "atproxy did not start");

    for ip in ips {
        for (port, passes) in [(53, true), (4433, false)] {
            let sink = tokio::net::UdpSocket::bind((ip, port)).await.unwrap();
            run_as(UID_TEST, format!("echo PING | nc -u -w1 {ip} {port}")).await;
            // recv, not try_recv: tokio has to poll readiness first.
            let received =
                tokio::time::timeout(Duration::from_millis(300), sink.recv(&mut [0; 16])).await;
            assert_eq!(received.is_ok(), passes, "UDP to {ip} port {port}");
        }
    }

    ap.stop();
    remove_dummy_ip("fd00::2");
});

root_test!(test_root_sigterm_graceful_shutdown, {
    let echo_h = echo_server(19999).await;
    let (_, _, proxy_h) = connect_proxy(PROXY_PORT).await;

    let ap = Proc::spawn(
        &bin(),
        &[
            &UID_TEST.to_string(),
            &format!("127.0.0.1:{PROXY_PORT}"),
            "-p",
            &TPROXY_PORT.to_string(),
        ],
    );
    assert!(wait_for_port(TPROXY_PORT).await);
    assert!(uid_rules_count(UID_TEST) >= 1, "rules active");

    ap.send_signal(libc::SIGTERM);
    let status = ap.wait();
    let code = status.code().unwrap_or(-1);
    assert!(code == 0 || code == 143, "should exit cleanly, got {code}");

    assert_eq!(uid_rules_count(UID_TEST), 0, "rules removed after SIGTERM");

    echo_h.abort();
    proxy_h.abort();
    tokio::time::sleep(Duration::from_millis(200)).await;
});

// ---------- --exclude feature ----------

/// Bad `--exclude` values should fail the binary before any iptables work.
#[test]
fn test_cli_exclude_invalid_ip() {
    let output = Command::new(bin())
        .args([
            "--exclude",
            "not-an-ip",
            &UID_TEST.to_string(),
            &format!("127.0.0.1:{PROXY_PORT}"),
        ])
        .output()
        .unwrap();
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(
        combined.contains("invalid") && combined.contains("--exclude"),
        "should reject bad exclude value, output: {combined}"
    );
    assert!(!output.status.success(), "should exit non-zero");
}

#[test]
fn test_cli_exclude_invalid_cidr() {
    let output = Command::new(bin())
        .args([
            "--exclude",
            "10.0.0.0/40",
            &UID_TEST.to_string(),
            &format!("127.0.0.1:{PROXY_PORT}"),
        ])
        .output()
        .unwrap();
    assert!(
        !output.status.success(),
        "CIDR /40 should be rejected, got status {:?}",
        output.status.code()
    );
}

#[test]
fn test_cli_exclude_comma_separated() {
    if skip_when_root() {
        return;
    }
    // Comma-separated list should be parsed; the run then fails at the root
    // check (asserted below), NOT at the exclude parse step.
    let output = Command::new(bin())
        .args([
            "--exclude",
            "1.1.1.1,2.2.2.2,10.0.0.0/8",
            &UID_TEST.to_string(),
            &format!("127.0.0.1:{PROXY_PORT}"),
        ])
        .output()
        .unwrap();
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(
        combined.contains("root required"),
        "should reach the root check, got: {combined}"
    );
}

#[test]
fn test_cli_exclude_repeated_flag() {
    if skip_when_root() {
        return;
    }
    // `--exclude` may be specified multiple times; values accumulate.
    let output = Command::new(bin())
        .args([
            "--exclude",
            "1.1.1.1",
            "--exclude",
            "10.0.0.0/8",
            &UID_TEST.to_string(),
            &format!("127.0.0.1:{PROXY_PORT}"),
        ])
        .output()
        .unwrap();
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(
        combined.contains("root required"),
        "should reach the root check, got: {combined}"
    );
}

// ---------- IPv6 proxy parsing ----------

/// A bracketed IPv6 proxy should be accepted up to the root check (which is
/// the same point at which the IPv4 test below fails). This exercises the
/// bracket-stripping logic in main.rs.
#[test]
fn test_cli_proxy_bracketed_ipv6_accepted_until_root() {
    if skip_when_root() {
        return;
    }
    let output = Command::new(bin())
        .args([&UID_TEST.to_string(), &format!("[::1]:{PROXY_PORT}")])
        .output()
        .unwrap();
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    // Should NOT reject on proxy parsing — only fail at the root check.
    assert!(
        !combined.contains("bad proxy address"),
        "bracketed IPv6 proxy should parse, output: {combined}"
    );
    assert!(
        combined.contains("root required"),
        "should reach root check and fail there, output: {combined}"
    );
}

/// Hostnames are resolved at startup, as in v1.1.1.
#[test]
fn test_cli_proxy_hostname_accepted_until_root() {
    if skip_when_root() {
        return;
    }
    let output = Command::new(bin())
        .args([&UID_TEST.to_string(), &format!("localhost:{PROXY_PORT}")])
        .output()
        .unwrap();
    // tracing_subscriber writes to stdout by default.
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("root required"), "output: {stdout}");
}

/// An unresolvable hostname fails with a clear error, before the root check
/// and any iptables work.
#[test]
fn test_cli_proxy_hostname_unresolvable() {
    let output = Command::new(bin())
        .args([&UID_TEST.to_string(), "proxy.invalid:8080"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("cannot resolve proxy hostname"),
        "output: {stdout}"
    );
    assert!(!output.status.success());
}

/// An IPv4 proxy without brackets should still parse (sanity check that
/// the new bracket-stripping logic didn't break the v4 path).
#[test]
fn test_cli_proxy_plain_ipv4_accepted_until_root() {
    if skip_when_root() {
        return;
    }
    let output = Command::new(bin())
        .args([&UID_TEST.to_string(), &format!("127.0.0.1:{PROXY_PORT}")])
        .output()
        .unwrap();
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(
        !combined.contains("literal") && combined.contains("root required"),
        "plain IPv4 proxy should reach the root check, got: {combined}"
    );
}

/// IPv6 entries in --exclude should be accepted at parse time.
#[test]
fn test_cli_exclude_ipv6_accepted() {
    if skip_when_root() {
        return;
    }
    let output = Command::new(bin())
        .args([
            "--exclude",
            "::1",
            "--exclude",
            "2001:db8::/32",
            &UID_TEST.to_string(),
            &format!("127.0.0.1:{PROXY_PORT}"),
        ])
        .output()
        .unwrap();
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(
        combined.contains("root required"),
        "IPv6 --exclude entries should parse cleanly, got: {combined}"
    );
}

/// Mixed IPv4 + IPv6 in a single comma-separated --exclude value.
#[test]
fn test_cli_exclude_mixed_family_comma() {
    if skip_when_root() {
        return;
    }
    let output = Command::new(bin())
        .args([
            "--exclude",
            "10.0.0.0/8,::1,2001:db8::/32",
            &UID_TEST.to_string(),
            &format!("127.0.0.1:{PROXY_PORT}"),
        ])
        .output()
        .unwrap();
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(
        combined.contains("root required"),
        "mixed-family comma-separated --exclude should parse cleanly, got: {combined}"
    );
}

// E2E: a redirected connection to an excluded IP bypasses the upstream proxy
// and is relayed directly to the destination. The CONNECT proxy counter must
// stay at 0; the data must round-trip through the direct echo server.
root_test!(test_root_exclude_bypasses_proxy, {
    add_dummy_ip("10.0.0.2");

    // Echo server bound to 0.0.0.0 so it accepts connections arriving via
    // the dummy IP on lo.
    let echo_h = echo_server(29998).await;
    let (_, proxy_count, proxy_h) = connect_proxy(PROXY_PORT).await;

    let _ap = Proc::spawn(
        &bin(),
        &[
            &UID_TEST.to_string(),
            &format!("127.0.0.1:{PROXY_PORT}"),
            "-p",
            &TPROXY_PORT.to_string(),
            "--exclude",
            "10.0.0.2",
        ],
    );
    assert!(wait_for_port(TPROXY_PORT).await, "atproxy did not start");

    // Connection to the excluded IP should succeed (direct passthrough).
    let result = String::from_utf8_lossy(
        &run_as(
            UID_TEST,
            "echo EXCL_DIRECT | nc -w3 10.0.0.2 29998".to_string(),
        )
        .await
        .stdout,
    )
    .into_owned();
    assert!(
        result.contains("EXCL_DIRECT"),
        "excluded path should round-trip via direct relay, got: {result:?}"
    );

    // Allow any pending I/O to settle before reading the counter.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let count = proxy_count.load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(
        count, 0,
        "proxy should NOT have been contacted for excluded IP, but counter={count}"
    );

    _ap.stop();
    remove_dummy_ip("10.0.0.2");
    echo_h.abort();
    proxy_h.abort();
    tokio::time::sleep(Duration::from_millis(200)).await;
});

// E2E: a redirected connection to a non-excluded IP must still go through the
// upstream proxy. Sanity check that the exclude feature doesn't break the
// default path. Also exercises CIDR matching: `--exclude 10.0.0.0/30` covers
// 10.0.0.0–10.0.0.3, so 10.0.0.5 must NOT be excluded.
root_test!(test_root_exclude_does_not_break_proxy_path, {
    add_dummy_ip("10.0.0.5");

    let echo_h = echo_server(29997).await;
    let (_, proxy_count, proxy_h) = connect_proxy(PROXY_PORT).await;

    let _ap = Proc::spawn(
        &bin(),
        &[
            &UID_TEST.to_string(),
            &format!("127.0.0.1:{PROXY_PORT}"),
            "-p",
            &TPROXY_PORT.to_string(),
            "--exclude",
            "10.0.0.0/30", // 10.0.0.0–10.0.0.3
        ],
    );
    assert!(wait_for_port(TPROXY_PORT).await);

    // 10.0.0.5 is outside the excluded CIDR → must go through the proxy.
    let result = String::from_utf8_lossy(
        &run_as(
            UID_TEST,
            "echo VIA_PROXY | nc -w3 10.0.0.5 29997".to_string(),
        )
        .await
        .stdout,
    )
    .into_owned();
    assert!(
        result.contains("VIA_PROXY"),
        "non-excluded path should round-trip via proxy, got: {result:?}"
    );

    tokio::time::sleep(Duration::from_millis(200)).await;
    let count = proxy_count.load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(
        count, 1,
        "proxy should have been contacted exactly once, got {count}"
    );

    _ap.stop();
    remove_dummy_ip("10.0.0.5");
    echo_h.abort();
    proxy_h.abort();
    tokio::time::sleep(Duration::from_millis(200)).await;
});
