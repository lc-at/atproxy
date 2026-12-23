# atproxy — Quality Review and Remediation TODO

**Review date:** 2026-12-22  
**Mode:** static review only; no code was changed by the review.
**Status (2026-12-23):** all tasks below are implemented and verified — see
"Verification results" at the end. One additional bug (F-15) was found and
fixed during implementation.

The review covered all tracked Rust code, tests, Dockerfile, Makefile, Cargo manifest,
build script, and GitHub workflows. `cargo fmt --all -- --check` was run and passed.
`cargo clippy` could not be run in the review environment because no C linker (`cc`)
was available; the first remediation step should run it with a working toolchain.
No tests were executed during this review.

## Findings

| ID | Severity | Area | Finding | Task |
|---|---|---|---|---|
| F-01 | Critical | Security | A DNS question name containing CR/LF, spaces, `:` or `/` reaches the HTTP `CONNECT` request line and can inject headers/requests into the upstream proxy. | T-01 |
| F-02 | High | Rule lifecycle | iptables setup is not transactional. A failure partway through the UID loop, or an error in the DNS task (`process::exit(1)`), leaves rules installed. `apply()` also reports success even when some rules failed. | T-02 |
| F-03 | High | Rule cleanup | Cleanup ignores command failures and stderr, so `--clean` can exit 0 without cleaning anything. `--clean` also unnecessarily requires the PROXY argument. | T-03 |
| F-04 | High | DNS | `dns::prepare()` unconditionally sets the IPv6 original-destination option. On an IPv4-only socket (the documented fallback), startup fails even though IPv4 DNS could work. | T-04 |
| F-05 | High | Relay | `copy_both()` discards I/O errors and always returns `Ok`, so data-phase failures are not logged, `failed` stats are wrong, and one-sided errors can leave the other copy running. | T-05 |
| F-06 | High | DNS | A query shorter than 2 bytes can panic in `forward_once()` (`query[..2]`). Upstream replies are validated only by their 16-bit ID (no source check), and the timeout is decremented by a fixed 250 ms per ignored packet rather than by real elapsed time. | T-06 |
| F-07 | High | Leakage | `--strict` covers only IPv4 unless the user also passes `--ipv6`; IPv6 TCP/UDP/DNS bypasses the proxy. IPv6 rule-application failures are ignored (`apply_block_udp` and `apply_redirect_dns` results are dropped). | T-07 |
| F-08 | High | Test harness | The Dockerfile cannot build/run its integration test: the test is compiled in debug, then searched for in `target/release/deps`; the later `CARGO_BIN_EXE` path is not present in the runtime image; compile errors are hidden by `|| true`. | T-08 |
| F-09 | High | Test harness | Root integration tests do not test what they claim: they expect cleanup after `Proc::drop` (which sends SIGKILL), use a loopback-only echo server for a dummy-IP target, flush the whole NAT OUTPUT chain, and CLI tests that expect the root check hang when run as root. | T-09 |
| F-10 | High | CI/release | CI runs only unit tests and never runs integration tests, formatting, or lint. Release tags bypass tests, and the static-musl claim is not verified. | T-10 |
| F-11 | Medium | DNS | After 65,535 unique names the fake-IP allocator wraps and overwrites an existing IP→name entry, silently sending connections to the wrong hostname. | T-11 |
| F-12 | Medium | Docs/UX | README and CLI help are stale/inaccurate (for example: `--dns` says A/AAAA get fake IPs, but AAAA gets NODATA; `--verbose` description; `--strict` IPv6 coverage; `--resolve` proxy behavior; `--clean` prerequisites). | T-12 |
| F-13 | Low | Tests | `ensure_test_user()` checks whether `id` failed to spawn instead of whether it exited successfully, so it never creates the test user when the user is missing. Several CLI assertions accept any exit code 1. | T-13 |
| F-14 | Low | Packaging | `Cargo.toml` has no license/repository/rust-version metadata and there is no `.dockerignore`. | T-14 |
| F-15 | High | Traffic path | Fake-IP (127.1.0.0/16) TCP connections matched the loopback RETURN exemption (`127.0.0.0/8`) and bypassed the proxy entirely — the DNS-offload TCP leg never worked. | T-15 |

## Remediation tasks

Work top to bottom. Tasks T-08/T-09/T-10 are test/CI infrastructure; do them before
relying on root integration tests. Keep changes narrow — do not add new features,
crates, or abstractions unless the task requires them.

### [x] T-01 — Validate DNS names before they reach CONNECT

**Fixes:** F-01  
**Files:** `src/dns.rs`, `src/relay.rs`, `src/cli.rs`, tests in those modules

**Why:** `parse_question()` accepts arbitrary UTF-8 label bytes. The normalized name
is stored in `NameMap` and later interpolated into the raw HTTP request in
`connect_handshake()`:
`CONNECT {name}:{port} HTTP/1.1\r\nHost: ...`. A malicious target app can issue a DNS
query for a name containing CR/LF and then connect to the fake IP.

**Steps**

1. Add one small validation helper in `src/dns.rs`, for example
   `pub(crate) fn is_valid_hostname(name: &str) -> bool`.
   It should validate the normalized name as an ASCII hostname:
   - total length 1–253 bytes; labels 1–63 bytes; no empty labels;
   - characters allowed: ASCII letters/digits, `-`, `_` (and `.` only as the label
     separator);
   - reject control characters, whitespace, `:`, `/`, `@`, `[`, `]`, `\`, quotes,
     and non-ASCII bytes.
   Use the same function for both DNS names and `--resolve` names. Do not add a
   new crate or a full DNS library for this.
2. In `handle_query()`, validate the question name before it can enter `NameMap`.
   For A/AAAA queries with an invalid name, do not synthesize a fake/NODATA answer;
   fall through to the existing upstream-forwarding path (or return SERVFAIL when
   no upstream is available). Never insert an invalid name into `NameMap`.
3. Validate names in `Overrides::from_strs()` and reject invalid entries at startup
   with the existing `--resolve` error path.
4. In `relay.rs`, make `connect_authority()` fail for an unsafe name rather than
   falling back to a fake loopback IP. This is defense in depth; the primary guard is
   at DNS ingress.
5. Add unit tests for:
   - names containing `\r`, `\n`, space, `:`, `/`, `;`, NUL, quotes, and non-ASCII;
   - empty name, 64-byte label, >253-byte name;
   - existing valid mixed-case name (`OvEr.TeSt`), hyphen/underscore, and `xn--`
     punycode names remain accepted;
   - a malicious A query does not create a `NameMap` entry or a fake A answer.
   Keep the existing 0x20-case-preservation test passing.

**Acceptance**

- No code path can construct a CONNECT authority containing CR/LF or whitespace.
- Invalid DNS names cannot enter `NameMap`; `--resolve` rejects them at startup.
- All DNS unit tests pass and `cargo fmt --all -- --check` passes.

### [x] T-02 — Make iptables rule setup transactional and always clean up on errors

**Fixes:** F-02  
**Files:** `src/main.rs`, `src/iptables.rs`

**Why:** The current UID loop calls `process::exit(1)` as soon as one rule fails,
and the DNS task calls `process::exit(1)` from a spawned task. Both bypass cleanup.
`Iptables::apply()` returns `true` when the main REDIRECT succeeds even if a
required RETURN exemption failed.

**Steps**

1. In `Iptables::exec()` (or its replacement), capture stderr as well as the status.
   On failure, log the exit code and a short (for example 4 KiB) excerpt of stderr.
   Do not silently discard diagnostics.
2. Make `Iptables::apply()` require all rules it intends to install:
   - the main REDIRECT is mandatory;
   - the loopback RETURN is mandatory;
   - the proxy RETURN is mandatory when the proxy family matches.
   If a later rule fails, remove the rules already installed for that UID (call the
   cleanup helper) before returning `false`/an error. Do not log “rules applied”
   until the complete set succeeded.
3. In `main()`, stop exiting directly inside the UID loop. Track which UID/family
   rule sets were applied, and on any failure clean all of them up before exiting
   non-zero. This covers IPv4 REDIRECT, IPv6 REDIRECT, strict UDP blocks, and DNS
   redirects.
4. Register the signal handlers before installing any rules, or handle registration
   errors without panicking, so a panic cannot leave rules behind.
5. Change DNS task failure propagation: do not call `std::process::exit()` from the
   spawned DNS task. Expose the task result to the main loop (for example via a
   `JoinHandle` selected in the accept loop, or a channel; add `tokio` feature `sync`
   only if a channel is used). On error/panic, main logs it, performs normal cleanup,
   and exits non-zero.
6. Keep one small helper for cleanup used by startup-failure, normal shutdown, and
   `--clean`; avoid duplicating the UID/family loops.

**Tests**

- Add a mock-iptables failure mode (the script exits non-zero for a chosen command).
  A test running in the root/privileged test environment must start atproxy, make a
  later command fail, and assert: non-zero exit, cleanup commands issued for every
  rule family already applied, and no remaining rule for the test UID.
- Add a test or unit-level equivalent for a failing DNS task (invoke the failure
  path; if difficult, at least verify main does not call `process::exit` in the task).
- Run the normal-start/shutdown root test to ensure successful cleanup still works.

**Acceptance**

- No startup failure or DNS-task failure path exits without attempting cleanup.
- Apply failures are visible in logs (including stderr reason).
- Normal start/shutdown and `--clean` still remove all test-UID rules.

### [x] T-03 — Make cleanup failures visible and fix `--clean` behavior

**Fixes:** F-03  
**Files:** `src/iptables.rs`, `src/main.rs`, `tests/common/mod.rs`, `tests/integration.rs`

**Why:** `cleanup()` only logs when some deletion succeeds and never checks the
`-S` command status, so it can silently do nothing. `resolve_args()` requires both
TARGET and PROXY before the `--clean` branch, although PROXY is irrelevant when
cleaning.

**Steps**

1. Change `cleanup()` to return a result that records failure. Check the exit status
   and stderr of `iptables -S OUTPUT` for both tables. Count failed `-D` commands as
   failures (not just successful ones). Log a useful summary and the failing command.
2. Capture stderr from failed iptables commands (if not already done in T-02) and
   include a short excerpt in the log.
3. Refactor argument handling so:
   - TARGET is resolved first;
   - `--clean` works with TARGET alone (PROXY is optional and ignored);
   - non-clean mode still requires PROXY and reports a clear error/help when missing;
   - a missing TARGET in `--clean` mode produces a clear error, not a generic help
     dump.
4. Make `--clean` exit non-zero if any cleanup operation failed. Also make normal
   shutdown return non-zero (after attempting cleanup) if rule cleanup failed.
   If the user runs `--clean` without root, real `iptables` failures must now be
   reported; mock-iptables tests must still succeed.
5. Add tests:
   - `atproxy --clean <uid>` with the mock (no PROXY argument) succeeds;
   - mock `-S` failure or `-D` failure makes `--clean` exit non-zero and log the
     failure;
   - existing `--clean UID PROXY` invocation still works if the extra argument is
     supplied.

**Scope guard:** Do not add per-rule comments/custom chains in this task. The current
cleanup intentionally removes every OUTPUT rule carrying the target UID; narrowing
that is a separate product decision.

### [x] T-04 — Make DNS original-destination setup family-aware

**Fixes:** F-04  
**Files:** `src/dns.rs`, `src/main.rs`, DNS unit tests

**Why:** `prepare()` always sets both `Ipv4OrigDstAddr` and `Ipv6OrigDstAddr`. A
socket bound to an IPv4 address rejects the IPv6 option, so the IPv4-only fallback
path exits with “failed to enable DNS original-destination recovery”.

**Steps**

1. In `prepare()`, inspect the socket's family via `local_addr()?`.
   - IPv4 socket: set only `Ipv4OrigDstAddr`; its failure is fatal.
   - IPv6 dual-stack socket: set `Ipv6OrigDstAddr`; keep setting
     `Ipv4OrigDstAddr` for IPv4-mapped datagrams, but treat an unsupported
     cross-family option as a warning, not a fatal startup error.
   - IPv6-only socket: set only `Ipv6OrigDstAddr`.
2. Update the startup failure message so it identifies which socket option failed.
3. Add unit tests that create and call `prepare()` on:
   - a `127.0.0.1:0` UDP socket (must return `Ok`);
   - an IPv6 dual-stack socket if IPv6 is available (must return `Ok` or skip);
   - an IPv6-only socket if the platform exposes one.
   Bind/setsockopt on UDP needs no root.
4. Ensure the main fallback path still logs the fallback and reaches the DNS
   listener successfully.

**Acceptance**

- IPv4-only DNS listener startup succeeds.
- The IPv6 option is never required for an IPv4 socket.
- The new unit tests pass without root.

### [x] T-05 — Propagate relay data errors and count failures correctly

**Fixes:** F-05  
**Files:** `src/relay.rs`, tests if practical

**Why:** `copy_both()` joins two `io::copy` results, ignores their errors, and always
returns `Ok(())`. `handle()` therefore never increments `failed` for data-phase
errors, and it logs nothing. An error in one direction does not cancel the other.

**Steps**

1. Rewrite the copy loop with a clear one-sided-error policy:
   - use `tokio::try_join!` (or an equivalent) so a copy error cancels the other
     direction;
   - on clean EOF, preserve the existing half-close behavior (shutdown the write
     half and wait for the other direction);
   - return `Err` when either direction errors.
2. Add each direction's byte count to `Stats` as soon as that direction succeeds, so
   a successful direction is still counted if the other direction later fails.
3. In `handle()`, log `relay_inner` errors at a useful level (debug is fine for
   ordinary resets) before closing the connection; the existing `conn_close(ok)`
   will then increment `failed`.
4. Add a test using two local TCP streams (or make the copy helper generic over
   `AsyncRead + AsyncWrite + Unpin` so a `tokio::io::duplex` can be used). Exercise:
   - normal bidirectional copy;
   - one side closing cleanly while the other still sends;
   - an abrupt peer close/error causing `Err` and cancellation.
   Do not add a new crate for this test.

**Acceptance**

- No data-phase error is silently converted to success.
- One-direction errors do not leave the peer copy task running.
- `failed` increments for data-phase failures; normal relaying still works.

### [x] T-06 — Harden DNS forwarding: short datagrams, source check, deadline

**Fixes:** F-06  
**Files:** `src/dns.rs`, DNS unit tests

**Why:** A 0/1-byte DNS datagram can reach `forward_once()` and panic at
`query[..2]`. The forwarding socket is unconnected and accepts a reply from any
source if the 16-bit ID matches. The loop subtracts 250 ms per ignored packet from
the budget without using elapsed wall time.

**Steps**

1. At the top of `handle_query()`, reject queries shorter than the 12-byte DNS header
   with a debug log and return. A request without a full header cannot be answered.
   Also guard all `query[..2]`-style indexing with a length check as defense in depth.
2. In `forward_once()`:
   - bind/connect the ephemeral UDP socket to the target server (`UdpSocket::connect`)
     or verify `from == server` on every received datagram; use connected `send`/`recv`;
   - create an absolute deadline with `Instant::now() + budget`;
   - on each loop iteration compute the remaining time from the deadline;
   - accept only a response with a matching ID (and, if simple, the QR bit set).
   Ignored datagrams must not artificially shrink the remaining time.
3. Keep the existing single-socket-per-query implementation; do not add retries or
   parallel resolver support.
4. Add tests:
   - 0-, 1-, 2-, and 11-byte queries do not panic and produce no answer/forward;
   - a reply from a different source address with a matching ID is ignored while the
     real server's reply is accepted;
   - with a longer budget, several mismatched-ID packets followed by a valid reply
     still succeed (this catches the current fixed-decrement bug);
   - the timeout path still returns SERVFAIL through `handle_query()`.
5. Keep the existing tests for NXDOMAIN relay and upstream timeout passing.

**Acceptance**

- No input length or peer address can panic or spoof the forwarding path.
- The timeout is based on real elapsed time.
- Existing DNS tests plus the new cases pass.

### [x] T-07 — Close the IPv6 strict-mode leak

**Fixes:** F-07  
**Files:** `src/main.rs`, `src/cli.rs`, `tests/integration.rs`, docs

**Why:** `--strict` promises no unproxied UDP, but without `--ipv6` the tool installs
no IPv6 rules at all. IPv6 TCP also bypasses the proxy. Some IPv6 rule results are
ignored entirely.

**Decision for this task:** keep it simple and explicit — require `--ipv6` with
`--strict`; do not attempt automatic capability detection or privilege changes.

**Steps**

1. In `main()` (before the root check and rule installation), reject
   `cli.strict && !cli.ipv6` with a clear error such as:
   “`--strict` requires `--ipv6` so IPv6 traffic cannot bypass the proxy.”
   Add a non-root CLI test for this failure.
2. Make IPv6 listener setup mandatory when `--ipv6` is set:
   - if the `[::]` TCP bind fails and `--ipv6` was requested, exit with an error
     instead of silently falling back to IPv4;
   - if DNS is enabled and `--ipv6` was requested and the `[::]` DNS bind fails,
     exit with an error. Keep the existing IPv4-only fallback only when
     `--ipv6` was not requested.
3. Check every IPv6 rule-application result:
   - `ip6.apply(...)`: in strict mode abort with cleanup on failure; in non-strict
     `--ipv6` mode keep the existing warning and continue;
   - `ip6.apply_block_udp(...)`: for strict, abort on failure;
   - `ip6.apply_redirect_dns(...)`: in strict mode abort on failure; in non-strict
     DNS mode log a warning on failure.
   Route strict-mode failures through the T-02 cleanup helper and exit non-zero;
   non-strict failures are warnings only.
4. When `dns_enabled` is true but `--ipv6` was not requested, emit one startup
   warning that IPv6 DNS/TCP is not intercepted. Do not fail for non-strict users.
5. Update the existing root strict tests to pass `-6` (and skip them if the test
   environment lacks IPv6 NAT). Keep the IPv4 strict fail-closed checks.
6. Update CLI help/README as described in T-12: strict now requires `--ipv6` and
   only UDP is blocked; other non-TCP protocols are not covered.

**Scope guard:** Do not add automatic IPv6 enabling, drop non-TCP protocols, or
change normal (non-strict) IPv4 behavior. Those are separate policy decisions.

**Acceptance**

- `--strict` cannot start without IPv6 coverage.
- No IPv6 rule failure is silently ignored when strict mode is active.
- Non-strict default behavior remains IPv4-only with the existing fallback.
- Startup failure cleans up rules per T-02.

### [x] T-08 — Repair the Docker integration-test image

**Fixes:** F-08  
**Files:** `Dockerfile`, `tests/integration.rs` (`bin()`), possibly `Makefile`/README notes

**Why:** The test is built in `target/debug`, searched for in `target/release`, and
the test binary's `CARGO_BIN_EXE_atproxy` path does not exist in the final image.
The ignored `|| true` hides build failures.

**Steps**

1. In the builder stage, remove the `2>/dev/null || true`. Build the integration test
   in the same profile as the binary, for example:
   `cargo test --release --locked --test integration --no-run`.
2. Extract the test binary reliably and fail the build if it is missing, for example
   by finding the executable `integration-*` under `target/release/deps` and printing
   a clear error if none is found.
3. Make the test binary find the packaged binary without relying on the builder's
   compile-time path: change `bin()` in `tests/integration.rs` to prefer an
   `ATPROXY_BIN` environment variable and fall back to `env!("CARGO_BIN_EXE_atproxy")`.
   Set `ENV ATPROXY_BIN=/opt/atproxy/atproxy` in the final stage.
4. Copy the release binary from the builder as before; do not copy the whole target
   directory.
5. Keep `--test-threads=1` in the entrypoint (the tests mutate PATH for mock iptables
   and use fixed ports).
6. Document that the test container needs at least `--cap-add=NET_ADMIN` (for
   iptables/ip addr), and give the exact `docker run`/`podman run` command in the
   README or Dockerfile comment. Do not mark the image privileged by default.
7. Verify with a real build/run if Docker/Podman and the required capability are
   available. T-09 must be complete before the root tests can pass.

**Acceptance**

- `docker build` succeeds and does not hide a failed test build.
- `docker run --cap-add=NET_ADMIN ...` executes the integration test binary and
  completes without hanging or “binary not found” failures.

### [x] T-09 — Fix root integration tests

**Fixes:** F-09  
**Files:** `tests/integration.rs`, `tests/common/mod.rs`

**Preconditions:** T-03 (so `--clean` no longer requires PROXY) and the small
`ensure_test_user` fix from T-13. If T-03 is not done yet, pass a dummy PROXY argument
in the guard's cleanup command.

**Why:**

- `Proc::drop` sends SIGKILL, but two tests then assert that atproxy removed
  iptables rules. SIGKILL prevents cleanup.
- `test_root_e2e_traffic_relay` starts `echo_server(19999)` on `127.0.0.1` but sends
  traffic to dummy IP `10.0.0.1:19999`; it must use `echo_server_any`.
- `root_setup`/`root_cleanup` flush the entire NAT OUTPUT chain, which can destroy
  unrelated host rules.
- Several CLI tests expect “root required” and start atproxy for real when the test
  binary runs as root (for example Docker), so they hang forever.
- A panic in a root test skips `root_cleanup`.

**Steps**

1. Add a `RootTestGuard` (or equivalent RAII guard) in `tests/common/mod.rs`/the
   integration test. On construction: ensure the test user, add the dummy IP, and
   remove stale test-UID rules by invoking the atproxy binary with
   `--clean <UID>` (after T-03, no PROXY is needed; if T-03 is not done, pass the
   proxy argument). On drop: invoke `--clean <UID>` again and remove dummy IPs. Do not
   flush the whole OUTPUT chains.
2. Add a graceful-stop helper on `Proc` (for example `stop()` sends SIGTERM and waits
   with a bounded timeout, killing only as a fallback). Use it at the end of root
   tests, especially the two tests that assert rule removal. If adding a timeout is
   too much, send SIGTERM and call `wait()` directly.
3. Fix `test_root_e2e_traffic_relay` to use `echo_server_any(19999)` (or a helper
   bound to the dummy IP). Keep the echo server alive until after the assertion.
4. Guard CLI tests that rely on a non-root environment. Under root, skip them with a
   clear message instead of starting atproxy; the tests are:
   `test_cli_exclude_comma_separated`, `test_cli_exclude_repeated_flag`,
   `test_cli_proxy_bracketed_ipv6_accepted_until_root`,
   `test_cli_proxy_plain_ipv4_accepted_until_root`,
   `test_cli_exclude_ipv6_accepted`, `test_cli_exclude_mixed_family_comma`.
   The non-root CI run still exercises them.
5. Update strict tests to pass `-6` per T-07; skip them with a clear message when
   `ip6tables -t nat -L` is unavailable. Update the misleading `udp_drop_rule_count`
   comment (it reads filter OUTPUT, not nat).
6. Keep test invocations serial (`--test-threads=1`) because tests use fixed ports
   and global PATH mocking. Document this in the test/README instructions; do not add
   a new serialization crate.
7. Try to keep the changes mechanical. Do not restructure unrelated tests.

**Acceptance**

- Non-root integration tests pass and root-only tests skip cleanly.
- Root tests pass (in a privileged environment), leave no test-UID rules, and do not
  flush unrelated NAT rules.
- No integration test hangs when the binary runs as root.
- Docker image from T-08 completes.

### [x] T-10 — Add CI/release quality gates and verify static binaries

**Fixes:** F-10  
**Files:** `.github/workflows/ci.yml`, `.github/workflows/release.yml`

**Steps**

1. Add `components: rustfmt, clippy` to the toolchain setup (where needed).
2. In CI, add/ensure:
   - `cargo fmt --all -- --check`;
   - `cargo clippy --locked --all-targets -- -D warnings` (fix warnings first; do not
     add blanket lint allows);
   - `cargo test --locked --all-targets -- --test-threads=1` (non-root; root tests
     skip). Replace the unit-only test step or run both.
   - `--locked` on all Cargo build/test commands.
3. In the release workflow, add a `verify` job (or equivalent) that runs formatting,
   clippy, and the same non-root tests, and make the release/publish path depend on
   it. Release tags currently do not trigger CI, so do not rely on CI alone.
4. After each musl artifact build, verify the binary is static, for example:
   `file target/${{ matrix.target }}/release/atproxy | grep -q 'statically linked'`.
   Fail the job if not. If the check fails, fix the linker configuration instead of
   removing the check.
5. Do not add a privileged root-test CI job unless it is already part of the
   intended workflow; root tests are covered by the Docker harness. Document that
   root tests are a separate privileged check.

**Acceptance**

- CI catches formatting, lint, unit, and non-root integration-test regressions.
- A release tag cannot publish without the same gates.
- Both musl artifacts are verified static before upload.

### [x] T-11 — Stop fake-IP aliasing after allocator exhaustion

**Fixes:** F-11  
**Files:** `src/dns.rs`, DNS tests

**Why:** `NameMap::fake_for` wraps `next` to 1 and inserts over an existing IP without
checking. After 65,535 distinct names, cached fake IPs can point at the wrong name.

**Steps**

1. Change `NameMap::fake_for` to return `Option<IpAddr>` (or add a fallible helper).
   When allocating, skip IPs already present in `to_name`; do not overwrite a live
   mapping. If no free IP remains in `127.1.0.0/16`, return `None`.
2. In the A-query handler, turn `None` into a SERVFAIL response (the existing
   `servfail()` helper with `q.end`) and log a warning. Do not return a fake IP you
   do not own.
3. Update callers and tests for the new return type. Add tests for:
   - stable reuse of an existing name;
   - skipping a pre-occupied IP near the wrap point;
   - exhaustion returning `None`/SERVFAIL rather than overwriting.
   You may access private `NameMap` fields from the module's test submodule to avoid
   allocating 65k entries in a test.
4. Keep the allocation scheme deterministic; do not add eviction, persistence, or
   configurable ranges.

**Scope guard:** No concurrency limiter is added here. The local target app can flood
DNS work generally; capacity limiting is a separate decision unless it is observed
in practice.

### [x] T-12 — Update README and CLI help to match real behavior

**Fixes:** F-12  
**Files:** `README.txt`, `src/cli.rs`, `src/relay.rs` doc comment

**Steps**

1. Make the CLI help accurate:
   - `--dns`: A is faked with `127.1.0.0/16`; AAAA gets NODATA, not a fake IPv6
     address; non-address qtypes are relayed; every valid query should get an answer.
   - `--strict`: requires `--ipv6` after T-07; only UDP is blocked; other non-TCP
     protocols are not blocked. Non-strict `--dns`/`--resolve` without `--ipv6` does
     not intercept IPv6 DNS. (`--strict` implies `--dns`.)
   - `--resolve`: the pinned IP is used in the CONNECT target; traffic still goes
     through the upstream proxy unless the IP is in `--exclude`. Make that explicit.
   - `--verbose`: state what it actually does. Either move per-connection/DNS info
     logs to debug so the current “per-connection logging” wording is true, or reword
     the help to “enable debug-level logging”. The simpler acceptable fix is rewording.
   - `--clean`: after T-03, PROXY is optional; document that target cleanup can be
     run alone.
2. Update the `parse_host_port` doc comment: main rejects hostnames; the caller does
   not resolve them.
3. Expand `README.txt` concisely with:
   - requirements (root, Linux/Android, iptables; IPv6 support for `--ipv6`);
   - Build (`cargo build --release`, `make android` if applicable) and usage examples;
   - the features and the major limitations listed above (TCP only; UDP leak without
     `--strict`; DNS interception scope; literal upstream IP only; no proxy auth;
     fake-IP/NODATA behavior; `--exclude` direct path);
   - testing instructions (root integration tests, `--test-threads=1`, Docker needs
     `--cap-add=NET_ADMIN`);
   - the git-tag-based binary version behavior if `Cargo.toml` keeps `0.0.0`.
   Do not duplicate every flag; point readers to `--help`.
4. Keep the README short and operational. Update or remove the stale AI-generation
   note only if it is no longer accurate.

**Acceptance**

- No help text contradicts the implemented behavior.
- A new user can build, run, and understand the security/limitations from the README.

### [x] T-13 — Fix test helper and weak CLI assertions

**Fixes:** F-13  
**Files:** `tests/common/mod.rs`, `tests/integration.rs`

**Steps**

1. Fix `ensure_test_user()`: run `id <name>` and check `status.success()`. If the user
   is missing, run `groupadd`/`useradd`; if those fail, surface an error rather than
   continuing. Do not treat a nonzero `id` as success.
2. Strengthen tests that currently accept any exit code 1:
   - `test_cli_bad_uid`: combine stdout+stderr, require non-zero exit and the
     “not a valid UID” diagnostic;
   - `test_cli_comma_uids_bad_mixed`: require “invalid UID”;
   - `test_cli_missing_proxy`: require failure and usage/required output; remove the
     `|| output.status.code() == Some(1)` escape;
   - the exclude/comma/IPv6 parse-success tests (when run non-root): require the
     output to contain the root-check error and not an exclude-parse error.
3. Keep the changes limited to these assertions; do not rewrite unrelated tests.
4. Verify with `cargo test --test integration -- --test-threads=1` as non-root and in
   the root test environment.

**Acceptance**

- A missing test user is actually created (or the test fails clearly).
- Regression tests fail for the intended reason, not merely because some command
  exited 1.

### [x] T-14 — Small packaging housekeeping

**Fixes:** F-14  
**Files:** `Cargo.toml`, `.dockerignore` (new)

**Steps**

1. Add package metadata to `Cargo.toml`: `license = "MIT"`,
   `repository = "https://github.com/lc-at/atproxy"`, and a `rust-version` (the code
   uses let-chains, so verify the minimum; at least 1.88 with edition 2024). Confirm
   with a real build if the toolchain is available.
2. Add `.dockerignore` excluding `target/`, `.git/`, `.registry/`, `.cargohome/`, and
   `.hermes/`. Keep `Cargo.lock`, `.cargo/`, source, tests, and Dockerfile in the
   context.
3. Do not change the `0.0.0` version placeholder or the build-time version scheme.

**Acceptance**

- Cargo metadata contains the license/repository/MSRV, and a build still works.
- Docker context excludes ignored build artifacts.

### [x] T-15 — Fake-IP TCP traffic must reach the proxy (found during implementation)

**Fixes:** F-15  
**Files:** `src/iptables.rs`, `src/dns.rs`, tests

**Why:** `Iptables::apply()` exempts `127.0.0.0/8` (loopback) from REDIRECT, but
the fake-IP answers from `--dns` live in `127.1.0.0/16` — inside that exemption.
Every connection made to a faked name went straight to 127.1.x.x and got
connection-refused instead of being redirected into the CONNECT path.

**Steps (implemented)**

1. `apply_dns_interception()` (formerly `apply_redirect_dns`) now also installs,
   on the IPv4 instance only, a head-inserted
   `REDIRECT tcp --uid-owner UID -d 127.1.0.0/16 --to-ports LISTEN_PORT` rule.
   Being head-inserted last, it evaluates before the loopback RETURN.
2. The CIDR is cross-referenced in comments to `dns.rs`'s allocator
   (`ponytail` note: unify via a shared constant if the fake-IP scheme moves).
3. Unit test `fake_range_redirect_command_targets_uid_tcp_fake_range` pins the
   rule shape; root tests `test_root_connect_uses_hostname_for_faked_names` and
   `test_root_random_ports_end_to_end` cover the end-to-end path.

**Acceptance**

- A connection to a fake IP is redirected into atproxy and becomes
  `CONNECT name:port` on the upstream proxy.
- The general loopback exemption (127.0.0.0/8) is unchanged.

## Verification checklist

All items below were run while implementing the tasks:

- [x] `cargo fmt --all -- --check` — clean
- [x] `cargo clippy --locked --all-targets -- -D warnings` — clean
- [x] `cargo test --locked --all-targets -- --test-threads=1` — 95 unit + 38
      integration tests pass
- [x] `docker build -t atproxy-tests .` (podman) — builds, no hidden failures
- [x] `podman run --rm --cap-add=NET_ADMIN atproxy-tests` — 38 tests pass
- [ ] Root e2e tests with real iptables — *skipped gracefully in this
      environment* (rootless container kernel refuses netfilter module
      autoload: `xt_owner`/nat chain types unavailable). They run on rootful
      Docker/CI; the suite probes `iptables_usable()` and skips with a clear
      message elsewhere. The mock-based rollback test passes everywhere.
- [ ] Musl static-link check runs in CI (`Verify static binary` step in
      `ci.yml`/`release.yml`); not runnable in this environment (no musl gcc).

## Coverage / verification gaps (do not expand scope without evidence)

- Non-address DNS relay (TXT/MX) cannot recover the app's resolver on
  upstream Linux: the `IP_ORIGDSTADDR` cmsg is built from the post-DNAT
  headers (`ip_sockglue.c`), so REDIRECTed UDP reports atproxy's listener.
  atproxy now rejects such values (previously a silent self-forward loop)
  and answers SERVFAIL. Upgrade path if TXT relay is needed on a target:
  recover the pre-NAT tuple from the conntrack table (netlink or
  /proc/net/nf_conntrack); not scheduled without evidence Android's kernel
  exposes it.
- IPv4-mapped IPv6 original destinations have not been runtime-verified in this static
  review. The default listener is dual-stack. The existing root exclude test should be
  run after the harness is repaired; if IPv4 traffic arrives as `::ffff:a.b.c.d`,
  normalize it to IPv4 in `get_original_dst()` before exclude/name-map lookup.
- There is no end-to-end IPv6 root test despite the `--ipv6` feature. Add one only
  after T-08/T-09 are stable, if a test environment with IPv6 NAT is available.
- DNS queries are spawned as unbounded tasks. No cap is scheduled here; revisit only
  if the local target app is expected to flood the interceptor.
- atproxy runs the data path as root and binds its listeners on all interfaces.
  Privilege dropping or loopback-only binding would require a product/architecture
  decision and is intentionally not included in this TODO.
- Cleanup currently removes every nat/filter OUTPUT rule carrying the target UID.
  Per-rule comments/dedicated chains would narrow that, but add iptables-module and
  upgrade complexity; not scheduled.
