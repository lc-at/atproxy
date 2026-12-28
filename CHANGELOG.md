# Changelog

## v1.2.0

### Added

- `--exclude IP[/MASK]`: relay connections to these destinations directly instead of through the upstream proxy.
- `--strict`: block everything that is not TCP (QUIC, ...), except DNS.
- Proxy authentication: `USER:PASS@HOST:PORT`, or the `ATPROXY_AUTH` environment variable.
- IPv6 upstream proxies: `[2001:db8::1]:8080`.

### Changed

- IPv6 is always handled; `-6`/`--ipv6` is accepted but no longer needed. If the kernel cannot redirect IPv6, the target's IPv6 TCP traffic is blocked instead of bypassing the proxy.
- The default listen port is now a random free one instead of 5280. Use `-p 5280` for the old behavior.
- atproxy listens on loopback only, not on all interfaces.
- `--clean` works without the PROXY argument and always covers IPv6.

### Fixed

- `--clean` and shutdown no longer remove rules of other UIDs that contain the same digits (1000 and 10000).
- If installing the iptables rules fails halfway, they are rolled back.
- Unresponsive proxies and destinations no longer hang connections forever.
- iptables commands are retried while another process holds the xtables lock.
