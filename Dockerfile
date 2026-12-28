# Builds atproxy + its integration test binary and runs the suite as root
# (iptables, SO_ORIGINAL_DST, dummy IPs). Needs NET_ADMIN:
#
#   docker build -t atproxy-tests .
#   docker run --rm --cap-add=NET_ADMIN atproxy-tests
#
# Rootless podman works too, but cannot load kernel modules. Do that first:
#
#   sudo modprobe -a xt_owner xt_REDIRECT nft_compat nft_chain_nat
FROM rust:1.95-slim-bookworm AS builder
WORKDIR /build
COPY Cargo.toml Cargo.lock* build.rs ./
COPY src/ src/
COPY tests/ tests/
RUN cargo build --release --locked --bin atproxy
# Same profile as the binary so the test lands in target/release/deps.
RUN cargo test --release --locked --test integration --no-run
# Grab the compiled integration test binary; fail the build if it is missing.
# Search the whole release tree: cargo's artifact layout differs across
# versions (deps/ vs build/<hash>/out/).
RUN set -e; \
    test_bin="$(find target/release -type f -executable -name 'integration-*' ! -name '*.d' | head -n1)"; \
    test -n "$test_bin" || { echo "integration test binary not found; release tree:" >&2; find target/release >&2; exit 1; }; \
    cp "$test_bin" /build/integration-test

FROM debian:bookworm-slim
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        iptables iproute2 procps gosu netcat-openbsd \
    && rm -rf /var/lib/apt/lists/*
RUN groupadd -g 10000 testapp && useradd -u 10000 -g testapp -m -s /bin/bash testapp
WORKDIR /opt/atproxy
COPY --from=builder /build/target/release/atproxy ./atproxy
COPY --from=builder /build/integration-test ./integration-test
# The test binary's compile-time CARGO_BIN_EXE path points at the builder
# tree; tell it where the real binary lives.
ENV ATPROXY_BIN=/opt/atproxy/atproxy
# Fail instead of skipping when the kernel lacks something.
ENV REQUIRE_ROOT_TESTS=1
ENTRYPOINT ["./integration-test", "--test-threads=1"]
