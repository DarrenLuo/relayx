# syntax=docker/dockerfile:1
FROM rust:1-slim-bookworm AS builder-core

WORKDIR /src
COPY Cargo.toml Cargo.lock README.md ./
COPY crates ./crates

ARG RELAYX_NO_DEFAULT_FEATURES=false
ARG RELAYX_FEATURES=""

# Build the broker separately so tool dependencies cannot enable extra features.
RUN set -eu; \
    set -- cargo build -p relayx --release; \
    if [ "$RELAYX_NO_DEFAULT_FEATURES" = "true" ]; then set -- "$@" --no-default-features; fi; \
    if [ -n "$RELAYX_FEATURES" ]; then set -- "$@" --features "$RELAYX_FEATURES"; fi; \
    "$@"

FROM debian:bookworm-slim AS runtime-base
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
RUN groupadd --gid 1000 --system relayx && \
    useradd --uid 1000 --gid 1000 --system --home-dir /var/lib/relayx --shell /usr/sbin/nologin relayx && \
    mkdir -p /var/lib/relayx/data /etc/relayx && \
    chown -R 1000:1000 /var/lib/relayx /etc/relayx

COPY --from=builder-core /src/target/release/relayx /usr/local/bin/relayx

EXPOSE 1883/tcp 8083/tcp 8883/tcp 8084/tcp 5369/tcp 18083/tcp 1884/udp 5683/udp 5684/udp 7993/tcp 7993/udp 61613/tcp 6207/tcp 7329/tcp 33033/tcp 4222/tcp 14567/udp

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/relayx", "--healthcheck", "http://127.0.0.1:18083/healthz"]

ENTRYPOINT ["/usr/local/bin/relayx"]

FROM runtime-base AS edge
USER 1000:1000

FROM builder-core AS builder-tools
RUN cargo build --release -p relayx-ctl -p relayx-bench --bins

FROM runtime-base AS runtime
COPY --from=builder-tools /src/target/release/relayx-ctl /usr/local/bin/relayx-ctl
COPY --from=builder-tools /src/target/release/relayx-bench /usr/local/bin/relayx-bench
USER 1000:1000
