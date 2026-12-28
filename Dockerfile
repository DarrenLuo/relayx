# syntax=docker/dockerfile:1
FROM rust:1-slim-bookworm AS builder

WORKDIR /src
COPY Cargo.toml Cargo.lock README.md ./
COPY crates ./crates

RUN cargo build --release --bin relayx --bin relayx-ctl --bin relayx-bench

FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
RUN groupadd --gid 1000 --system relayx && \
    useradd --uid 1000 --gid 1000 --system --home-dir /var/lib/relayx --shell /usr/sbin/nologin relayx && \
    mkdir -p /var/lib/relayx/data /etc/relayx && \
    chown -R 1000:1000 /var/lib/relayx /etc/relayx

COPY --from=builder /src/target/release/relayx /usr/local/bin/relayx
COPY --from=builder /src/target/release/relayx-ctl /usr/local/bin/relayx-ctl
COPY --from=builder /src/target/release/relayx-bench /usr/local/bin/relayx-bench

USER 1000:1000

EXPOSE 1883/tcp 8083/tcp 8883/tcp 8084/tcp 5369/tcp 18083/tcp 1884/udp 5683/udp 5684/udp 7993/tcp 7993/udp 61613/tcp 6207/tcp 7329/tcp 33033/tcp 4222/tcp 14567/udp

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/relayx", "--healthcheck", "http://127.0.0.1:18083/healthz"]

ENTRYPOINT ["/usr/local/bin/relayx"]
