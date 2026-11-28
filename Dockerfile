FROM rust:1-bookworm AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked

FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --home /app --create-home kuku

WORKDIR /app
COPY --from=builder /src/target/release/kuku-relay /usr/local/bin/kuku-relay
USER kuku

ENV RELAY_HOST=0.0.0.0 \
    RELAY_PORT=17690 \
    RELAY_PUBLIC_IP= \
    KUKU_RELAY_KEY= \
    KUKU_RELAY_PUBKEY=

EXPOSE 17690/tcp 17690/udp
HEALTHCHECK --interval=15s --timeout=5s --start-period=5s --retries=3 \
    CMD curl -fsS "http://127.0.0.1:${RELAY_PORT:-17690}/healthz" || exit 1

ENTRYPOINT ["/usr/local/bin/kuku-relay"]
